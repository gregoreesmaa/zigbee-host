//! Round 7 regression tests for `zigbee-ncp`:
//! 1. `feed_spinel_frame` respects `check_or_retry_fc_persist_blocked()` (blocks immediate
//!    Spinel TX flush when NV FC persistence failed).
//! 2. Shared-NWK-key Green Power replay counters persist across cold reboot via
//!    `CoordinatorSnapshot.gp_replay` and reject replayed frames after restart.

use std::cell::Cell;
use std::rc::Rc;

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::green_power::{encrypt_gp_frame_into, GpDirection, GpFrame};
use zigbee_host::{GpAppId, GpFrameType, GpSecurityLevel, SNAPSHOT_FC_SAFETY_JUMP};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::nv::{NV_EXTENDED_PAN_ID, NV_PANID, NV_PRECFGKEY};
use zigbee_znp::{
    af_cmd, bdb_mode, AppCnfBdbSetChannelReq, AppCnfBdbStartCommissioningReq, InMemoryNvStore,
    MtFrame, MtFrameDecoder, MtSubsys, NvStore, SysOsalNvWriteReq,
};

const COORD_IEEE: u64 = 0x0012_4B00_2700_0001;
const TEST_NWK_KEY: [u8; 16] = [
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F, 0x30,
];

fn decode_znp(frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in frames {
        for &b in raw {
            if let Some(f) = dec.push_byte(b) {
                out.push(f);
            }
        }
    }
    out
}

fn wrap_spinel_rx_psdu(psdu: &[u8]) -> Vec<u8> {
    let mut out = [0u8; MAX_PSDU_LEN + 16];
    let n = encode_spinel_frame(
        &SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: psdu,
        },
        &mut out,
    )
    .unwrap();
    out[..n].to_vec()
}

fn wrap_gp_mac_spinel(gp_nwk: &[u8], seq: u8) -> Vec<u8> {
    let builder = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::Data,
            security_enabled: false,
            frame_pending: false,
            ack_request: false,
            pan_id_compression: false,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2003,
            src_addr_mode: AddrMode::None,
        },
        seq_num: Some(seq),
        dst_pan_id: Some(0xFFFF),
        dst_addr: Addr::Short(0xFFFF),
        src_pan_id: None,
        src_addr: Addr::None,
        aux_security: None,
        header_ies: &[],
        payload: gp_nwk,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&builder, &mut psdu).unwrap();
    wrap_spinel_rx_psdu(&psdu[..len])
}

fn build_beacon_request_spinel(seq: u8) -> Vec<u8> {
    let builder = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::MacCommand,
            security_enabled: false,
            frame_pending: false,
            ack_request: false,
            pan_id_compression: false,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2003,
            src_addr_mode: AddrMode::None,
        },
        seq_num: Some(seq),
        dst_pan_id: Some(0xFFFF),
        dst_addr: Addr::Short(0xFFFF),
        src_pan_id: None,
        src_addr: Addr::None,
        aux_security: None,
        header_ies: &[],
        payload: &[0x07], // MAC Beacon Request
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&builder, &mut psdu).unwrap();
    wrap_spinel_rx_psdu(&psdu[..len])
}

fn form_network<N: NvStore>(ncp: &mut ZigbeeNcp<N>, pan_id: u16, now_us: u64) {
    ncp.feed_znp_bytes(
        &SysOsalNvWriteReq {
            id: NV_PANID,
            offset: 0,
            value: pan_id.to_le_bytes().to_vec(),
        }
        .to_frame()
        .encode(),
        now_us,
    );
    ncp.feed_znp_bytes(
        &SysOsalNvWriteReq {
            id: NV_EXTENDED_PAN_ID,
            offset: 0,
            value: COORD_IEEE.to_le_bytes().to_vec(),
        }
        .to_frame()
        .encode(),
        now_us + 50,
    );
    ncp.feed_znp_bytes(
        &SysOsalNvWriteReq {
            id: NV_PRECFGKEY,
            offset: 0,
            value: TEST_NWK_KEY.to_vec(),
        }
        .to_frame()
        .encode(),
        now_us + 75,
    );
    ncp.feed_znp_bytes(
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << 15,
        }
        .to_frame()
        .encode(),
        now_us + 100,
    );
    ncp.feed_znp_bytes(
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame()
        .encode(),
        now_us + 200,
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
}

struct ToggleFailNv {
    inner: InMemoryNvStore,
    fail_writes: Rc<Cell<bool>>,
}

impl NvStore for ToggleFailNv {
    fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
        self.inner.get(sys_id, item_id, sub_id)
    }
    fn get_into(&self, sys_id: u8, item_id: u16, sub_id: u16, out: &mut [u8]) -> Option<usize> {
        self.inner.get_into(sys_id, item_id, sub_id, out)
    }
    fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
        if !self.fail_writes.get() {
            self.inner.set(sys_id, item_id, sub_id, value);
        }
    }
    fn try_set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) -> bool {
        if self.fail_writes.get() {
            false
        } else {
            self.inner.try_set(sys_id, item_id, sub_id, value)
        }
    }
    fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        if self.fail_writes.get() {
            false
        } else {
            self.inner.delete(sys_id, item_id, sub_id)
        }
    }
    fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
        self.inner.len(sys_id, item_id, sub_id)
    }
}

#[test]
fn feed_spinel_frame_respects_fc_persist_blocked() {
    let fail_writes = Rc::new(Cell::new(false));
    let nv = ToggleFailNv {
        inner: InMemoryNvStore::new(),
        fail_writes: fail_writes.clone(),
    };
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some([0x77; 32]));
    form_network(&mut ncp, 0x1A62, 1_000);

    // Block NV writes and advance host APS FC beyond SNAPSHOT_FC_SAFETY_JUMP so
    // `check_or_retry_fc_persist_blocked()` latches blocked.
    fail_writes.set(true);
    let cur_aps = ncp.host().unwrap().aps_frame_counter();
    ncp.host_mut()
        .unwrap()
        .raise_aps_frame_counter(cur_aps + SNAPSHOT_FC_SAFETY_JUMP + 10);

    // Feeding a Beacon Request normally flushes an immediate Beacon Response on Spinel TX.
    // While FC persistence is blocked, `feed_spinel_frame` must NOT flush Spinel TX.
    let beacon_req = build_beacon_request_spinel(1);
    ncp.feed_spinel_frame(&beacon_req, 50_000).unwrap();
    assert!(
        ncp.drain_spinel_tx().is_empty(),
        "feed_spinel_frame must not flush Spinel TX while FC persistence is blocked"
    );

    // Once NV writes recover (after 5 s NV failure backoff),
    // `check_or_retry_fc_persist_blocked()` succeeds and Spinel TX resumes.
    fail_writes.set(false);
    let beacon_req2 = build_beacon_request_spinel(2);
    ncp.feed_spinel_frame(&beacon_req2, 6_000_000).unwrap();
    assert!(
        !ncp.drain_spinel_tx().is_empty(),
        "feed_spinel_frame must resume flushing Spinel TX once NV FC persistence recovers"
    );
}

#[test]
fn shared_nwk_key_gp_replay_persists_across_reboot() {
    let mut nv = InMemoryNvStore::new();
    let gpd_src_id: u32 = 0x0506_0708;

    let make_shared_key_gp_frame = |fc: u32, seq: u8| {
        let gp = GpFrame {
            nwk_fcf: 0x8C,
            frame_type: GpFrameType::Data,
            auto_commissioning: false,
            ext_nwk_fcf_present: true,
            app_id: GpAppId::SrcId,
            security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
            security_key: false, // Shared NWK key (no per-GPD key provisioned)
            rx_after_tx: false,
            direction: GpDirection::FromZgpd,
            src_id: Some(gpd_src_id),
            src_ieee: None,
            endpoint: None,
            sec_frame_counter: Some(fc),
            command_id: 0x20, // Toggle
            command_payload: &[],
            mic: None,
            payload_offset: 0,
        };
        let mut mpdu = [0u8; 64];
        let n = encrypt_gp_frame_into(&gp, &TEST_NWK_KEY, &mut mpdu).unwrap();
        wrap_gp_mac_spinel(&mpdu[..n], seq)
    };

    // Boot 1: accept shared-NWK-key GP frame FC=99 without provisioning any GP_SEC_RSP key,
    // then flush persistence.
    {
        let mut ncp = ZigbeeNcp::new(nv.clone(), COORD_IEEE, Some([0x88; 32]));
        form_network(&mut ncp, 0x1A62, 1_000);

        let _ = ncp.feed_spinel_frame(&make_shared_key_gp_frame(99, 1), 3_000);
        let znp = decode_znp(&ncp.drain_znp_tx());
        assert!(
            znp.iter()
                .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG),
            "initial shared-NWK-key GP frame FC=99 must be accepted"
        );

        ncp.flush_persistence(4_000);
        nv = ncp.server().nv().clone();
    }

    // Boot 2: restore from NV; replay of FC=99 must be rejected, FC=100 must be accepted.
    let mut ncp2 = ZigbeeNcp::new(nv, COORD_IEEE, Some([0x88; 32]));
    form_network(&mut ncp2, 0x1A62, 10_000);

    let _ = ncp2.feed_spinel_frame(&make_shared_key_gp_frame(99, 2), 11_000);
    let znp_replay = decode_znp(&ncp2.drain_znp_tx());
    assert!(
        !znp_replay
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG),
        "replayed shared-NWK-key GP frame FC=99 after reboot must be rejected"
    );

    let _ = ncp2.feed_spinel_frame(&make_shared_key_gp_frame(100, 3), 12_000);
    let znp_fresh = decode_znp(&ncp2.drain_znp_tx());
    assert!(
        znp_fresh
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG),
        "fresh shared-NWK-key GP frame FC=100 after reboot must be accepted"
    );
}
