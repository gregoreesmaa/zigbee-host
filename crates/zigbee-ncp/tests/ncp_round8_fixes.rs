//! Round 8 regression tests for `zigbee-ncp`:
//! 1. `FC_PERSIST_HARD_LIMIT` (960) leaves 64-frame burst headroom below
//!    `SNAPSHOT_FC_SAFETY_JUMP` (1024).
//! 2. `sniff_zcl_gp_pairing` (`RemoveGPD = 1`) propagates `removed_replay || removed_key`
//!    so removing a shared-NWK-key GPD persists the snapshot immediately.
//! 3. Live NV read and length overlays short-circuit `ZnpServer::handle_frame_ref_with`,
//!    avoiding redundant `NvStore` reads.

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
use zigbee_znp::nv::{
    EX_ADDRMGR, EX_APS_KEY_DATA_TABLE, EX_TCLK_TABLE, NV_APS_LINK_KEY_TABLE, NV_EXTENDED_PAN_ID,
    NV_OSAL_SUB_ID, NV_PANID, NV_PRECFGKEY, NV_SYS_ID_OSAL, NV_SYS_ID_ZSTACK,
};
use zigbee_znp::{
    af_cmd, bdb_mode, sys_cmd, AfDataRequest, AppCnfBdbSetChannelReq,
    AppCnfBdbStartCommissioningReq, InMemoryNvStore, MtFrame, MtFrameDecoder, MtSubsys, NvStore,
    SysNvKeyReq, SysNvReadReq, SysOsalNvLengthReq, SysOsalNvReadExtReq, SysOsalNvReadReq,
    SysOsalNvWriteReq, ZnpStatus,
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
fn fc_persist_hard_limit_blocks_with_64_frame_headroom() {
    let fail_writes = Rc::new(Cell::new(false));
    let nv = ToggleFailNv {
        inner: InMemoryNvStore::new(),
        fail_writes: fail_writes.clone(),
    };
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some([0x77; 32]));
    form_network(&mut ncp, 0x1A62, 1_000);

    let persisted_aps = ncp.host().unwrap().aps_frame_counter();
    let hard_limit = SNAPSHOT_FC_SAFETY_JUMP - 64; // 960
    fail_writes.set(true);

    // One frame below FC_PERSIST_HARD_LIMIT (delta = 959) must still be allowed.
    ncp.host_mut()
        .unwrap()
        .raise_aps_frame_counter(persisted_aps + hard_limit - 1);
    ncp.feed_spinel_frame(&build_beacon_request_spinel(1), 50_000)
        .unwrap();
    assert!(
        !ncp.drain_spinel_tx().is_empty(),
        "delta = FC_PERSIST_HARD_LIMIT - 1 (959) must not be blocked yet"
    );

    // At FC_PERSIST_HARD_LIMIT (delta = 960 < SNAPSHOT_FC_SAFETY_JUMP = 1024), TX must block.
    ncp.host_mut()
        .unwrap()
        .raise_aps_frame_counter(persisted_aps + hard_limit);
    ncp.feed_spinel_frame(&build_beacon_request_spinel(2), 100_000)
        .unwrap();
    assert!(
        ncp.drain_spinel_tx().is_empty(),
        "delta = FC_PERSIST_HARD_LIMIT (960) must block Spinel TX with 64-frame headroom below 1024"
    );

    // Recovering NV writes unblocks TX once the 5 s NV failure backoff elapses.
    fail_writes.set(false);
    ncp.feed_spinel_frame(&build_beacon_request_spinel(3), 5_150_000)
        .unwrap();
    assert!(
        !ncp.drain_spinel_tx().is_empty(),
        "Spinel TX must resume once NV writes recover"
    );
}

#[test]
fn gp_pairing_remove_gpd_shared_key_persists_replay_removal_immediately() {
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
            security_key: false, // Shared NWK key (no per-GPD key in gp_keys)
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

    // Boot 1: accept shared-NWK-key GP frame FC=99 and persist snapshot, then send
    // ZCL GP Pairing (RemoveGPD=1) without calling flush_persistence() afterward.
    {
        let mut ncp = ZigbeeNcp::new(nv.clone(), COORD_IEEE, Some([0x99; 32]));
        form_network(&mut ncp, 0x1A62, 1_000);

        let _ = ncp.feed_spinel_frame(&make_shared_key_gp_frame(99, 1), 3_000);
        let znp = decode_znp(&ncp.drain_znp_tx());
        assert!(
            znp.iter()
                .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG),
            "initial shared-NWK-key GP frame FC=99 must be accepted"
        );
        ncp.flush_persistence(4_000);

        // Send ZCL GP Pairing (cluster 0x0021, cmd 0x01, RemoveGPD=1, AppID=0, src_id).
        let mut zcl = vec![0x09, 0x01, 0x01, 0x10, 0x00, 0x00];
        zcl.extend_from_slice(&gpd_src_id.to_le_bytes());
        let af_req = AfDataRequest {
            dst_addr: 0xFFFD,
            dst_endpoint: 242,
            src_endpoint: 242,
            cluster_id: 0x0021,
            trans_id: 1,
            options: 0,
            radius: 30,
            data: zcl,
        };
        ncp.feed_znp_bytes(&af_req.to_frame().encode(), 5_000);
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();

        // Deliberately do NOT call flush_persistence(): RemoveGPD=1 must have persisted immediately.
        nv = ncp.server().nv().clone();
    }

    // Boot 2: restore from NV; because RemoveGPD=1 persisted the replay removal immediately,
    // FC=99 must now be accepted as a freshly commissioned GPD.
    let mut ncp2 = ZigbeeNcp::new(nv, COORD_IEEE, Some([0x99; 32]));
    form_network(&mut ncp2, 0x1A62, 10_000);

    let _ = ncp2.feed_spinel_frame(&make_shared_key_gp_frame(99, 2), 11_000);
    let znp_after_remove = decode_znp(&ncp2.drain_znp_tx());
    assert!(
        znp_after_remove
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG),
        "shared-NWK-key GP replay removal from RemoveGPD=1 must persist immediately across reboot"
    );
}

#[test]
fn live_nv_read_and_len_overlays_short_circuit_nv_store() {
    struct CountingNv {
        inner: InMemoryNvStore,
        get_calls: Rc<Cell<usize>>,
        get_into_calls: Rc<Cell<usize>>,
        len_calls: Rc<Cell<usize>>,
    }

    impl NvStore for CountingNv {
        fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
            self.get_calls.set(self.get_calls.get() + 1);
            self.inner.get(sys_id, item_id, sub_id)
        }
        fn get_into(&self, sys_id: u8, item_id: u16, sub_id: u16, out: &mut [u8]) -> Option<usize> {
            self.get_into_calls.set(self.get_into_calls.get() + 1);
            self.inner.get_into(sys_id, item_id, sub_id, out)
        }
        fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
            self.inner.set(sys_id, item_id, sub_id, value);
        }
        fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
            self.inner.delete(sys_id, item_id, sub_id)
        }
        fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
            self.len_calls.set(self.len_calls.get() + 1);
            self.inner.len(sys_id, item_id, sub_id)
        }
    }

    let get_calls = Rc::new(Cell::new(0));
    let get_into_calls = Rc::new(Cell::new(0));
    let len_calls = Rc::new(Cell::new(0));
    let nv = CountingNv {
        inner: InMemoryNvStore::new(),
        get_calls: get_calls.clone(),
        get_into_calls: get_into_calls.clone(),
        len_calls: len_calls.clone(),
    };
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some([0x55; 32]));
    form_network(&mut ncp, 0x1A62, 1_000);

    // Reset all NV read counters after network formation.
    get_calls.set(0);
    get_into_calls.set(0);
    len_calls.set(0);

    let frames: Vec<MtFrame> = vec![
        SysNvReadReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_ADDRMGR,
            sub_id: 0,
            offset: 0,
            len: 11,
        }
        .to_frame(),
        SysNvReadReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_TCLK_TABLE,
            sub_id: 0,
            offset: 0,
            len: 19,
        }
        .to_frame(),
        SysNvReadReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_APS_KEY_DATA_TABLE,
            sub_id: 0,
            offset: 0,
            len: 24,
        }
        .to_frame(),
        SysNvReadReq {
            sys_id: NV_SYS_ID_OSAL,
            item_id: NV_APS_LINK_KEY_TABLE,
            sub_id: NV_OSAL_SUB_ID,
            offset: 0,
            len: 32,
        }
        .to_frame(),
        SysOsalNvReadReq {
            id: NV_APS_LINK_KEY_TABLE,
            offset: 0,
        }
        .to_frame(),
        SysOsalNvReadExtReq {
            id: NV_APS_LINK_KEY_TABLE,
            offset: 0,
        }
        .to_frame(),
        SysNvKeyReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_ADDRMGR,
            sub_id: 0,
        }
        .to_frame(sys_cmd::NV_LENGTH),
        SysNvKeyReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_TCLK_TABLE,
            sub_id: 0,
        }
        .to_frame(sys_cmd::NV_LENGTH),
        SysNvKeyReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_APS_KEY_DATA_TABLE,
            sub_id: 0,
        }
        .to_frame(sys_cmd::NV_LENGTH),
        SysNvKeyReq {
            sys_id: NV_SYS_ID_OSAL,
            item_id: NV_APS_LINK_KEY_TABLE,
            sub_id: NV_OSAL_SUB_ID,
        }
        .to_frame(sys_cmd::NV_LENGTH),
        SysOsalNvLengthReq {
            id: NV_APS_LINK_KEY_TABLE,
        }
        .to_frame(),
    ];

    for (i, frame) in frames.iter().enumerate() {
        ncp.feed_znp_bytes(&frame.encode(), 10_000 + i as u64 * 100);
    }

    let responses = decode_znp(&ncp.drain_znp_tx());
    assert_eq!(responses.len(), frames.len());
    // First 6 are read SRSPs: status == Success.
    for (idx, rsp) in responses.iter().take(6).enumerate() {
        assert_eq!(
            rsp.payload[0],
            ZnpStatus::Success.as_u8(),
            "overlay read response #{idx} must succeed"
        );
    }
    // Last 5 are length SRSPs: 11, 19, 24, 2 + 64*5 = 322, 322.
    assert_eq!(
        u32::from_le_bytes(responses[6].payload[..4].try_into().unwrap()),
        11
    );
    assert_eq!(
        u32::from_le_bytes(responses[7].payload[..4].try_into().unwrap()),
        19
    );
    assert_eq!(
        u32::from_le_bytes(responses[8].payload[..4].try_into().unwrap()),
        24
    );
    assert_eq!(
        u32::from_le_bytes(responses[9].payload[..4].try_into().unwrap()),
        322
    );
    assert_eq!(
        u16::from_le_bytes(responses[10].payload[..2].try_into().unwrap()),
        322
    );

    assert_eq!(
        get_calls.get(),
        0,
        "live NV overlays must short-circuit before NvStore::get"
    );
    assert_eq!(
        get_into_calls.get(),
        0,
        "live NV overlays must short-circuit before NvStore::get_into"
    );
    assert_eq!(
        len_calls.get(),
        0,
        "live NV overlays must short-circuit before NvStore::len"
    );
}
