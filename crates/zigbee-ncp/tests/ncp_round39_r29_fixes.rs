//! Targeted regression tests for Round 29 consolidated audit fixes in `zigbee-ncp` and `zigbee-znp`
//! (`HH7-1`, `HH8-1`).

#![forbid(unsafe_code)]

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::green_power::{
    encrypt_gp_frame_into, GpAppId, GpDirection, GpFrame, GpFrameType, GpSecurityLevel,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    af_cmd, bdb_mode, gp_cmd, sys_cmd, AppCnfBdbSetChannelReq, AppCnfBdbStartCommissioningReq,
    InMemoryNvStore, MtFrame, MtFrameDecoder, MtSubsys, NvStore, SysOsalNvWriteReq,
    SysSetExtAddrReq, ZnpServer, ZnpStatus, NV_PANID, NV_PRECFGKEY,
};

const COORD_IEEE: u64 = 0x0012_4B00_14A5_0029;
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 20;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x29,
];

fn decode_znp(raw_frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in raw_frames {
        out.extend(dec.feed(raw));
    }
    out
}

fn form_network<N: NvStore>(ncp: &mut ZigbeeNcp<N>, now_us: u64) {
    ncp.feed_znp_bytes(
        &SysOsalNvWriteReq {
            id: NV_PRECFGKEY,
            offset: 0,
            value: TEST_NWK_KEY.to_vec(),
        }
        .to_frame()
        .encode(),
        now_us,
    );
    ncp.feed_znp_bytes(
        &SysOsalNvWriteReq {
            id: NV_PANID,
            offset: 0,
            value: TEST_PAN_ID.to_le_bytes().to_vec(),
        }
        .to_frame()
        .encode(),
        now_us + 1_000,
    );
    ncp.feed_znp_bytes(
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << TEST_CHANNEL,
        }
        .to_frame()
        .encode(),
        now_us + 2_000,
    );
    ncp.feed_znp_bytes(
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame()
        .encode(),
        now_us + 3_000,
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
}

fn wrap_gp_mac_spinel(gp_payload: &[u8], seq: u8) -> Vec<u8> {
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(
        &FrameBuilder {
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
            payload: gp_payload,
        },
        &mut psdu,
    )
    .unwrap();
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: &psdu[..len],
    };
    let mut out = vec![0u8; len + 16];
    let n = encode_spinel_frame(&sp, &mut out).unwrap();
    out.truncate(n);
    out
}

/// HH7-1: Shared Green Power `SecurityKeyType` (`1`, `2`, `3`) provisioned via `GP_SEC_RSP`,
/// verified on GP RX, or restored from NV snapshot must NOT be pinned as `is_individual = true` in
/// `GpReplayTable`, so upgrading to an individual key (`4`/`7`) with a lower FC succeeds and
/// shared-key entries never block individual-key pinning.
#[test]
fn hh7_1_gp_shared_key_types_not_pinned_as_individual() {
    let nv = InMemoryNvStore::new();
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some([0x29; 32]));
    form_network(&mut ncp, 100_000);

    let gpd_src_id = 0x0102_0304u32;
    let shared_group_key = [0x42u8; 16];
    let individual_key = [0x99u8; 16];

    // 1. Provision GPD with shared key_type = 2 (GPD Group key) and high FC = 5000 via GP_SEC_RSP.
    let mut sec_rsp = vec![0u8; 38];
    sec_rsp[0] = 0x00; // Status = Success
    sec_rsp[2] = 0x00; // AppId = SrcId
    sec_rsp[3..7].copy_from_slice(&gpd_src_id.to_le_bytes());
    sec_rsp[16] = 0x03; // SecurityLevel = 3
    sec_rsp[17] = 0x02; // SecurityKeyType = 2 (shared GPD Group key)
    sec_rsp[18..34].copy_from_slice(&shared_group_key);
    sec_rsp[34..38].copy_from_slice(&5000u32.to_le_bytes());
    ncp.feed_znp_bytes(
        &MtFrame::sreq(MtSubsys::Gp, gp_cmd::SEC_RSP, sec_rsp).encode(),
        200_000,
    );
    let _ = ncp.drain_znp_tx();

    // 2. Receive a GP frame decrypted with shared key_type = 2 at FC = 5001 (must succeed and stay shared).
    let gp_shared = GpFrame {
        nwk_fcf: 0,
        frame_type: GpFrameType::Data,
        ext_nwk_fcf_present: true,
        auto_commissioning: false,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        security_key: false,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: Some(gpd_src_id),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: Some(5001),
        command_id: 0x20,
        command_payload: &[],
        mic: None,
        payload_offset: 0,
    };
    let mut buf = [0u8; 64];
    let n = encrypt_gp_frame_into(&gp_shared, &shared_group_key, &mut buf).unwrap();
    ncp.feed_spinel_frame(&wrap_gp_mac_spinel(&buf[..n], 1), 300_000)
        .unwrap();
    let znp = decode_znp(&ncp.drain_znp_tx());
    assert!(
        znp.iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG),
        "HH7-1: shared key_type=2 GP frame at FC=5001 must be accepted"
    );

    // 3. Reboot NCP from persisted NV snapshot and verify restored shared key_type=2 is STILL NOT pinned
    //    as individual: upgrading the same GPD to individual key_type=4 with lower FC=10 must succeed!
    let persisted_nv = ncp.server().nv().clone();
    let mut ncp2 = ZigbeeNcp::new(persisted_nv, COORD_IEEE, Some([0x29; 32]));
    form_network(&mut ncp2, 400_000);

    // Send an individual-key GP_SEC_RSP with key_type=4 and FC=10 (same key bytes to test
    // seed_last_fc_ep_with_key_type upgrade without key-rotation wipe, plus a fresh individual key RX).
    let mut sec_rsp_upgrade = vec![0u8; 38];
    sec_rsp_upgrade[0] = 0x00;
    sec_rsp_upgrade[2] = 0x00;
    sec_rsp_upgrade[3..7].copy_from_slice(&gpd_src_id.to_le_bytes());
    sec_rsp_upgrade[16] = 0x03;
    sec_rsp_upgrade[17] = 0x04; // SecurityKeyType = 4 (Individual OOB key)
    sec_rsp_upgrade[18..34].copy_from_slice(&shared_group_key);
    sec_rsp_upgrade[34..38].copy_from_slice(&10u32.to_le_bytes());
    ncp2.feed_znp_bytes(
        &MtFrame::sreq(MtSubsys::Gp, gp_cmd::SEC_RSP, sec_rsp_upgrade).encode(),
        500_000,
    );
    let _ = ncp2.drain_znp_tx();

    // If restored entry had been wrongly pinned as is_individual=true, seed_last_fc_ep_with_key_type
    // would have kept last_fc=5001 and rejected FC=11! With HH7-1 + HH7-2, FC=11 is accepted.
    let gp_ind = GpFrame {
        security_key: true,
        sec_frame_counter: Some(11),
        ..gp_shared
    };
    let n2 = encrypt_gp_frame_into(&gp_ind, &shared_group_key, &mut buf).unwrap();
    ncp2.feed_spinel_frame(&wrap_gp_mac_spinel(&buf[..n2], 2), 600_000)
        .unwrap();
    let znp2 = decode_znp(&ncp2.drain_znp_tx());
    assert!(
        znp2.iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG),
        "HH7-1 + HH7-2: restored shared key_type=2 must not be pinned as individual; upgrade to key_type=4 with FC=11 must pass"
    );

    // Silence unused warning if any.
    let _ = individual_key;
}

/// Failing NV store used to test `HH8-1` (`SYS_SET_EXTADDR` NV write failure).
struct FailingWriteNv {
    inner: InMemoryNvStore,
    fail_writes: bool,
}

impl NvStore for FailingWriteNv {
    fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
        self.inner.get(sys_id, item_id, sub_id)
    }

    fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, data: &[u8]) {
        if !self.fail_writes {
            self.inner.set(sys_id, item_id, sub_id, data);
        }
    }

    fn try_set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, data: &[u8]) -> bool {
        if self.fail_writes {
            false
        } else {
            self.inner.try_set(sys_id, item_id, sub_id, data)
        }
    }

    fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        self.inner.delete(sys_id, item_id, sub_id)
    }

    fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
        self.inner.len(sys_id, item_id, sub_id)
    }
}

/// HH8-1: `SYS_SET_EXTADDR` must return `NvOperFailed` and preserve `self.ieee_addr` when writing
/// `NV_EXTADDR` fails.
#[test]
fn hh8_1_sys_set_extaddr_returns_nv_oper_failed_and_preserves_ieee_on_nv_error() {
    let orig_ieee = COORD_IEEE.to_le_bytes();
    let new_ieee = 0x0012_4B00_DEAD_BEEFu64.to_le_bytes();
    let nv = FailingWriteNv {
        inner: InMemoryNvStore::new(),
        fail_writes: true,
    };
    let mut server = ZnpServer::new(nv, orig_ieee);

    let req = SysSetExtAddrReq { ext_addr: new_ieee }.to_frame();
    let out = server.handle_frame(&req);
    assert_eq!(out.responses.len(), 1);
    assert_eq!(out.responses[0].subsys, MtSubsys::Sys);
    assert_eq!(out.responses[0].cmd1, sys_cmd::SET_EXTADDR);
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::NvOperFailed.as_u8()],
        "HH8-1: SYS_SET_EXTADDR must return NvOperFailed on NV write failure"
    );

    // GET_EXTADDR must still report the original IEEE address.
    let get_req = MtFrame::sreq(MtSubsys::Sys, sys_cmd::GET_EXTADDR, vec![]);
    let get_out = server.handle_frame(&get_req);
    assert_eq!(get_out.responses.len(), 1);
    assert_eq!(
        get_out.responses[0].payload,
        orig_ieee.to_vec(),
        "HH8-1: self.ieee_addr must remain unchanged when NV_EXTADDR write fails"
    );
}
