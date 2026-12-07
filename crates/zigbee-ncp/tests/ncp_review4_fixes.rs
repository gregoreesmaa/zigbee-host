//! Targeted regression tests for Round 1 Review fixes in `zigbee-ncp`:
//! 1. `NV_NIB` backup restore (`channel`, `pan_id`, `extended_pan_id`) + `EX_ADDRMGR` import &
//!    `SYS_NV_READ` / `SYS_NV_LENGTH` live overlay + `keySeqNum` preservation.
//! 2. `SYS_RESET_REQ` with `clear_state` / `clear_config` deleting `NV_ITEM_HOST_SNAPSHOT` &
//!    clearing RAM tables while preserving `NV_ITEM_HOST_FC` monotonicity.
//! 3. Fallible `NvStore::try_set` preventing `persisted_nwk_fc` advancement on NV write failure
//!    and blocking secured TX before risking CCM* nonce reuse.
//! 4. Green Power `SecLevel 3` without key emitting `GP Commissioning Notification (0x04)` with
//!    `SecurityProcessingFailed = 1` + 4-byte MIC, and with provisioned key via `GP_SEC_RSP`
//!    verifying CCM* + replay protection.
//! 5. Inter-PAN channel gating pausing normal `flush_host_spinel()` while off-channel.

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::green_power::{encrypt_gp_frame_into, GpAppId, GpDirection, GpFrame, GpFrameType};
use zigbee_host::{GpSecurityLevel, SNAPSHOT_FC_SAFETY_JUMP};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::nv::{
    EX_ADDRMGR, EX_NWK_SEC_MATERIAL_TABLE, NV_EXTENDED_PAN_ID, NV_NIB, NV_NWK_ACTIVE_KEY_INFO,
    NV_OSAL_SUB_ID, NV_PANID, NV_PRECFGKEY, NV_STARTUP_OPTION, NV_SYS_ID_OSAL, NV_SYS_ID_ZSTACK,
};
use zigbee_znp::{
    af_cmd, bdb_mode, gp_cmd, sys_cmd, AfDataConfirm, AfDataRequest, AfIncomingMsg,
    AfInterPanCtlReq, AfRegisterReq, AppCnfBdbStartCommissioningReq, InMemoryNvStore,
    InterPanCtlCmd, MtFrame, MtFrameDecoder, MtSubsys, NvStore, SysNvReadReq, SysResetReq,
    ZnpStatus,
};

const NV_ITEM_HOST_FC: u16 = 0x0003;

const COORD_IEEE: u64 = 0x0012_4B00_2400_5555;
const TEST_TCLK_SEED: [u8; 32] = [0x42; 32];
const TEST_NWK_KEY: [u8; 16] = [
    0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0, 0x01,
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
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame()
        .encode(),
        now_us,
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
}

#[test]
fn nv_nib_ex_addrmgr_backup_restore_and_sys_nv_read_overlay() {
    let mut nv = InMemoryNvStore::new();
    let mut nib = [0u8; 110];
    nib[22] = 20; // channel 20
    nib[33..35].copy_from_slice(&0x4242u16.to_le_bytes());
    nib[36..40].copy_from_slice(&(1u32 << 20).to_le_bytes());
    let ext_pan = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    nib[53..61].copy_from_slice(&ext_pan);
    nv.set_osal(NV_NIB, &nib);

    let mut active_info = [0u8; 17];
    active_info[0] = 0x03; // keySeqNum
    active_info[1..17].copy_from_slice(&TEST_NWK_KEY);
    nv.set_osal(NV_NWK_ACTIVE_KEY_INFO, &active_info);

    // Seed two EX_ADDRMGR backup entries at sub_id 0 and 1.
    let dev0_ieee: u64 = 0x0015_8D00_0000_0001;
    let dev1_ieee: u64 = 0x0015_8D00_0000_0002;
    let mut rec0 = [0u8; 11];
    rec0[0] = 0x01;
    rec0[1..3].copy_from_slice(&0x1111u16.to_le_bytes());
    rec0[3..11].copy_from_slice(&dev0_ieee.to_le_bytes());
    nv.set(NV_SYS_ID_ZSTACK, EX_ADDRMGR, 0, &rec0);

    let mut rec1 = [0u8; 11];
    rec1[0] = 0x01;
    rec1[1..3].copy_from_slice(&0x2222u16.to_le_bytes());
    rec1[3..11].copy_from_slice(&dev1_ieee.to_le_bytes());
    nv.set(NV_SYS_ID_ZSTACK, EX_ADDRMGR, 1, &rec1);

    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    assert_eq!(ncp.server().channel(), 20);
    assert_eq!(ncp.server().pan_id(), 0x4242);
    assert_eq!(ncp.server().extended_pan_id(), ext_pan);

    form_network(&mut ncp, 1_000);
    let host = ncp.host().expect("host formed");
    assert_eq!(host.config().channel, 20);
    assert_eq!(host.config().pan_id, 0x4242);
    assert_eq!(host.ieee_to_short(dev0_ieee), Some(0x1111));
    assert_eq!(host.ieee_to_short(dev1_ieee), Some(0x2222));
    assert_eq!(
        ncp.server().nv().get_osal(NV_NWK_ACTIVE_KEY_INFO).unwrap()[0],
        0x03
    );

    // Add a third live device in RAM only (not in raw EX_ADDRMGR NV).
    let dev2_ieee: u64 = 0x0015_8D00_0000_0003;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(0x3333, dev2_ieee, None);

    // Verify SYS_NV_READ on EX_ADDRMGR sub_id=2 overlays the live device entry.
    let read_req = SysNvReadReq {
        sys_id: NV_SYS_ID_ZSTACK,
        item_id: EX_ADDRMGR,
        sub_id: 2,
        offset: 0,
        len: 11,
    };
    ncp.feed_znp_bytes(&read_req.to_frame().encode(), 2_000);
    let frames = decode_znp(&ncp.drain_znp_tx());
    let rsp = frames
        .iter()
        .find(|f| f.subsys == MtSubsys::Sys && f.cmd1 == sys_cmd::NV_READ)
        .expect("NV_READ SRSP");
    assert_eq!(rsp.payload[0], ZnpStatus::Success.as_u8());
    assert_eq!(rsp.payload[1], 11);
    assert_eq!(rsp.payload[2], 0x01); // user
    let overlay_short = u16::from_le_bytes([rsp.payload[3], rsp.payload[4]]);
    let overlay_ieee = u64::from_le_bytes(rsp.payload[5..13].try_into().unwrap());
    assert_eq!(overlay_short, 0x3333);
    assert_eq!(overlay_ieee, dev2_ieee);

    // Verify SYS_NV_LENGTH on EX_ADDRMGR for an index beyond virtual defaults (sub_id=16)
    // works when enough live devices exist.
    for i in 3u16..18 {
        ncp.host_mut().unwrap().import_backup_device(
            0x4000 + i,
            0x0015_8D00_0001_0000 + u64::from(i),
            None,
        );
    }
    let mut len_payload = Vec::with_capacity(5);
    len_payload.push(NV_SYS_ID_ZSTACK);
    len_payload.extend_from_slice(&EX_ADDRMGR.to_le_bytes());
    len_payload.extend_from_slice(&16u16.to_le_bytes());
    ncp.feed_znp_bytes(
        &MtFrame::sreq(MtSubsys::Sys, sys_cmd::NV_LENGTH, len_payload).encode(),
        3_000,
    );
    let len_frames = decode_znp(&ncp.drain_znp_tx());
    let len_rsp = len_frames
        .iter()
        .find(|f| f.subsys == MtSubsys::Sys && f.cmd1 == sys_cmd::NV_LENGTH)
        .expect("NV_LENGTH SRSP");
    assert_eq!(
        u32::from_le_bytes(len_rsp.payload[..4].try_into().unwrap()),
        11
    );
}

#[test]
fn sys_reset_req_clear_state_and_clear_config_delete_snapshot_and_ram_tables() {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    form_network(&mut ncp, 1_000);

    // Register a device & verify internal snapshot exists.
    ncp.server_mut()
        .register_device_addr(0x0015_8D00_0000_00AAu64.to_le_bytes(), 0x1234);
    assert!(ncp.server().nv().exists(0xFE, 0x0001, 0x0000));
    assert!(ncp.server().nv().exists(0xFE, NV_ITEM_HOST_FC, 0x0000));

    // Set clear_state (bit 1 = 0x02) and issue SYS_RESET_REQ.
    ncp.server_mut()
        .nv_mut()
        .set_osal(NV_STARTUP_OPTION, &[0x02]);
    ncp.feed_znp_bytes(&SysResetReq { reset_type: 1 }.to_frame().encode(), 2_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    assert!(
        !ncp.server().nv().exists(0xFE, 0x0001, 0x0000),
        "clear_state must delete NV_ITEM_HOST_SNAPSHOT"
    );
    assert!(
        ncp.server().nv().exists(0xFE, NV_ITEM_HOST_FC, 0x0000),
        "clear_state must preserve NV_ITEM_HOST_FC for monotonicity"
    );
    assert!(
        ncp.server()
            .nv()
            .exists(NV_SYS_ID_OSAL, NV_PRECFGKEY, NV_OSAL_SUB_ID),
        "clear_state alone must preserve NV_PRECFGKEY"
    );

    // Re-form, then test clear_config (bit 0 = 0x01).
    form_network(&mut ncp, 3_000);
    ncp.server_mut()
        .nv_mut()
        .set_osal(NV_STARTUP_OPTION, &[0x01]);
    ncp.feed_znp_bytes(&SysResetReq { reset_type: 1 }.to_frame().encode(), 4_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    assert!(!ncp
        .server()
        .nv()
        .exists(NV_SYS_ID_OSAL, NV_PRECFGKEY, NV_OSAL_SUB_ID));
    assert!(!ncp
        .server()
        .nv()
        .exists(NV_SYS_ID_OSAL, NV_NWK_ACTIVE_KEY_INFO, NV_OSAL_SUB_ID));
    assert!(!ncp
        .server()
        .nv()
        .exists(NV_SYS_ID_OSAL, NV_PANID, NV_OSAL_SUB_ID));
    assert!(!ncp
        .server()
        .nv()
        .exists(NV_SYS_ID_OSAL, NV_EXTENDED_PAN_ID, NV_OSAL_SUB_ID));
    assert!(!ncp
        .server()
        .nv()
        .exists(NV_SYS_ID_OSAL, NV_NIB, NV_OSAL_SUB_ID));
    assert!(!ncp
        .server()
        .nv()
        .exists(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0));
    assert!(!ncp.server().nv().exists(0xFE, 0x0001, 0x0000));
}

struct FailingNvStore {
    inner: InMemoryNvStore,
    fail_writes: bool,
}

impl NvStore for FailingNvStore {
    fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
        self.inner.get(sys_id, item_id, sub_id)
    }
    fn get_into(&self, sys_id: u8, item_id: u16, sub_id: u16, out: &mut [u8]) -> Option<usize> {
        self.inner.get_into(sys_id, item_id, sub_id, out)
    }
    fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
        let _ = self.try_set(sys_id, item_id, sub_id, value);
    }
    fn try_set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) -> bool {
        if self.fail_writes {
            return false;
        }
        self.inner.set(sys_id, item_id, sub_id, value);
        true
    }
    fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        self.inner.delete(sys_id, item_id, sub_id)
    }
    fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
        self.inner.len(sys_id, item_id, sub_id)
    }
}

#[test]
fn fallible_nv_try_set_prevents_fc_watermark_advancement_and_blocks_nonce_reuse() {
    let mut inner = InMemoryNvStore::new();
    inner.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let nv = FailingNvStore {
        inner,
        fail_writes: false,
    };
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    form_network(&mut ncp, 1_000);

    let initial_fc_bytes = ncp
        .server()
        .nv()
        .get(0xFE, NV_ITEM_HOST_FC, 0x0000)
        .unwrap();

    // Simulate NV flash failure.
    ncp.server_mut().nv_mut().fail_writes = true;

    // Advance NWK FC by SNAPSHOT_FC_SAFETY_JUMP via direct unicast sends/allocations.
    for _ in 0..SNAPSHOT_FC_SAFETY_JUMP {
        let _ = ncp.host_mut().unwrap().next_nwk_frame_counter();
    }
    // Tick tries to persist FC, but try_set returns false -> persisted watermark must NOT advance.
    ncp.tick(10_000);
    assert_eq!(
        ncp.server()
            .nv()
            .get(0xFE, NV_ITEM_HOST_FC, 0x0000)
            .unwrap(),
        initial_fc_bytes
    );

    // Next secured AF_DATA_REQUEST must fail cleanly instead of risking nonce reuse.
    let req = AfDataRequest {
        dst_addr: 0x1234,
        dst_endpoint: 1,
        src_endpoint: 1,
        cluster_id: 0x0006,
        trans_id: 7,
        options: 0,
        radius: 30,
        data: vec![0x01, 0x01, 0x01],
    };
    ncp.feed_znp_bytes(&req.to_frame().encode(), 20_000);
    let znp = decode_znp(&ncp.drain_znp_tx());
    let cnf = znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM)
        .expect("AF_DATA_CONFIRM");
    let decoded = AfDataConfirm::decode(&cnf.payload).unwrap();
    assert_eq!(decoded.status, ZnpStatus::Failure.as_u8());
    assert_eq!(decoded.trans_id, 7);
}

fn wrap_gp_mac_spinel(gp_nwk: &[u8], seq_num: u8) -> Vec<u8> {
    let mac = FrameBuilder {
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
        seq_num: Some(seq_num),
        dst_pan_id: Some(0xFFFF),
        dst_addr: Addr::Short(0xFFFF),
        src_pan_id: None,
        src_addr: Addr::None,
        aux_security: None,
        header_ies: &[],
        payload: gp_nwk,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(&mac, &mut psdu).unwrap();
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: &psdu[..psdu_len],
    };
    let mut out = [0u8; MAX_PSDU_LEN + 16];
    let n = encode_spinel_frame(&sp, &mut out).unwrap();
    out[..n].to_vec()
}

#[test]
fn green_power_sec_level_3_unknown_key_vs_valid_key_and_replay_protection() {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    form_network(&mut ncp, 1_000);

    let gpd_src_id: u32 = 0x1122_3344;
    let gpd_key: [u8; 16] = [
        0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE,
        0xCF,
    ];
    let gp_frame = GpFrame {
        nwk_fcf: 0x8C,
        frame_type: GpFrameType::Data,
        auto_commissioning: false,
        ext_nwk_fcf_present: true,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        security_key: false,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: Some(gpd_src_id),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: Some(42),
        command_id: 0x22, // Toggle
        command_payload: &[0xAB, 0xCD],
        mic: None,
        payload_offset: 0,
    };
    let mut gp_nwk = [0u8; 64];
    let gp_len = encrypt_gp_frame_into(&gp_frame, &gpd_key, &mut gp_nwk).unwrap();
    let expected_mic: [u8; 4] = gp_nwk[gp_len - 4..gp_len].try_into().unwrap();
    let sp_frame = wrap_gp_mac_spinel(&gp_nwk[..gp_len], 9);

    // Enable GP Proxy Commissioning Mode (14-0563-19 §A.3.3.5.3, cmd 0x02, Action=Enter)
    // so unknown-key frames are forwarded as GP Commissioning Notification (0x04).
    ncp.feed_znp_bytes(
        &AfDataRequest {
            dst_addr: 0xFFFD,
            dst_endpoint: 242,
            src_endpoint: 242,
            cluster_id: 0x0021,
            trans_id: 1,
            options: 0,
            radius: 30,
            data: vec![0x19, 0x01, 0x02, 0x01],
        }
        .to_frame()
        .encode(),
        4_000,
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // 1. Without a provisioned key: must emit GP Commissioning Notification (0x04)
    // with SecurityProcessingFailed = 1 (bit 9) and 4-byte SecurityMIC appended.
    ncp.feed_spinel_frame(&sp_frame, 5_000).unwrap();
    let znp = decode_znp(&ncp.drain_znp_tx());
    let af_frame = znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
        .expect("expected GP Commissioning Notification AF_INCOMING_MSG");
    let af = AfIncomingMsg::decode(&af_frame.payload).unwrap();
    assert_eq!(
        af.data[2], 0x04,
        "must emit GP Commissioning Notification 0x04"
    );
    let opts = u16::from_le_bytes([af.data[3], af.data[4]]);
    assert_ne!(
        opts & (1 << 9),
        0,
        "SecurityProcessingFailed (bit 9) must be set when key is unknown"
    );
    assert_eq!(
        &af.data[af.data.len() - 4..],
        &expected_mic,
        "4-byte SecurityMIC must be appended"
    );

    // 2. Provision the GP key via MT GP_SEC_RSP (subsys=Gp, cmd1=0x02).
    let mut sec_rsp = vec![0u8; 38];
    sec_rsp[0] = 0x00; // GP_SEC_RSP_MATCH
    sec_rsp[3..7].copy_from_slice(&gpd_src_id.to_le_bytes());
    sec_rsp[18..34].copy_from_slice(&gpd_key);
    ncp.feed_znp_bytes(
        &MtFrame::sreq(MtSubsys::Gp, gp_cmd::SEC_RSP, sec_rsp).encode(),
        6_000,
    );
    let _ = ncp.drain_znp_tx();

    // 3a. During commissioning mode, explicit-key decrypt failure falls through to
    // GP Commissioning Notification (0x04) with SecurityProcessingFailed=1 and does NOT
    // advance replay state.
    let mut tampered = gp_nwk[..gp_len].to_vec();
    tampered[gp_len - 1] ^= 0xFF;
    ncp.feed_spinel_frame(&wrap_gp_mac_spinel(&tampered, 10), 6_500)
        .unwrap();
    let comm_tampered_znp = decode_znp(&ncp.drain_znp_tx());
    let comm_af = comm_tampered_znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
        .expect("during commissioning, explicit-key decrypt failure must forward 0x04");
    let comm_af = AfIncomingMsg::decode(&comm_af.payload).unwrap();
    assert_eq!(comm_af.data[2], 0x04);
    let comm_opts = u16::from_le_bytes([comm_af.data[3], comm_af.data[4]]);
    assert_ne!(
        comm_opts & (1 << 9),
        0,
        "SecurityProcessingFailed must be set"
    );

    // Exit GP Proxy Commissioning Mode (Action=Exit) before testing operational mode drop.
    ncp.feed_znp_bytes(
        &AfDataRequest {
            dst_addr: 0xFFFD,
            dst_endpoint: 242,
            src_endpoint: 242,
            cluster_id: 0x0021,
            trans_id: 2,
            options: 0,
            radius: 30,
            data: vec![0x19, 0x02, 0x02, 0x00],
        }
        .to_frame()
        .encode(),
        6_800,
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // 3b. In operational mode, tampered MIC must be DROPPED and must NOT advance replay counter.
    ncp.feed_spinel_frame(&wrap_gp_mac_spinel(&tampered, 11), 7_000)
        .unwrap();
    let tampered_znp = decode_znp(&ncp.drain_znp_tx());
    assert!(
        !tampered_znp
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG),
        "tampered GP frame must be dropped in operational mode"
    );

    // 4. Valid SecLevel 3 frame must decrypt, verify CCM*, and emit GP Notification (0x00).
    ncp.feed_spinel_frame(&sp_frame, 8_000).unwrap();
    let valid_znp = decode_znp(&ncp.drain_znp_tx());
    let af_ok = valid_znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
        .expect("expected decrypted GP Notification");
    let af_ok = AfIncomingMsg::decode(&af_ok.payload).unwrap();
    assert_eq!(af_ok.data[2], 0x00, "must emit GP Notification 0x00");
    // [fcf(1), seq(1), cmd(1), opts(2), src_id(4), sec_fc(4), gpd_cmd_id(1), payload_len(1), payload(2)]
    assert_eq!(af_ok.data[13], 0x22, "decrypted command_id");
    assert_eq!(af_ok.data[14], 2, "decrypted payload length");
    assert_eq!(&af_ok.data[15..17], &[0xAB, 0xCD], "decrypted payload");

    // 5. Replaying the exact same frame must be rejected by GpReplayTable.
    ncp.feed_spinel_frame(&sp_frame, 9_000).unwrap();
    let replay_znp = decode_znp(&ncp.drain_znp_tx());
    assert!(
        !replay_znp
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG),
        "replayed GP frame must be dropped"
    );
}

#[test]
fn interpan_channel_gating_pauses_normal_host_spinel_flush() {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    form_network(&mut ncp, 1_000);

    // Register EP 12 for Inter-PAN.
    ncp.feed_znp_bytes(
        &AfRegisterReq {
            endpoint: 12,
            app_prof_id: 0xC05E,
            app_device_id: 0x0000,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![0x1000],
            out_clusters: vec![0x1000],
        }
        .to_frame()
        .encode(),
        2_000,
    );
    let _ = ncp.drain_znp_tx();

    // Switch off-channel to ch 11 for Inter-PAN scan.
    ncp.feed_znp_bytes(
        &AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Set.as_u8(),
            data: [11, 0, 0, 0],
            data_len: 1,
        }
        .to_frame()
        .encode(),
        3_000,
    );
    let _ = ncp.drain_znp_tx();
    let set_ch = ncp.drain_spinel_tx();
    assert_eq!(set_ch.len(), 1);
    assert_eq!(
        decode_spinel_frame(&set_ch[0]).unwrap().prop,
        Some(SpinelProp::PhyChan)
    );

    // Advance tick past 15 s Link Status interval and enqueue an intra-PAN unicast:
    // NO normal Spinel frames may leak while off-channel!
    ncp.tick(30_000_000);
    ncp.feed_znp_bytes(
        &AfDataRequest {
            dst_addr: 0x1234,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: 0x0006,
            trans_id: 1,
            options: 0,
            radius: 30,
            data: vec![0x01, 0x01, 0x01],
        }
        .to_frame()
        .encode(),
        30_001_000,
    );
    let _ = ncp.drain_znp_tx();
    assert!(
        ncp.drain_spinel_tx().is_empty(),
        "normal intra-PAN Spinel TX must be gated while Inter-PAN channel is active"
    );

    // An actual Inter-PAN frame (dst_endpoint = 0xFE) MUST still transmit on ch 11.
    ncp.feed_znp_bytes(
        &AfDataRequest {
            dst_addr: 0xFFFF,
            dst_endpoint: 0xFE,
            src_endpoint: 12,
            cluster_id: 0x1000,
            trans_id: 2,
            options: 0,
            radius: 1,
            data: vec![0x11, 0x01, 0x00, 0x78, 0x56, 0x34, 0x12, 0x02, 0x12],
        }
        .to_frame()
        .encode(),
        30_002_000,
    );
    let _ = ncp.drain_znp_tx();
    let ip_tx = ncp.drain_spinel_tx();
    assert_eq!(
        ip_tx.len(),
        1,
        "Inter-PAN TX must still transmit while off-channel"
    );

    // Clear Inter-PAN channel -> PhyChan(15) restored, and normal tick flushes queued intra-PAN TX.
    ncp.feed_znp_bytes(
        &AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Clr.as_u8(),
            data: [0; 4],
            data_len: 0,
        }
        .to_frame()
        .encode(),
        30_003_000,
    );
    let _ = ncp.drain_znp_tx();
    let clr_sp = ncp.drain_spinel_tx();
    assert_eq!(clr_sp.len(), 1);
    assert_eq!(decode_spinel_frame(&clr_sp[0]).unwrap().payload, &[15]);

    ncp.tick(30_050_000);
    assert!(
        !ncp.drain_spinel_tx().is_empty(),
        "normal Spinel flushing must resume after Inter-PAN channel is cleared"
    );
}
