//! Regression tests for Round 2 review findings in `zigbee-ncp`:
//!
//! 1. `clear_state` / `clear_config` wipe `gp_replay` and `gp_keys` on `SYS_RESET_REQ`.
//! 2. Z2M 2.14.4 Path A (seed-derived `NV_TCLK_SEED` + `EX_TCLK_TABLE`) and Path B
//!    (`NV_APS_LINK_KEY_TABLE` -> `EX_ADDRMGR` + `EX_APS_KEY_DATA_TABLE`) link-key restore.
//! 3. Authoritative deterministic `EX_ADDRMGR` live overlay when `host.is_some()` (shadows
//!    stale raw NV, zeroes empty slots `devices.len()..64`, returns `NvOperFailed`/len 0 beyond).
//! 4. AES-CCM* nonce-reuse guard blocks both AF and ZDO TX when initial-boot `NV_ITEM_HOST_FC`
//!    persistence fails (`persisted_nwk_fc == 0 || persisted_aps_fc == 0`) and recovers when NV
//!    writes succeed again.
//! 5. `GP_SEC_RSP` & `gp_keys` support for `GpAppId::Ieee` (`app_id == 0x02`) RX decryption.

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::{
    encrypt_gp_frame_into, GpAppId, GpDirection, GpFrame, GpFrameType, GpSecurityLevel,
};
use zigbee_ncp::ncp::NV_ITEM_HOST_FC;
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    af_cmd, bdb_mode, gp_cmd, sys_cmd, zdo_cmd, AfDataConfirm, AfDataRequest, AfIncomingMsg,
    AppCnfBdbStartCommissioningReq, InMemoryNvStore, MtFrame, MtFrameDecoder, MtSubsys, NvStore,
    SysNvKeyReq, SysNvReadReq, SysOsalNvWriteReq, SysResetReq, ZnpStatus, EX_ADDRMGR,
    EX_APS_KEY_DATA_TABLE, EX_TCLK_TABLE, NV_APS_LINK_KEY_TABLE, NV_PRECFGKEY, NV_STARTUP_OPTION,
    NV_SYS_ID_ZSTACK, NV_TCLK_SEED,
};

const COORD_IEEE: u64 = 0x0012_4B00_24AA_BBCC;
const TEST_NWK_KEY: [u8; 16] = [
    0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE, 0x0F,
];
const TEST_TCLK_SEED: [u8; 32] = [0x42; 32];

fn decode_znp(frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in frames {
        out.extend(dec.feed(raw));
    }
    out
}

fn form_network<N: NvStore>(ncp: &mut ZigbeeNcp<N>, now_us: u64) {
    let start = AppCnfBdbStartCommissioningReq {
        mode: bdb_mode::NETWORK_FORMATION,
    }
    .to_frame();
    ncp.feed_znp_bytes(&start.encode(), now_us);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
}

fn wrap_gp_mac_spinel(gp_nwk: &[u8], seq_num: u8, src_ieee: Option<u64>) -> Vec<u8> {
    let (src_addr_mode, src_addr) = match src_ieee {
        Some(ieee) => (AddrMode::Extended, Addr::Extended(ieee)),
        None => (AddrMode::None, Addr::None),
    };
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
            src_addr_mode,
        },
        seq_num: Some(seq_num),
        dst_pan_id: Some(0xFFFF),
        dst_addr: Addr::Short(0xFFFF),
        src_pan_id: src_ieee.map(|_| 0xFFFF),
        src_addr,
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
fn clear_state_and_clear_config_wipe_gp_replay_and_gp_keys() {
    for startup_opt in [0x01u8, 0x02u8] {
        let mut nv = InMemoryNvStore::new();
        nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
        let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
        form_network(&mut ncp, 1_000);

        let gpd_src_id: u32 = 0x5566_7788;
        let gpd_key: [u8; 16] = [0xA1; 16];

        // Provision GP key via GP_SEC_RSP.
        let mut sec_rsp = vec![0u8; 38];
        sec_rsp[0] = 0x00;
        sec_rsp[2] = 0x00; // SrcId
        sec_rsp[3..7].copy_from_slice(&gpd_src_id.to_le_bytes());
        sec_rsp[18..34].copy_from_slice(&gpd_key);
        ncp.feed_znp_bytes(
            &MtFrame::sreq(MtSubsys::Gp, gp_cmd::SEC_RSP, sec_rsp).encode(),
            2_000,
        );
        let _ = ncp.drain_znp_tx();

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
            sec_frame_counter: Some(10),
            command_id: 0x22,
            command_payload: &[0x11],
            mic: None,
            payload_offset: 0,
        };
        let mut gp_nwk = [0u8; 64];
        let gp_len = encrypt_gp_frame_into(&gp_frame, &gpd_key, &mut gp_nwk).unwrap();
        let sp_frame = wrap_gp_mac_spinel(&gp_nwk[..gp_len], 1, None);

        // First RX decrypts to GP Notification (0x00).
        ncp.feed_spinel_frame(&sp_frame, 3_000).unwrap();
        let znp = decode_znp(&ncp.drain_znp_tx());
        let af = AfIncomingMsg::decode(
            &znp.iter()
                .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
                .expect("GP Notification")
                .payload,
        )
        .unwrap();
        assert_eq!(af.data[2], 0x00);

        // Duplicate RX is dropped by gp_replay.
        ncp.feed_spinel_frame(&sp_frame, 4_000).unwrap();
        assert!(ncp.drain_znp_tx().is_empty());

        // Reset with clear_config (0x01) or clear_state (0x02).
        ncp.feed_znp_bytes(
            &SysOsalNvWriteReq {
                id: NV_STARTUP_OPTION,
                offset: 0,
                value: vec![startup_opt],
            }
            .to_frame()
            .encode(),
            5_000,
        );
        ncp.feed_znp_bytes(&SysResetReq { reset_type: 0x01 }.to_frame().encode(), 6_000);
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();

        // Reform network.
        ncp.feed_znp_bytes(
            &SysOsalNvWriteReq {
                id: NV_PRECFGKEY,
                offset: 0,
                value: TEST_NWK_KEY.to_vec(),
            }
            .to_frame()
            .encode(),
            7_000,
        );
        form_network(&mut ncp, 8_000);

        // Enter GP Proxy Commissioning Mode (14-0563-19 §A.3.3.5.3) so the unprovisioned
        // frame emits GP Commissioning Notification (0x04) with SecurityProcessingFailed=1.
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
            8_500,
        );
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();

        // Same GP frame now has no provisioned key (gp_keys cleared) -> Commissioning Notification (0x04)
        // with SecurityProcessingFailed=1 (and not silently dropped by stale gp_replay).
        ncp.feed_spinel_frame(&sp_frame, 9_000).unwrap();
        let znp2 = decode_znp(&ncp.drain_znp_tx());
        let af2 = AfIncomingMsg::decode(
            &znp2
                .iter()
                .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
                .expect("GP Commissioning Notification after key clear")
                .payload,
        )
        .unwrap();
        assert_eq!(af2.data[2], 0x04);
        let opts = u16::from_le_bytes([af2.data[3], af2.data[4]]);
        assert_ne!(opts & (1 << 9), 0);

        // Re-provision key and re-feed the same FC=10 frame: succeeds because gp_replay was cleared!
        let mut sec_rsp2 = vec![0u8; 38];
        sec_rsp2[0] = 0x00;
        sec_rsp2[2] = 0x00;
        sec_rsp2[3..7].copy_from_slice(&gpd_src_id.to_le_bytes());
        sec_rsp2[18..34].copy_from_slice(&gpd_key);
        ncp.feed_znp_bytes(
            &MtFrame::sreq(MtSubsys::Gp, gp_cmd::SEC_RSP, sec_rsp2).encode(),
            10_000,
        );
        let _ = ncp.drain_znp_tx();

        ncp.feed_spinel_frame(&sp_frame, 11_000).unwrap();
        let znp3 = decode_znp(&ncp.drain_znp_tx());
        let af3 = AfIncomingMsg::decode(
            &znp3
                .iter()
                .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
                .expect("GP Notification accepted after replay clear")
                .payload,
        )
        .unwrap();
        assert_eq!(af3.data[2], 0x00);
    }
}

#[test]
fn backup_restore_path_a_seed_derived_tclk_and_path_b_explicit_aps_link_key() {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);

    let dev_a_ieee: u64 = 0x0015_8D00_0100_000A;
    let dev_b_ieee: u64 = 0x0015_8D00_0100_000B;
    let dev_c_ieee: u64 = 0x0015_8D00_0100_000C;

    // Seed EX_ADDRMGR[0..3].
    for (sub_id, (short, ieee)) in [
        (0x100Au16, dev_a_ieee),
        (0x100Bu16, dev_b_ieee),
        (0x100Cu16, dev_c_ieee),
    ]
    .into_iter()
    .enumerate()
    {
        let mut rec = [0u8; 11];
        rec[0] = 0x01;
        rec[1..3].copy_from_slice(&short.to_le_bytes());
        rec[3..11].copy_from_slice(&ieee.to_le_bytes());
        nv.set(NV_SYS_ID_ZSTACK, EX_ADDRMGR, sub_id as u16, &rec);
    }

    // Path A: NV_TCLK_SEED + EX_TCLK_TABLE[5] (deliberately different sub_id from EX_ADDRMGR[0]!).
    let seed: [u8; 16] = [
        0x01, 0x12, 0x23, 0x34, 0x45, 0x56, 0x67, 0x78, 0x89, 0x9A, 0xAB, 0xBC, 0xCD, 0xDE, 0xEF,
        0xF0,
    ];
    let seed_shift: u8 = 7;
    nv.set_osal(NV_TCLK_SEED, &seed);

    let mut tclk_a = [0u8; 19];
    tclk_a[0..8].copy_from_slice(&dev_a_ieee.to_le_bytes());
    tclk_a[16] = 0x02; // VERIFIED seed-derived TCLK
    tclk_a[17] = 0x02; // UNIQUE
    tclk_a[18] = seed_shift;
    nv.set(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 5, &tclk_a);

    // dev_c has keyAttributes = 0x03 (DEFAULT_KEY): must NOT be seed-derived!
    let mut tclk_c = [0u8; 19];
    tclk_c[0..8].copy_from_slice(&dev_c_ieee.to_le_bytes());
    tclk_c[16] = 0x03; // DEFAULT_KEY
    tclk_c[17] = 0x01; // GLOBAL
    tclk_c[18] = 3;
    nv.set(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 6, &tclk_c);

    // Path B: NV_APS_LINK_KEY_TABLE entry pointing ami=1 (dev_b) -> keyNvId=9 -> EX_APS_KEY_DATA_TABLE[9].
    let explicit_key_b: [u8; 16] = [
        0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10, 0x0F, 0x1E, 0x2D, 0x3C, 0x4B, 0x5A, 0x69,
        0x78,
    ];
    let mut aps_tbl = vec![0u8; 2 + 2 * 5];
    aps_tbl[0..2].copy_from_slice(&2u16.to_le_bytes());
    // Entry 0: empty slot (ami = 0xFFFE, keyNvId = 0xFFFF)
    aps_tbl[2..7].copy_from_slice(&[0xFE, 0xFF, 0xFF, 0xFF, 0x00]);
    // Entry 1: ami = 1, keyNvId = 9, authOpt = 0x02
    aps_tbl[7..9].copy_from_slice(&1u16.to_le_bytes());
    aps_tbl[9..11].copy_from_slice(&9u16.to_le_bytes());
    aps_tbl[11] = 0x02;
    nv.set_osal(NV_APS_LINK_KEY_TABLE, &aps_tbl);

    let mut key_data_9 = [0u8; 24];
    key_data_9[0..16].copy_from_slice(&explicit_key_b);
    nv.set(NV_SYS_ID_ZSTACK, EX_APS_KEY_DATA_TABLE, 9, &key_data_9);

    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    form_network(&mut ncp, 1_000);

    let host = ncp.host().expect("host formed");
    assert_eq!(host.ieee_to_short(dev_a_ieee), Some(0x100A));
    assert_eq!(host.ieee_to_short(dev_b_ieee), Some(0x100B));
    assert_eq!(host.ieee_to_short(dev_c_ieee), Some(0x100C));

    // Verify Path A derived key for dev_a.
    let dev_a_le = dev_a_ieee.to_le_bytes();
    let mut expected_a = [0u8; 16];
    for j in 0..16 {
        expected_a[j] = seed[(j + usize::from(seed_shift)) % 16] ^ dev_a_le[j % 8];
    }
    assert_eq!(host.device_link_key(dev_a_ieee), expected_a);

    // Verify Path B explicit APS link key for dev_b.
    assert_eq!(host.device_link_key(dev_b_ieee), explicit_key_b);

    // Verify dev_c (DEFAULT_KEY = 0x03) did NOT get a seed-derived key.
    let dev_c_le = dev_c_ieee.to_le_bytes();
    let mut wrong_c = [0u8; 16];
    for j in 0..16 {
        wrong_c[j] = seed[(j + 3) % 16] ^ dev_c_le[j % 8];
    }
    assert_ne!(host.device_link_key(dev_c_ieee), wrong_c);
    assert_eq!(host.device_link_key(dev_c_ieee), *b"ZigBeeAlliance09");
}

#[test]
fn authoritative_ex_addrmgr_live_overlay_shadows_stale_nv_and_zeroes_empty_slots() {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);

    let dev0_ieee: u64 = 0x0015_8D00_0200_0001;
    let dev1_ieee: u64 = 0x0015_8D00_0200_0002;

    // Seed stale raw EX_ADDRMGR at sub_id=70 before host formation.
    let mut rec70 = [0u8; 11];
    rec70[0] = 0x01;
    rec70[1..3].copy_from_slice(&0x7070u16.to_le_bytes());
    rec70[3..11].copy_from_slice(&0x0015_8D00_0200_7070u64.to_le_bytes());
    nv.set(NV_SYS_ID_ZSTACK, EX_ADDRMGR, 70, &rec70);

    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));

    // Before host formation (host.is_none()), raw NV is returned verbatim (including sub_id=70).
    let read70_before = SysNvReadReq {
        sys_id: NV_SYS_ID_ZSTACK,
        item_id: EX_ADDRMGR,
        sub_id: 70,
        offset: 0,
        len: 11,
    };
    ncp.feed_znp_bytes(&read70_before.to_frame().encode(), 500);
    let rsp_before = decode_znp(&ncp.drain_znp_tx());
    assert_eq!(rsp_before[0].payload[0], ZnpStatus::Success.as_u8());
    assert_eq!(
        u16::from_le_bytes([rsp_before[0].payload[3], rsp_before[0].payload[4]]),
        0x7070
    );

    // Clear raw EX_ADDRMGR[70] before forming so host starts empty, then form network,
    // then inject stale raw NV entries at sub_id 0, 1, 2, 70 while live host has only
    // dev0 (at 0x3333) and dev1 (at 0x2002).
    ncp.server_mut()
        .nv_mut()
        .delete(NV_SYS_ID_ZSTACK, EX_ADDRMGR, 70);
    form_network(&mut ncp, 1_000);
    for (sub_id, (short, ieee)) in [
        (0u16, (0x2001u16, dev0_ieee)),
        (1u16, (0x2002u16, dev1_ieee)),
        (2u16, (0x9999u16, 0x0015_8D00_0200_9999u64)),
        (70u16, (0x7070u16, 0x0015_8D00_0200_7070u64)),
    ] {
        let mut rec = [0u8; 11];
        rec[0] = 0x01;
        rec[1..3].copy_from_slice(&short.to_le_bytes());
        rec[3..11].copy_from_slice(&ieee.to_le_bytes());
        ncp.server_mut()
            .nv_mut()
            .set(NV_SYS_ID_ZSTACK, EX_ADDRMGR, sub_id, &rec);
    }
    {
        let host = ncp.host_mut().unwrap();
        host.import_backup_device(0x3333, dev0_ieee, None);
        host.import_backup_device(0x2002, dev1_ieee, None);
    }

    // sub_id=0 must return authoritative live dev0 with updated short 0x3333 (shadowing stale 0x2001).
    let read0 = SysNvReadReq {
        sys_id: NV_SYS_ID_ZSTACK,
        item_id: EX_ADDRMGR,
        sub_id: 0,
        offset: 0,
        len: 11,
    };
    ncp.feed_znp_bytes(&read0.to_frame().encode(), 2_000);
    let rsp0 = decode_znp(&ncp.drain_znp_tx());
    assert_eq!(rsp0[0].payload[0], ZnpStatus::Success.as_u8());
    assert_eq!(rsp0[0].payload[1], 11);
    assert_eq!(rsp0[0].payload[2], 0x01);
    assert_eq!(
        u16::from_le_bytes([rsp0[0].payload[3], rsp0[0].payload[4]]),
        0x3333
    );
    assert_eq!(
        u64::from_le_bytes(rsp0[0].payload[5..13].try_into().unwrap()),
        dev0_ieee
    );

    // sub_id=2 (in devices.len()..64) must return zeroed 11-byte empty slot, shadowing stale 0x9999!
    let read2 = SysNvReadReq {
        sys_id: NV_SYS_ID_ZSTACK,
        item_id: EX_ADDRMGR,
        sub_id: 2,
        offset: 0,
        len: 11,
    };
    ncp.feed_znp_bytes(&read2.to_frame().encode(), 3_000);
    let rsp2 = decode_znp(&ncp.drain_znp_tx());
    assert_eq!(rsp2[0].payload[0], ZnpStatus::Success.as_u8());
    assert_eq!(rsp2[0].payload[1], 11);
    assert_eq!(&rsp2[0].payload[2..13], &[0u8; 11]);

    // sub_id=63 (still < 64) returns length 11 and zeroed slot.
    let len63 = SysNvKeyReq {
        sys_id: NV_SYS_ID_ZSTACK,
        item_id: EX_ADDRMGR,
        sub_id: 63,
    };
    ncp.feed_znp_bytes(&len63.to_frame(sys_cmd::NV_LENGTH).encode(), 4_000);
    let rsp_len63 = decode_znp(&ncp.drain_znp_tx());
    assert_eq!(
        u32::from_le_bytes(rsp_len63[0].payload[..4].try_into().unwrap()),
        11
    );

    // sub_id=70 (>= 64 and >= live devices.len()) must return length 0 and NvOperFailed,
    // shadowing stale raw NV at sub_id=70!
    let len70 = SysNvKeyReq {
        sys_id: NV_SYS_ID_ZSTACK,
        item_id: EX_ADDRMGR,
        sub_id: 70,
    };
    ncp.feed_znp_bytes(&len70.to_frame(sys_cmd::NV_LENGTH).encode(), 5_000);
    let rsp_len70 = decode_znp(&ncp.drain_znp_tx());
    assert_eq!(
        u32::from_le_bytes(rsp_len70[0].payload[..4].try_into().unwrap()),
        0
    );

    ncp.feed_znp_bytes(&read70_before.to_frame().encode(), 6_000);
    let rsp_read70 = decode_znp(&ncp.drain_znp_tx());
    assert_eq!(rsp_read70[0].payload[0], ZnpStatus::NvOperFailed.as_u8());
}

struct FailFcNvStore {
    inner: InMemoryNvStore,
    fail_fc_writes: bool,
}

impl NvStore for FailFcNvStore {
    fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
        self.inner.get(sys_id, item_id, sub_id)
    }
    fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
        let _ = self.try_set(sys_id, item_id, sub_id, value);
    }
    fn try_set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) -> bool {
        if self.fail_fc_writes && sys_id == 0xFE && item_id == NV_ITEM_HOST_FC {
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
fn fc_persist_failure_on_initial_boot_blocks_both_af_and_zdo_tx() {
    let mut inner = InMemoryNvStore::new();
    inner.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let nv = FailFcNvStore {
        inner,
        fail_fc_writes: true,
    };
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    form_network(&mut ncp, 1_000);

    // Initial NV_ITEM_HOST_FC write failed -> persisted_nwk_fc == 0 && persisted_aps_fc == 0.
    assert_eq!(ncp.server().nv().get(0xFE, NV_ITEM_HOST_FC, 0), None);

    // 1. AF_DATA_REQUEST must be blocked with Failure and emit zero Spinel TX.
    let af_req = AfDataRequest {
        dst_addr: 0x1234,
        dst_endpoint: 1,
        src_endpoint: 1,
        cluster_id: 0x0006,
        trans_id: 11,
        options: 0,
        radius: 30,
        data: vec![0x01, 0x01, 0x01],
    };
    ncp.feed_znp_bytes(&af_req.to_frame().encode(), 2_000);
    let znp = decode_znp(&ncp.drain_znp_tx());
    let cnf = AfDataConfirm::decode(
        &znp.iter()
            .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM)
            .expect("AF_DATA_CONFIRM")
            .payload,
    )
    .unwrap();
    assert_eq!(cnf.status, ZnpStatus::Failure.as_u8());
    assert!(ncp.drain_spinel_tx().is_empty());

    // 2. ZDO_ACTIVE_EP_REQ (SendZdo) must ALSO be blocked and emit zero Spinel TX.
    let mut zdo_payload = Vec::new();
    zdo_payload.extend_from_slice(&0x1234u16.to_le_bytes()); // dstAddr
    zdo_payload.extend_from_slice(&0x1234u16.to_le_bytes()); // nwkAddrOfInterest
    let zdo_req = MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::ACTIVE_EP_REQ, zdo_payload);
    ncp.feed_znp_bytes(&zdo_req.encode(), 3_000);
    let _ = ncp.drain_znp_tx();
    assert!(
        ncp.drain_spinel_tx().is_empty(),
        "secured ZDO TX must be blocked when initial FC persistence failed"
    );

    // 3. Once NV writes recover (after 5 s NV failure backoff), ZDO TX retries
    // persist_host_fc_now(true) and succeeds!
    ncp.server_mut().nv_mut().fail_fc_writes = false;
    ncp.feed_znp_bytes(&zdo_req.encode(), 6_000_000);
    let _ = ncp.drain_znp_tx();
    assert!(
        !ncp.drain_spinel_tx().is_empty(),
        "ZDO TX must succeed once NV FC persistence recovers"
    );
    assert!(ncp.server().nv().get(0xFE, NV_ITEM_HOST_FC, 0).is_some());
}

#[test]
fn gp_sec_rsp_and_rx_decryption_for_ieee_app_id() {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    form_network(&mut ncp, 1_000);

    let gpd_ieee: u64 = 0x0015_8D00_DEAD_BEEF;
    let gpd_key: [u8; 16] = [
        0xD0, 0xD1, 0xD2, 0xD3, 0xD4, 0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xDB, 0xDC, 0xDD, 0xDE,
        0xDF,
    ];

    let gp_frame = GpFrame {
        nwk_fcf: 0x8C,
        frame_type: GpFrameType::Data,
        auto_commissioning: false,
        ext_nwk_fcf_present: true,
        app_id: GpAppId::Ieee,
        security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        security_key: false,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: None,
        src_ieee: Some(gpd_ieee),
        endpoint: Some(1),
        sec_frame_counter: Some(99),
        command_id: 0x22, // Toggle
        command_payload: &[0xCA, 0xFE],
        mic: None,
        payload_offset: 0,
    };
    let mut gp_nwk = [0u8; 64];
    let gp_len = encrypt_gp_frame_into(&gp_frame, &gpd_key, &mut gp_nwk).unwrap();
    let sp_frame = wrap_gp_mac_spinel(&gp_nwk[..gp_len], 5, Some(gpd_ieee));

    // Provision GP key with app_id = 0x02 (IEEE) and src_id = 0.
    let mut sec_rsp = vec![0u8; 38];
    sec_rsp[0] = 0x00; // GP_SEC_RSP_MATCH
    sec_rsp[2] = 0x02; // GpAppId::Ieee
    sec_rsp[7..15].copy_from_slice(&gpd_ieee.to_le_bytes());
    sec_rsp[15] = 1; // endpoint
    sec_rsp[18..34].copy_from_slice(&gpd_key);
    ncp.feed_znp_bytes(
        &MtFrame::sreq(MtSubsys::Gp, gp_cmd::SEC_RSP, sec_rsp).encode(),
        2_000,
    );
    let _ = ncp.drain_znp_tx();

    // Feed encrypted GpAppId::Ieee frame -> decrypts to GP Notification (0x00) with SecurityProcessingFailed=0.
    ncp.feed_spinel_frame(&sp_frame, 3_000).unwrap();
    let znp = decode_znp(&ncp.drain_znp_tx());
    let af_frame = znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
        .expect("expected GP Notification AF_INCOMING_MSG");
    let af = AfIncomingMsg::decode(&af_frame.payload).unwrap();
    assert_eq!(af.data[2], 0x00, "must emit GP Notification 0x00");
    let opts = u16::from_le_bytes([af.data[3], af.data[4]]);
    assert_eq!(opts & 0x07, 0x02, "app_id must be Ieee (0x02)");
    // GPD IEEE at bytes [5..13], endpoint at [13], sec_fc at [14..18], cmd_id at [18], len at [19], payload at [20..22]
    assert_eq!(
        u64::from_le_bytes(af.data[5..13].try_into().unwrap()),
        gpd_ieee
    );
    assert_eq!(af.data[13], 1);
    assert_eq!(af.data[18], 0x22);
    assert_eq!(af.data[19], 2);
    assert_eq!(&af.data[20..22], &[0xCA, 0xFE]);
}
