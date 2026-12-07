//! Round 5 regression tests for `zigbee-ncp`:
//! 1. `gp_keys` snapshot persistence & restore across cold reboot (both `GP_SEC_RSP` and
//!    ZCL `GP Pairing` sniff).
//! 2. `GpReplayTable` cleared on GP decommission (`RemoveGpd`) and key replacement
//!    (both `GP Pairing` and `GP_SEC_RSP`).
//! 3. Z-Stack backup restore preserves TCLKs for security-only devices (`short_addr == 0xFFFE`)
//!    in both Path A (`EX_TCLK_TABLE`) and Path B (`NV_APS_LINK_KEY_TABLE`).
//! 4. Snapshot restore guard checks `extended_pan_id` and preserves newer `nwk_update_id` /
//!    `network_key_seq_num`.
//! 5. `sniff_zcl_gp_pairing` requires server-to-client direction bit (`0x09`), ignoring
//!    client-to-server `GP Pairing Search` (`0x01`).
//! 6. `rx_fc_dirty` uses 30-minute snapshot flush cadence (no flash rewrite at 60 s / 29 min,
//!    flushes at 30 min and on `flush_persistence` / `SoftReset`).

use std::cell::Cell;
use std::rc::Rc;

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::green_power::{encrypt_gp_frame_into, GpDirection, GpFrame};
use zigbee_host::{
    encrypt_nwk_frame, ApsHeader, GpAppId, GpFrameType, GpSecurityLevel, NwkAuxSecHeader,
    NwkFrameControl, NwkHeader,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::nv::{
    EX_ADDRMGR, EX_APS_KEY_DATA_TABLE, EX_TCLK_TABLE, NV_APS_LINK_KEY_TABLE, NV_EXTENDED_PAN_ID,
    NV_NIB, NV_NWK_ACTIVE_KEY_INFO, NV_PANID, NV_PRECFGKEY, NV_SYS_ID_ZSTACK, NV_TCLK_SEED,
};
use zigbee_znp::{
    af_cmd, bdb_mode, gp_cmd, util_cmd, AfDataRequest, AfIncomingMsg, AppCnfBdbSetChannelReq,
    AppCnfBdbStartCommissioningReq, InMemoryNvStore, MtFrame, MtFrameDecoder, MtSubsys, NvStore,
    SysOsalNvWriteReq, SysResetReq, UtilAssocFindDeviceRsp,
};

const COORD_IEEE: u64 = 0x0012_4B00_2500_0001;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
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

fn make_gp_frame(src_id: u32, fc: u32, key: &[u8; 16], seq: u8) -> Vec<u8> {
    let gp = GpFrame {
        nwk_fcf: 0x8C,
        frame_type: GpFrameType::Data,
        auto_commissioning: false,
        ext_nwk_fcf_present: true,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        security_key: true,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: Some(src_id),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: Some(fc),
        command_id: 0x22,
        command_payload: &[0xBE, 0xEF],
        mic: None,
        payload_offset: 0,
    };
    let mut gp_buf = [0u8; 64];
    let gp_len = encrypt_gp_frame_into(&gp, key, &mut gp_buf).unwrap();
    wrap_gp_mac_spinel(&gp_buf[..gp_len], seq)
}

fn make_gp_pairing_af(
    fcf: u8,
    tsn: u8,
    src_id: u32,
    key: Option<&[u8; 16]>,
    remove_gpd: bool,
) -> Vec<u8> {
    let mut zcl = vec![fcf, tsn, 0x01];
    if remove_gpd {
        let opts: u32 = 1 << 4;
        zcl.extend_from_slice(&opts.to_le_bytes()[0..3]);
        zcl.extend_from_slice(&src_id.to_le_bytes());
    } else {
        let opts: u32 = (1 << 3) | (1 << 5) | (1 << 14) | (1 << 15);
        zcl.extend_from_slice(&opts.to_le_bytes()[0..3]);
        zcl.extend_from_slice(&src_id.to_le_bytes());
        zcl.extend_from_slice(&0x1234u16.to_le_bytes());
        zcl.push(0x02);
        zcl.extend_from_slice(&1u32.to_le_bytes());
        zcl.extend_from_slice(key.unwrap());
    }
    AfDataRequest {
        dst_addr: 0xFFFD,
        dst_endpoint: 242,
        src_endpoint: 242,
        cluster_id: 0x0021,
        trans_id: tsn,
        options: 0,
        radius: 30,
        data: zcl,
    }
    .to_frame()
    .encode()
}

fn make_gp_sec_rsp(src_id: u32, key: &[u8; 16]) -> Vec<u8> {
    let mut payload = vec![0u8; 38];
    payload[0] = 0x00; // GP_SEC_RSP_MATCH
    payload[2] = 0x00; // AppId::SrcId
    payload[3..7].copy_from_slice(&src_id.to_le_bytes());
    payload[18..34].copy_from_slice(key);
    MtFrame::sreq(MtSubsys::Gp, gp_cmd::SEC_RSP, payload).encode()
}

#[test]
fn gp_keys_persist_across_reboot_and_direction_bit_is_enforced() {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some([0x55; 32]));
    form_network(&mut ncp, 0x1A62, 1_000);

    let src_id_a = 0x1122_3344u32;
    let key_a = [0xA1; 16];
    let src_id_b = 0x5566_7788u32;
    let key_b = [0xB2; 16];
    let src_id_search = 0x99AA_BBCCu32;
    let key_search = [0xC3; 16];

    // 1. Client-to-server FCF 0x01 (GP Pairing Search, cmd 0x01) MUST be ignored.
    ncp.feed_znp_bytes(
        &make_gp_pairing_af(0x01, 1, src_id_search, Some(&key_search), false),
        2_000,
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // 2. Provision src_id_a via server-to-client GP Pairing (FCF 0x09) and src_id_b via GP_SEC_RSP.
    ncp.feed_znp_bytes(
        &make_gp_pairing_af(0x09, 2, src_id_a, Some(&key_a), false),
        3_000,
    );
    ncp.feed_znp_bytes(&make_gp_sec_rsp(src_id_b, &key_b), 4_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // Cold reboot with the persisted NV store (no GP_SEC_RSP or GP Pairing after reboot).
    let nv_after = ncp.server().nv().clone();
    let mut ncp2 = ZigbeeNcp::new(nv_after, COORD_IEEE, Some([0x55; 32]));
    form_network(&mut ncp2, 0x1A62, 10_000);

    // Both persisted GP keys decrypt immediately into GP Notification (0x00).
    for (seq, (src_id, key)) in [(1u8, (src_id_a, key_a)), (2u8, (src_id_b, key_b))] {
        ncp2.feed_spinel_frame(
            &make_gp_frame(src_id, 10, &key, seq),
            20_000 + u64::from(seq),
        )
        .unwrap();
        let af = AfIncomingMsg::decode(
            &decode_znp(&ncp2.drain_znp_tx())
                .iter()
                .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
                .expect("expected GP Notification after reboot")
                .payload,
        )
        .unwrap();
        assert_eq!(
            af.data[2], 0x00,
            "restored GP key must decrypt to GP Notification"
        );
    }

    // Enter GP Proxy Commissioning Mode (14-0563-19 §A.3.3.5.3) so unprovisioned src_id_search
    // emits GP Commissioning Notification (0x04) rather than being dropped in operational mode.
    ncp2.feed_znp_bytes(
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
        24_000,
    );
    let _ = ncp2.drain_znp_tx();
    let _ = ncp2.drain_spinel_tx();

    // src_id_search (from FCF 0x01 client-to-server frame) was NEVER stored -> Commissioning Notification (0x04).
    ncp2.feed_spinel_frame(&make_gp_frame(src_id_search, 10, &key_search, 3), 25_000)
        .unwrap();
    let af_search = AfIncomingMsg::decode(
        &decode_znp(&ncp2.drain_znp_tx())
            .iter()
            .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
            .expect("expected GP Commissioning Notification for unprovisioned GPD")
            .payload,
    )
    .unwrap();
    assert_eq!(af_search.data[2], 0x04);
}

#[test]
fn gp_replay_cleared_on_decommission_and_key_replacement() {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some([0x55; 32]));
    form_network(&mut ncp, 0x1A62, 1_000);

    let src_id = 0x2233_4455u32;
    let key1 = [0x1A; 16];
    let key2 = [0x2B; 16];
    let key3 = [0x3C; 16];

    // Provision key1 and advance replay table to FC=50.
    ncp.feed_znp_bytes(
        &make_gp_pairing_af(0x09, 1, src_id, Some(&key1), false),
        2_000,
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    ncp.feed_spinel_frame(&make_gp_frame(src_id, 50, &key1, 1), 3_000)
        .unwrap();
    assert!(
        decode_znp(&ncp.drain_znp_tx())
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG),
        "initial FC=50 frame must succeed"
    );

    // 1. Replace key via GP Pairing (key1 -> key2) => replay table cleared, FC=1 accepted!
    ncp.feed_znp_bytes(
        &make_gp_pairing_af(0x09, 2, src_id, Some(&key2), false),
        4_000,
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    ncp.feed_spinel_frame(&make_gp_frame(src_id, 1, &key2, 2), 5_000)
        .unwrap();
    let af = AfIncomingMsg::decode(
        &decode_znp(&ncp.drain_znp_tx())
            .iter()
            .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
            .expect("FC=1 with key2 must not be dropped as replay after GP Pairing re-key")
            .payload,
    )
    .unwrap();
    assert_eq!(af.data[2], 0x00);

    // Advance replay table to FC=80 with key2.
    ncp.feed_spinel_frame(&make_gp_frame(src_id, 80, &key2, 3), 6_000)
        .unwrap();
    let _ = ncp.drain_znp_tx();

    // 2. Replace key via GP_SEC_RSP (key2 -> key3) => replay table cleared, FC=2 accepted!
    ncp.feed_znp_bytes(&make_gp_sec_rsp(src_id, &key3), 7_000);
    let _ = ncp.drain_znp_tx();

    ncp.feed_spinel_frame(&make_gp_frame(src_id, 2, &key3, 4), 8_000)
        .unwrap();
    let af2 = AfIncomingMsg::decode(
        &decode_znp(&ncp.drain_znp_tx())
            .iter()
            .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
            .expect("FC=2 with key3 must not be dropped as replay after GP_SEC_RSP re-key")
            .payload,
    )
    .unwrap();
    assert_eq!(af2.data[2], 0x00);

    // Advance replay table to FC=100, then decommission via GP Pairing RemoveGpd.
    ncp.feed_spinel_frame(&make_gp_frame(src_id, 100, &key3, 5), 9_000)
        .unwrap();
    let _ = ncp.drain_znp_tx();

    ncp.feed_znp_bytes(&make_gp_pairing_af(0x09, 3, src_id, None, true), 10_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // Re-provision key3 and feed FC=3: must succeed because RemoveGpd cleared gp_replay!
    ncp.feed_znp_bytes(
        &make_gp_pairing_af(0x09, 4, src_id, Some(&key3), false),
        11_000,
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    ncp.feed_spinel_frame(&make_gp_frame(src_id, 3, &key3, 6), 12_000)
        .unwrap();
    let af3 = AfIncomingMsg::decode(
        &decode_znp(&ncp.drain_znp_tx())
            .iter()
            .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
            .expect("FC=3 must succeed after RemoveGpd cleared gp_replay")
            .payload,
    )
    .unwrap();
    assert_eq!(af3.data[2], 0x00);
}

#[test]
fn zstack_backup_restore_preserves_security_only_0xfffe_tclks() {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);

    // Path A: verified EX_TCLK_TABLE entry with NO EX_ADDRMGR record (security-only).
    let tclk_seed = [0x42u8; 16];
    nv.set_osal(NV_TCLK_SEED, &tclk_seed);
    let dev_a_ieee: u64 = 0x0015_8D00_0102_0304;
    let seed_shift: u8 = 3;
    let mut tclk_entry = [0u8; 19];
    tclk_entry[0..8].copy_from_slice(&dev_a_ieee.to_le_bytes());
    tclk_entry[16] = 0x02; // verified TCLK
    tclk_entry[18] = seed_shift;
    nv.set(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 0, &tclk_entry);

    let mut expected_a_key = [0u8; 16];
    let ext_a_le = dev_a_ieee.to_le_bytes();
    for j in 0..16 {
        expected_a_key[j] = tclk_seed[(j + usize::from(seed_shift)) % 16] ^ ext_a_le[j % 8];
    }

    // Path B: explicit NV_APS_LINK_KEY_TABLE entry pointing to EX_ADDRMGR with short_addr = 0xFFFE.
    let dev_b_ieee: u64 = 0x0015_8D00_0506_0708;
    let expected_b_key = [0x9Du8; 16];
    let mut addrmgr_b = [0u8; 11];
    addrmgr_b[0] = 0x02; // security user
    addrmgr_b[1..3].copy_from_slice(&0xFFFEu16.to_le_bytes());
    addrmgr_b[3..11].copy_from_slice(&dev_b_ieee.to_le_bytes());
    nv.set(NV_SYS_ID_ZSTACK, EX_ADDRMGR, 7, &addrmgr_b);

    let mut link_table = vec![0u8; 7];
    link_table[0..2].copy_from_slice(&1u16.to_le_bytes()); // entry_count = 1
    link_table[2..4].copy_from_slice(&7u16.to_le_bytes()); // ami = 7
    link_table[4..6].copy_from_slice(&5u16.to_le_bytes()); // key_nv_id = 5
    nv.set_osal(NV_APS_LINK_KEY_TABLE, &link_table);

    let mut key_data_b = [0u8; 24];
    key_data_b[0..16].copy_from_slice(&expected_b_key);
    nv.set(NV_SYS_ID_ZSTACK, EX_APS_KEY_DATA_TABLE, 5, &key_data_b);

    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some([0x55; 32]));
    form_network(&mut ncp, 0x1A62, 1_000);

    let snap = ncp.host().unwrap().export_snapshot();
    let dev_a = snap
        .devices
        .iter()
        .find(|d| d.ieee_addr == dev_a_ieee)
        .expect("Path A security-only device must be imported");
    assert_eq!(dev_a.short_addr, 0xFFFF);
    assert_eq!(dev_a.link_key, Some(expected_a_key));

    let dev_b = snap
        .devices
        .iter()
        .find(|d| d.ieee_addr == dev_b_ieee)
        .expect("Path B security-only 0xFFFE device must be imported");
    assert_eq!(dev_b.short_addr, 0xFFFF);
    assert_eq!(dev_b.link_key, Some(expected_b_key));

    // Neither 0xFFFE device should be registered in ZnpServer's assoc/addr_mgr table.
    for ieee in [dev_a_ieee, dev_b_ieee] {
        let mut payload = Vec::with_capacity(10);
        payload.extend_from_slice(&ieee.to_le_bytes());
        payload.extend_from_slice(&0x0000u16.to_le_bytes());
        ncp.feed_znp_bytes(
            &MtFrame::sreq(MtSubsys::Util, util_cmd::ASSOC_GET_WITH_ADDRESS, payload).encode(),
            2_000,
        );
        let rsp =
            UtilAssocFindDeviceRsp::decode(&decode_znp(&ncp.drain_znp_tx())[0].payload).unwrap();
        assert_eq!(rsp.short_addr, 0xFFFF);
    }
}

#[test]
fn snapshot_restore_checks_extended_pan_id_and_preserves_newer_update_and_key_seq() {
    let ext_pan_1: u64 = 0x1122_3344_5566_7788;
    let ext_pan_2: u64 = 0x8877_6655_4433_2211;

    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    nv.set_osal(NV_EXTENDED_PAN_ID, &ext_pan_1.to_le_bytes());

    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some([0x55; 32]));
    form_network(&mut ncp, 0x1A62, 1_000);

    // Import a device and persist snapshot.
    let dev_ieee: u64 = 0x0015_8D00_AAAA_BBBB;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(0x2222, dev_ieee, Some([0xEE; 16]));
    ncp.flush_persistence(2_000);

    // 1. Reboot with matching ext_pan_id + newer NV nwk_update_id=5 and key_seq_num=3.
    let mut nv_same = ncp.server().nv().clone();
    let mut nib = nv_same.get_osal(NV_NIB).unwrap_or_else(|| vec![0u8; 110]);
    if nib.len() < 110 {
        nib.resize(110, 0);
    }
    nib[109] = 5; // nwkUpdateId
    nv_same.set_osal(NV_NIB, &nib);
    let mut active_info = [0u8; 17];
    active_info[0] = 3; // keySeqNum
    active_info[1..17].copy_from_slice(&TEST_NWK_KEY);
    nv_same.set_osal(NV_NWK_ACTIVE_KEY_INFO, &active_info);

    let mut ncp_same = ZigbeeNcp::new(nv_same, COORD_IEEE, Some([0x55; 32]));
    form_network(&mut ncp_same, 0x1A62, 10_000);
    assert_eq!(
        ncp_same.host().unwrap().ieee_to_short(dev_ieee),
        Some(0x2222)
    );
    assert_eq!(ncp_same.host().unwrap().config().nwk_update_id, 5);
    assert_eq!(ncp_same.host().unwrap().config().network_key_seq_num, 3);

    // 2. Reboot with a DIFFERENT extended_pan_id -> stale snapshot MUST NOT restore!
    let mut nv_diff = ncp.server().nv().clone();
    nv_diff.set_osal(NV_EXTENDED_PAN_ID, &ext_pan_2.to_le_bytes());
    let mut nib2 = nv_diff.get_osal(NV_NIB).unwrap_or_else(|| vec![0u8; 110]);
    if nib2.len() < 61 {
        nib2.resize(110, 0);
    }
    nib2[53..61].copy_from_slice(&ext_pan_2.to_le_bytes());
    nv_diff.set_osal(NV_NIB, &nib2);

    let mut ncp_diff = ZigbeeNcp::new(nv_diff, COORD_IEEE, Some([0x55; 32]));
    form_network(&mut ncp_diff, 0x1A62, 20_000);
    assert_eq!(
        ncp_diff.host().unwrap().ieee_to_short(dev_ieee),
        None,
        "snapshot with mismatching extended_pan_id must not be restored"
    );
}

#[test]
fn rx_fc_dirty_flushes_on_30_minute_cadence_and_on_soft_reset() {
    struct CountingNv {
        inner: InMemoryNvStore,
        snapshot_writes: Rc<Cell<usize>>,
    }
    impl NvStore for CountingNv {
        fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
            self.inner.get(sys_id, item_id, sub_id)
        }
        fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
            let _ = self.try_set(sys_id, item_id, sub_id, value);
        }
        fn try_set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) -> bool {
            if sys_id == 0xFE && item_id == 0x0001 && sub_id == 0x0000 {
                self.snapshot_writes.set(self.snapshot_writes.get() + 1);
            }
            self.inner.try_set(sys_id, item_id, sub_id, value)
        }
        fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
            self.inner.delete(sys_id, item_id, sub_id)
        }
        fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
            self.inner.len(sys_id, item_id, sub_id)
        }
    }

    let snapshot_writes = Rc::new(Cell::new(0usize));
    let mut inner = InMemoryNvStore::new();
    inner.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(
        CountingNv {
            inner,
            snapshot_writes: snapshot_writes.clone(),
        },
        COORD_IEEE,
        Some([0x55; 32]),
    );
    form_network(&mut ncp, 0x1A62, 1_000);

    // Add a paired device and flush once so baseline snapshot_writes is clean.
    let dev_ieee: u64 = 0x0015_8D00_1234_5678;
    let dev_short: u16 = 0x3333;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(dev_short, dev_ieee, Some([0x77; 16]));
    ncp.flush_persistence(2_000);
    let baseline = snapshot_writes.get();

    // Helper to build a valid NWK-encrypted unicast data frame from dev_short -> coordinator.
    let build_rx_frame = |fc: u32, seq: u8| -> Vec<u8> {
        let aps = ApsHeader::unicast_ha(1, 0x0006, 1, seq, false);
        let mut aps_buf = [0u8; 32];
        let aps_len = aps.encode_into(&mut aps_buf);
        aps_buf[aps_len..aps_len + 3].copy_from_slice(&[0x18, seq, 0x0A]);
        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: 0x0000,
            src_addr: dev_short,
            radius: 30,
            seq_num: seq,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(fc, dev_ieee, 0);
        let nwk_payload =
            encrypt_nwk_frame(&nwk_hdr, &aux, &aps_buf[..aps_len + 3], &TEST_NWK_KEY).unwrap();
        let mac = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(seq),
            dst_pan_id: Some(0x1A62),
            dst_addr: Addr::Short(0x0000),
            src_pan_id: None,
            src_addr: Addr::Short(dev_short),
            aux_security: None,
            header_ies: &[],
            payload: &nwk_payload,
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let len = build_frame(&mac, &mut psdu).unwrap();
        wrap_spinel_rx_psdu(&psdu[..len])
    };

    // Feed an RX frame that dirties rx_fc_dirty (without changing addr table).
    ncp.feed_spinel_frame(&build_rx_frame(100, 1), 10_000)
        .unwrap();
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // At 60 seconds and 29 minutes: MUST NOT rewrite CoordinatorSnapshot.
    ncp.tick(2_000 + 60_000_000);
    assert_eq!(
        snapshot_writes.get(),
        baseline,
        "rx_fc_dirty alone must NOT rewrite snapshot at 60 s"
    );
    ncp.tick(2_000 + 1_740_000_000);
    assert_eq!(
        snapshot_writes.get(),
        baseline,
        "rx_fc_dirty alone must NOT rewrite snapshot at 29 min"
    );

    // At 30 minutes (1_800_000_000 us): MUST rewrite CoordinatorSnapshot once.
    ncp.tick(2_000 + 1_800_000_000);
    assert_eq!(
        snapshot_writes.get(),
        baseline + 1,
        "rx_fc_dirty must flush snapshot at 30 min"
    );

    // Another RX frame + SoftReset (without clear_config/clear_state) must flush immediately.
    ncp.feed_spinel_frame(&build_rx_frame(200, 2), 2_000 + 1_801_000_000)
        .unwrap();
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    ncp.feed_znp_bytes(
        &SysResetReq { reset_type: 1 }.to_frame().encode(),
        2_000 + 1_802_000_000,
    );
    assert_eq!(
        snapshot_writes.get(),
        baseline + 2,
        "SoftReset must flush pending rx_fc_snapshot_dirty immediately"
    );
}
