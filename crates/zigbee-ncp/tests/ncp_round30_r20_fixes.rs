//! Targeted regression tests for Round 20 consolidated audit fixes in `zigbee-ncp`
//! (`Y4-1`, `Y4-2`, `Y5-1`, `Y5-2`, `Y5-3`, `Y6-1`, `Y7-1`).

#![forbid(unsafe_code)]

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::nwk::{build_link_status_cmd, LinkStatusEntry, NWK_BROADCAST_RX_ON_IDLE};
use zigbee_host::{
    decode_snapshot, encrypt_nwk_frame, ApsDeliveryMode, ApsHeader, CoordinatorSnapshot,
    NwkAuxSecHeader, NwkFrameControl, NwkHeader,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    af_cmd, bdb_mode, zdo_cmd, AfDataRequest, AfRegisterReq, AppCnfBdbSetChannelReq,
    AppCnfBdbStartCommissioningReq, InMemoryNvStore, MtFrame, MtFrameDecoder, MtSubsys, NvStore,
    SysOsalNvWriteReq, NV_PANID, NV_PRECFGKEY,
};

const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 20;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
];

const NV_SYS_ID_INTERNAL: u8 = 0xFE;
const NV_ITEM_HOST_SNAPSHOT: u16 = 0x0001;
const NV_SUB_HOST_SNAPSHOT: u16 = 0x0000;

fn decode_znp(raw_frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in raw_frames {
        out.extend(dec.feed(raw));
    }
    out
}

fn send_znp(ncp: &mut ZigbeeNcp<InMemoryNvStore>, frame: &MtFrame, now_us: u64) -> Vec<MtFrame> {
    ncp.feed_znp_bytes(&frame.encode(), now_us);
    decode_znp(&ncp.drain_znp_tx())
}

fn form_network(ncp: &mut ZigbeeNcp<InMemoryNvStore>, base_us: u64) {
    let _ = send_znp(
        ncp,
        &SysOsalNvWriteReq {
            id: NV_PANID,
            offset: 0,
            value: TEST_PAN_ID.to_le_bytes().to_vec(),
        }
        .to_frame(),
        base_us,
    );
    let _ = send_znp(
        ncp,
        &SysOsalNvWriteReq {
            id: NV_PRECFGKEY,
            offset: 0,
            value: TEST_NWK_KEY.to_vec(),
        }
        .to_frame(),
        base_us + 1_000,
    );
    let _ = send_znp(
        ncp,
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << TEST_CHANNEL,
        }
        .to_frame(),
        base_us + 2_000,
    );
    let _ = send_znp(
        ncp,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame(),
        base_us + 3_000,
    );
    ncp.tick(base_us + 4_000);
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();
    assert!(ncp.host().is_some());
}

fn register_endpoint(ncp: &mut ZigbeeNcp<InMemoryNvStore>, ep: u8, profile_id: u16, now_us: u64) {
    let _ = send_znp(
        ncp,
        &AfRegisterReq {
            endpoint: ep,
            app_prof_id: profile_id,
            app_device_id: 0x0005,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![],
            out_clusters: vec![],
        }
        .to_frame(),
        now_us,
    );
}

fn load_persisted_snapshot(ncp: &ZigbeeNcp<InMemoryNvStore>) -> CoordinatorSnapshot {
    let raw = ncp
        .server()
        .nv()
        .get(
            NV_SYS_ID_INTERNAL,
            NV_ITEM_HOST_SNAPSHOT,
            NV_SUB_HOST_SNAPSHOT,
        )
        .expect("persisted host snapshot must exist in NV");
    decode_snapshot(&raw).expect("persisted snapshot must decode cleanly")
}

fn wrap_zdo_rx_spinel(
    src_short: u16,
    src_ieee: u64,
    nwk_fc: u32,
    seq: u8,
    cluster_id: u16,
    zdo_payload: &[u8],
) -> Vec<u8> {
    let mut aps = ApsHeader::zdo(ApsDeliveryMode::Unicast, cluster_id, seq, false).encode();
    aps.extend_from_slice(zdo_payload);
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: 0x0000,
        src_addr: src_short,
        radius: 5,
        seq_num: seq,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, 0);
    let enc = encrypt_nwk_frame(&nwk_hdr, &aux, &aps, &TEST_NWK_KEY).unwrap();
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(
        &FrameBuilder {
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
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(0x0000),
            src_pan_id: None,
            src_addr: Addr::Short(src_short),
            aux_security: None,
            header_ies: &[],
            payload: &enc,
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

/// Y4-1: Adding a non-EP1 member (e.g. EP 11 Hue bulb) to group G taints G in StormShaper
/// (unregistering it so EP-1-only coalescing cannot accidentally actuate EP 11); removing the
/// non-EP1 member restores G's EP-1 members cleanly.
#[test]
fn r20_y4_1_non_ep1_group_member_taints_and_untaints_storm_shaper() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, None);
    form_network(&mut ncp, 1_000);
    register_endpoint(&mut ncp, 1, 0x0104, 10_000);

    let dev_a = 0x2001u16;
    let dev_b = 0x2002u16;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(dev_a, 0x0015_8D00_2001_0001, None);
    ncp.host_mut()
        .unwrap()
        .import_backup_device(dev_b, 0x0015_8D00_2002_0001, None);

    // Add dev_a (EP 1) to group 0x1234.
    let add_group = vec![0x01, 0x01, 0x00, 0x34, 0x12, 0x00];
    let _ = send_znp(
        &mut ncp,
        &AfDataRequest {
            dst_addr: dev_a,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: 0x0004,
            trans_id: 1,
            options: 0x00,
            radius: 30,
            data: add_group.clone(),
        }
        .to_frame(),
        20_000,
    );
    assert!(ncp.host().unwrap().is_in_registered_group(dev_a));

    // Add dev_b (EP 11) to the SAME group 0x1234 -> taints 0x1234 in StormShaper!
    let _ = send_znp(
        &mut ncp,
        &AfDataRequest {
            dst_addr: dev_b,
            dst_endpoint: 11,
            src_endpoint: 1,
            cluster_id: 0x0004,
            trans_id: 2,
            options: 0x00,
            radius: 30,
            data: add_group,
        }
        .to_frame(),
        30_000,
    );
    assert!(
        !ncp.host().unwrap().is_in_registered_group(dev_a),
        "Y4-1: non-EP1 member must taint group and unregister it from StormShaper"
    );

    // Remove dev_b (EP 11) from group 0x1234 -> untaints and re-registers dev_a!
    let rm_group = vec![0x01, 0x02, 0x03, 0x34, 0x12];
    let _ = send_znp(
        &mut ncp,
        &AfDataRequest {
            dst_addr: dev_b,
            dst_endpoint: 11,
            src_endpoint: 1,
            cluster_id: 0x0004,
            trans_id: 3,
            options: 0x00,
            radius: 30,
            data: rm_group,
        }
        .to_frame(),
        40_000,
    );
    assert!(
        ncp.host().unwrap().is_in_registered_group(dev_a),
        "Y4-1: removing last non-EP1 member must re-register clean EP-1 members"
    );
}

/// Y5-1, Y5-2, Y5-3: ZDO response min_len padding, local addr rsp EndDevice-only filter,
/// and local `MGMT_NWK_UPDATE_REQ` channel-mask & invalid scanDuration validation.
#[test]
fn r20_y5_1_y5_2_y5_3_zdo_fixes() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, None);
    form_network(&mut ncp, 1_000);
    register_endpoint(&mut ncp, 1, 0x0104, 10_000);

    let rtr_short = 0x3001u16;
    let rtr_ieee = 0x0015_8D00_3001_0001u64;
    let ed_short = 0x3002u16;
    let ed_ieee = 0x0015_8D00_3002_0001u64;
    {
        let h = ncp.host_mut().unwrap();
        h.import_backup_device(rtr_short, rtr_ieee, None);
        h.import_backup_device(ed_short, ed_ieee, None);
        assert!(h.mark_backup_end_device(ed_short, false));
    }
    // Seed rtr_short as a Router neighbor via Link Status.
    let ls_payload = build_link_status_cmd(
        &[LinkStatusEntry {
            neighbor_addr: 0x0000,
            incoming_cost: 1,
            outgoing_cost: 1,
        }],
        true,
        true,
    );
    let ls_nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::command_secured(),
        dst_addr: NWK_BROADCAST_RX_ON_IDLE,
        src_addr: rtr_short,
        radius: 1,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let ls_aux = NwkAuxSecHeader::network_key(1, rtr_ieee, 0);
    let ls_enc = encrypt_nwk_frame(&ls_nwk_hdr, &ls_aux, &ls_payload, &TEST_NWK_KEY).unwrap();
    let mut ls_psdu = [0u8; MAX_PSDU_LEN];
    let ls_len = build_frame(
        &FrameBuilder {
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
            seq_num: Some(1),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: None,
            src_addr: Addr::Short(rtr_short),
            aux_security: None,
            header_ies: &[],
            payload: &ls_enc,
        },
        &mut ls_psdu,
    )
    .unwrap();
    let ls_sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: &ls_psdu[..ls_len],
    };
    let mut ls_raw = vec![0u8; ls_len + 16];
    let ls_n = encode_spinel_frame(&ls_sp, &mut ls_raw).unwrap();
    ls_raw.truncate(ls_n);
    ncp.feed_spinel_frame(&ls_raw, 15_000).unwrap();
    let _ = ncp.drain_znp_tx();

    // Y5-1: Short error payloads for COMPLEX_DESC_RSP (0x8010), USER_DESC_RSP (0x8011),
    // and USER_DESC_CONF (0x8014) must be zero-padded to >= 6, >= 6, and >= 5 bytes.
    for (i, &(cluster_id, expected_cmd1, expected_min_len)) in [
        (0x8010u16, zdo_cmd::COMPLEX_DESC_RSP, 6usize),
        (0x8011u16, zdo_cmd::USER_DESC_RSP, 6usize),
        (0x8014u16, zdo_cmd::USER_DESC_CONF, 5usize),
    ]
    .iter()
    .enumerate()
    {
        let rx = wrap_zdo_rx_spinel(
            rtr_short,
            rtr_ieee,
            (i + 2) as u32,
            (i + 2) as u8,
            cluster_id,
            &[0x01, 0x84], // TSN + NOT_SUPPORTED (only 1 body byte)
        );
        ncp.feed_spinel_frame(&rx, 20_000 + i as u64 * 1_000)
            .unwrap();
        let frames = decode_znp(&ncp.drain_znp_tx());
        let rsp = frames
            .iter()
            .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == expected_cmd1)
            .expect("expected typed ZDO response AREQ");
        assert!(
            rsp.payload.len() >= expected_min_len,
            "Y5-1: cmd1={:#04x} len {} < {}",
            expected_cmd1,
            rsp.payload.len(),
            expected_min_len
        );
    }

    // Y5-2: ZDO_IEEE_ADDR_REQ (0x0001) to coordinator with req_type=1 returns ONLY EndDevice children.
    let mut ieee_req = Vec::new();
    ieee_req.extend_from_slice(&0x0000u16.to_le_bytes());
    ieee_req.push(0x01); // extended response
    ieee_req.push(0x00); // start_index
    let rsp_frames = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::IEEE_ADDR_REQ, ieee_req),
        30_000,
    );
    let addr_rsp = rsp_frames
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::IEEE_ADDR_RSP)
        .expect("expected local ZDO_IEEE_ADDR_RSP");
    assert_eq!(
        addr_rsp.payload[12], 1,
        "Y5-2: local addr rsp must list only EndDevice children (excluding Router neighbor)"
    );
    let listed = u16::from_le_bytes([addr_rsp.payload[13], addr_rsp.payload[14]]);
    assert_eq!(listed, ed_short);

    // Y5-3: Local ZDO_MGMT_NWK_UPDATE_REQ (MT 0x2537 -> cluster 0x0038):
    // invalid multi-bit mask on 0xFE returns status 0x80 without bumping nwkUpdateId.
    let before_upd_id = ncp.host().unwrap().config().nwk_update_id;
    let mut bad_fe = Vec::new();
    bad_fe.extend_from_slice(&0x0000u16.to_le_bytes()); // DstAddr = coord
    bad_fe.push(0x02); // DstAddrMode = unicast
    bad_fe.extend_from_slice(&((1u32 << 15) | (1u32 << 20)).to_le_bytes()); // 2 bits set -> invalid
    bad_fe.push(0xFE); // ScanDuration = channel change
    bad_fe.push(0x00);
    bad_fe.extend_from_slice(&0x0000u16.to_le_bytes());
    let fe_frames = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_NWK_UPDATE_REQ, bad_fe),
        40_000,
    );
    let fe_notify = fe_frames
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::MGMT_NWK_UPDATE_NOTIFY)
        .expect("expected local MGMT_NWK_UPDATE_NOTIFY");
    assert_eq!(
        fe_notify.payload[2], 0x80,
        "Y5-3: invalid 0xFE mask must return 0x80"
    );
    assert_eq!(
        ncp.host().unwrap().config().nwk_update_id,
        before_upd_id,
        "Y5-3: invalid 0xFE mask must not bump nwkUpdateId"
    );

    // Invalid scanDuration 0x10 returns status 0x80 (INV_REQUESTTYPE).
    let mut bad_dur = Vec::new();
    bad_dur.extend_from_slice(&0x0000u16.to_le_bytes());
    bad_dur.push(0x02);
    bad_dur.extend_from_slice(&(1u32 << 15).to_le_bytes());
    bad_dur.push(0x10);
    bad_dur.push(0x00);
    bad_dur.extend_from_slice(&0x0000u16.to_le_bytes());
    let dur_frames = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_NWK_UPDATE_REQ, bad_dur),
        50_000,
    );
    let dur_notify = dur_frames
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::MGMT_NWK_UPDATE_NOTIFY)
        .expect("expected local MGMT_NWK_UPDATE_NOTIFY");
    assert_eq!(
        dur_notify.payload[2], 0x80,
        "Y5-3: reserved scanDuration 0x06..=0xFD must return 0x80"
    );
}

/// Y6-1: Unsecured Green Power (`sec_level == 0`) in `GP Pairing` and `GP_SEC_RSP` must NOT
/// seed `gp_replay`.
#[test]
fn r20_y6_1_gp_unsecured_sec_level_0_does_not_seed_replay() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, None);
    form_network(&mut ncp, 1_000);
    register_endpoint(&mut ncp, 242, 0xA1E0, 10_000);

    // 1. ZCL GP Pairing with sec_level=0 (bits 9..10 = 0), fc_present=1, key_present=0.
    let opts: u32 = (1 << 3) | (1 << 5) | (1 << 14);
    let src_id_a = 0xAABB_CC01u32;
    let mut pairing_zcl = vec![0x09, 0x01, 0x01];
    pairing_zcl.extend_from_slice(&opts.to_le_bytes()[..3]);
    pairing_zcl.extend_from_slice(&src_id_a.to_le_bytes());
    pairing_zcl.extend_from_slice(&0x1234u16.to_le_bytes());
    pairing_zcl.push(0x02);
    pairing_zcl.extend_from_slice(&0x0000_0055u32.to_le_bytes());
    let _ = send_znp(
        &mut ncp,
        &AfDataRequest {
            dst_addr: 0xFFFD,
            dst_endpoint: 242,
            src_endpoint: 242,
            cluster_id: 0x0021,
            trans_id: 1,
            options: 0x00,
            radius: 30,
            data: pairing_zcl,
        }
        .to_frame(),
        20_000,
    );

    // 2. GP_SEC_RSP with sec_level=0 (payload[16]=0), len=38, non-zero key & FC.
    let src_id_b = 0xAABB_CC02u32;
    let mut gp_sec_rsp = vec![0u8; 38];
    gp_sec_rsp[0] = 0x00;
    gp_sec_rsp[2] = 0x00;
    gp_sec_rsp[3..7].copy_from_slice(&src_id_b.to_le_bytes());
    gp_sec_rsp[16] = 0x00; // sec_level = 0 (unsecured)
    gp_sec_rsp[17] = 0x04;
    gp_sec_rsp[18..34].copy_from_slice(&[0x44; 16]);
    gp_sec_rsp[34..38].copy_from_slice(&0x0000_0077u32.to_le_bytes());
    let _ = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Gp, 0x02, gp_sec_rsp),
        30_000,
    );

    let snap = load_persisted_snapshot(&ncp);
    assert!(
        !snap
            .gp_replay
            .iter()
            .any(|e| e.device_id == u64::from(src_id_a) || e.device_id == u64::from(src_id_b)),
        "Y6-1: sec_level==0 GP Pairing / GP_SEC_RSP must not seed gp_replay"
    );
}

/// Y7-1: Dirty `addr_table_dirty` polled during `tick()` and `SoftReset` persists snapshot.
#[test]
fn r20_y7_1_soft_reset_persists_host_addr_table_dirty() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, None);
    form_network(&mut ncp, 1_000);
    register_endpoint(&mut ncp, 1, 0x0104, 10_000);

    let dev_short = 0x4567u16;
    let dev_ieee = 0x0015_8D00_4567_0001u64;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(dev_short, dev_ieee, Some([0x99; 16]));
    // Immediately issue SYS_RESET_REQ (soft reset, type=0x01) without waiting for snapshot interval.
    let _ = send_znp(
        &mut ncp,
        &MtFrame::areq(MtSubsys::Sys, 0x00, vec![0x01]),
        20_000,
    );
    let snap = load_persisted_snapshot(&ncp);
    assert!(
        snap.devices
            .iter()
            .any(|d| d.short_addr == dev_short && d.ieee_addr == dev_ieee),
        "Y7-1: SoftReset must poll host.take_addr_table_dirty() and persist snapshot before dropping host"
    );
    let _ = af_cmd::DATA_CONFIRM;
}
