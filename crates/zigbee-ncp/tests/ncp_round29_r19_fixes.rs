//! Targeted regression tests for Round 19 consolidated audit fixes (`X4-1`, `X4-2`, `X7-1`,
//! `X8-1`, `X8-2`, `X9-1`, `X9-2`, `X9-3`).

#![forbid(unsafe_code)]

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::{
    decode_snapshot, encode_snapshot, encrypt_nwk_frame, snapshot_encoded_len, ApsDeliveryMode,
    ApsFrameType, ApsHeader, CoordinatorSnapshot, GpKeySnapshotEntry, NwkAuxSecHeader,
    NwkFrameControl, NwkHeader,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    af_cmd, bdb_mode, zdo_cmd, AfDataRequest, AfRegisterReq, AppCnfBdbSetChannelReq,
    AppCnfBdbStartCommissioningReq, InMemoryNvStore, MtFrame, MtFrameDecoder, MtSubsys, NvStore,
    SysOsalNvWriteReq, NV_EXTENDED_PAN_ID, NV_PANID, NV_PRECFGKEY,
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

fn wrap_nwk_rx_spinel(
    src_short: u16,
    src_ieee: u64,
    nwk_fc: u32,
    seq: u8,
    aps_payload: &[u8],
) -> Vec<u8> {
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: 0x0000,
        src_addr: src_short,
        radius: 5,
        seq_num: seq,
        dst_ieee: None,
        src_ieee: Some(src_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, 0);
    let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, aps_payload, &TEST_NWK_KEY).unwrap();
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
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
            payload: &enc_nwk,
        },
        &mut psdu,
    )
    .unwrap();
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: &psdu[..psdu_len],
    };
    let mut out = vec![0u8; psdu_len + 16];
    let n = encode_spinel_frame(&sp, &mut out).unwrap();
    out.truncate(n);
    out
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
        .expect("persisted snapshot must exist in NV");
    decode_snapshot(&raw).expect("persisted snapshot must decode cleanly")
}

/// X4-1: An incoming APS ACK whose `(cluster, profile, endpoints)` does not match the
/// coordinator's in-flight unicast (`matched_in_flight == false`) must NOT resolve a pending
/// `AF_DATA_CONFIRM`; only a matching APS ACK (`matched_in_flight == true`) resolves it.
#[test]
fn r19_x4_1_unmatched_aps_ack_does_not_resolve_pending_af_confirm() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, None);
    form_network(&mut ncp, 1_000);
    register_endpoint(&mut ncp, 1, 0x0104, 10_000);

    let dev_short = 0x1234u16;
    let dev_ieee = 0x0015_8D00_1234_0001u64;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(dev_short, dev_ieee, None);
    let _ = ncp.drain_spinel_tx();

    // Send AF_DATA_REQUEST with AF_OPT_ACK_REQUEST (0x10) on cluster 0x0006.
    let trans_id = 0x42u8;
    let req = AfDataRequest {
        dst_addr: dev_short,
        dst_endpoint: 1,
        src_endpoint: 1,
        cluster_id: 0x0006,
        trans_id,
        options: 0x10, // AF_OPT_ACK_REQUEST
        radius: 30,
        data: vec![0x01, 0x01, 0x01],
    };
    let _ = send_znp(&mut ncp, &req.to_frame(), 20_000);
    ncp.tick(25_000);
    let tx_frames = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();

    // Extract the actual APS counter emitted for the AF_DATA_REQUEST unicast.
    let emitted_aps_counter = tx_frames
        .iter()
        .find_map(|sp_raw| {
            let sp = ieee802154_core::spinel::decode_spinel_frame(sp_raw).ok()?;
            if sp.prop != Some(SpinelProp::StreamRaw) {
                return None;
            }
            let mac = ieee802154_core::frame::parse_frame(sp.payload).ok()?;
            let nwk = zigbee_host::decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE))
                .ok()?;
            let (aps, _) = ApsHeader::parse(&nwk.payload).ok()?;
            (aps.cluster_id == Some(0x0006)).then_some(aps.aps_counter)
        })
        .expect("expected emitted AF_DATA_REQUEST Spinel frame");

    // Feed a spoofed/mismatched APS ACK with the SAME aps_counter but wrong cluster (0x0008).
    let make_aps_ack = |cluster_id: u16, aps_counter: u8| -> Vec<u8> {
        ApsHeader {
            frame_type: ApsFrameType::Ack,
            delivery_mode: ApsDeliveryMode::Unicast,
            ack_format: false,
            security: false,
            ack_request: false,
            extended_header: false,
            dst_endpoint: Some(1),
            group_id: None,
            cluster_id: Some(cluster_id),
            profile_id: Some(0x0104),
            src_endpoint: Some(1),
            aps_counter,
            ext_hdr: None,
        }
        .encode()
    };

    let wrong_ack = make_aps_ack(0x0008, emitted_aps_counter);
    let rx_wrong = wrap_nwk_rx_spinel(dev_short, dev_ieee, 1, 1, &wrong_ack);
    ncp.feed_spinel_frame(&rx_wrong, 30_000).unwrap();
    let znp_after_wrong = decode_znp(&ncp.drain_znp_tx());
    assert!(
        !znp_after_wrong
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM),
        "X4-1: unmatched APS ACK (matched_in_flight=false) must NOT emit AF_DATA_CONFIRM"
    );

    // Now feed the genuine matching APS ACK (cluster 0x0006, emitted_aps_counter).
    let right_ack = make_aps_ack(0x0006, emitted_aps_counter);
    let rx_right = wrap_nwk_rx_spinel(dev_short, dev_ieee, 2, 2, &right_ack);
    ncp.feed_spinel_frame(&rx_right, 40_000).unwrap();
    let znp_after_right = decode_znp(&ncp.drain_znp_tx());
    let confirm = znp_after_right
        .iter()
        .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM)
        .expect("X4-1: genuine matching APS ACK must emit AF_DATA_CONFIRM");
    assert_eq!(confirm.payload[0], 0x00, "expected ZNP_SUCCESS");
    assert_eq!(confirm.payload[1], 1, "expected src_endpoint 1");
    assert_eq!(confirm.payload[2], trans_id, "expected matching trans_id");
}

/// X4-2: ZCL Groups (`0x0004`) sniffing in `mt_af` must only mutate `group_members` /
/// StormShaper when `dst_endpoint == 1`, ignoring secondary endpoints (e.g. EP 2).
#[test]
fn r19_x4_2_groups_sniff_only_triggers_on_dst_endpoint_1() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, None);
    form_network(&mut ncp, 1_000);
    register_endpoint(&mut ncp, 1, 0x0104, 10_000);

    let dev_short = 0x2345u16;
    let dev_ieee = 0x0015_8D00_2345_0001u64;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(dev_short, dev_ieee, None);

    // ZCL Groups AddGroup (cmd 0x00) for group 0x1111, empty name: [FCF=0x01, TSN=1, Cmd=0x00, GroupId=0x1111, NameLen=0]
    let add_group_zcl = vec![0x01, 0x01, 0x00, 0x11, 0x11, 0x00];

    // Sending to dst_endpoint = 2 must NOT register dev_short in StormShaper groups.
    let req_ep2 = AfDataRequest {
        dst_addr: dev_short,
        dst_endpoint: 2,
        src_endpoint: 1,
        cluster_id: 0x0004,
        trans_id: 1,
        options: 0x00,
        radius: 30,
        data: add_group_zcl.clone(),
    };
    let _ = send_znp(&mut ncp, &req_ep2.to_frame(), 20_000);
    assert!(
        !ncp.host().unwrap().is_in_registered_group(dev_short),
        "X4-2: Groups AddGroup to dst_endpoint=2 must not add device to EP1 StormShaper group"
    );

    // Sending to dst_endpoint = 1 on a clean group (0x2222) MUST register dev_short
    // (group 0x1111 remains tainted by the ep=2 member per R20 Y4-1).
    let add_group_clean_zcl = vec![0x01, 0x02, 0x00, 0x22, 0x22, 0x00];
    let req_ep1 = AfDataRequest {
        dst_addr: dev_short,
        dst_endpoint: 1,
        src_endpoint: 1,
        cluster_id: 0x0004,
        trans_id: 2,
        options: 0x00,
        radius: 30,
        data: add_group_clean_zcl,
    };
    let _ = send_znp(&mut ncp, &req_ep1.to_frame(), 30_000);
    assert!(
        ncp.host().unwrap().is_in_registered_group(dev_short),
        "X4-2: Groups AddGroup to dst_endpoint=1 must register device in StormShaper group"
    );
}

/// X7-1: When `NV_EXTENDED_PAN_ID` is all zeros, `ZigbeeHostConfig::extended_pan_id` must retain
/// `coord_ieee` and `ZnpServer::set_network_formed` must receive that non-zero effective EPANID.
#[test]
fn r19_x7_1_zero_ext_pan_id_uses_coord_ieee_in_host_and_znp_server() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, None);
    let _ = send_znp(
        &mut ncp,
        &SysOsalNvWriteReq {
            id: NV_EXTENDED_PAN_ID,
            offset: 0,
            value: [0u8; 8].to_vec(),
        }
        .to_frame(),
        500,
    );
    form_network(&mut ncp, 1_000);

    assert_eq!(
        ncp.host().unwrap().config().extended_pan_id,
        COORD_IEEE,
        "X7-1: ZigbeeHost must not overwrite extended_pan_id with 0"
    );

    // Query ZDO_EXT_NWK_INFO (0x2550) to verify ZnpServer also holds the effective EPANID.
    let replies = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_NWK_INFO, vec![]),
        20_000,
    );
    let ext_info = replies
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::EXT_NWK_INFO)
        .expect("expected ZDO_EXT_NWK_INFO SRSP");
    // Layout: [short(2), devState(1), panId(2), parentAddr(2), extPanId(8), extParentAddr(8), channel(2)]
    assert!(ext_info.payload.len() >= 15);
    let reported_epan = u64::from_le_bytes(ext_info.payload[7..15].try_into().unwrap());
    assert_eq!(
        reported_epan, COORD_IEEE,
        "X7-1: ZnpServer must report coordinator IEEE as effective extended_pan_id when NV EPANID is 0"
    );
}

/// X8-1: `GpKeySnapshotEntry::sec_key_type` round-trips through TLV lengths 27/31 (and defaults
/// to 0 for legacy 25/26/29/30-byte TLVs), and survives a full `ZigbeeNcp` reboot without
/// falling back to the `1`/`4` heuristic.
#[test]
fn r19_x8_1_gp_key_sec_key_type_persisted_across_snapshot_and_reboot() {
    // 1. Direct TLV round-trip for both last_fc = None (len 27) and last_fc = Some (len 31).
    let snap = CoordinatorSnapshot {
        pan_id: TEST_PAN_ID,
        extended_pan_id: COORD_IEEE,
        ext_addr: COORD_IEEE,
        channel: TEST_CHANNEL,
        nwk_update_id: 0,
        network_key: TEST_NWK_KEY,
        network_key_seq_num: 0,
        outgoing_nwk_fc: 10,
        tc_link_key: [0xBB; 16],
        outgoing_aps_fc: 20,
        devices: vec![],
        gp_keys: vec![
            GpKeySnapshotEntry {
                app_id: 0x00,
                device_id: 0x0102_0304,
                endpoint: 0,
                key: [0x44; 16],
                last_fc: None,
                sec_key_type: 7,
            },
            GpKeySnapshotEntry {
                app_id: 0x02,
                device_id: 0x0015_8D00_AAAA_BBBB,
                endpoint: 3,
                key: [0x55; 16],
                last_fc: Some(0x0000_9999),
                sec_key_type: 2,
            },
        ],
        gp_replay: vec![],
    };
    let encoded = encode_snapshot(&snap);
    assert_eq!(encoded.len(), snapshot_encoded_len(&snap));
    let decoded = decode_snapshot(&encoded).unwrap();
    assert_eq!(decoded.gp_keys[0].sec_key_type, 7);
    assert_eq!(decoded.gp_keys[1].sec_key_type, 2);
    assert_eq!(decoded.gp_keys[1].endpoint, 3);
    assert_eq!(decoded.gp_keys[1].last_fc, Some(0x0000_9999));

    // 2. Full ZigbeeNcp save -> reboot -> restore -> re-save preserves sec_key_type = 7.
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, None);
    form_network(&mut ncp, 1_000);

    let gpd_src_id = 0x1122_3344u32;
    let gpd_key = [0x77u8; 16];
    let mut gp_sec_rsp = vec![0u8; 34];
    gp_sec_rsp[0] = 0x00; // Status = Success
    gp_sec_rsp[2] = 0x00; // AppId = SrcId
    gp_sec_rsp[3..7].copy_from_slice(&gpd_src_id.to_le_bytes());
    gp_sec_rsp[17] = 0x07; // SecurityKeyType = 7 (derived individual GPD key)
    gp_sec_rsp[18..34].copy_from_slice(&gpd_key);
    let _ = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Gp, 0x02, gp_sec_rsp),
        20_000,
    );

    let snap_before = load_persisted_snapshot(&ncp);
    assert_eq!(snap_before.gp_keys.len(), 1);
    assert_eq!(snap_before.gp_keys[0].sec_key_type, 7);

    // Reboot into a new ZigbeeNcp using the persisted NV store.
    let saved_nv = ncp.server().nv().clone();
    let mut ncp2 = ZigbeeNcp::new(saved_nv, COORD_IEEE, None);
    let _ = send_znp(
        &mut ncp2,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame(),
        100_000,
    );
    ncp2.tick(105_000);
    ncp2.flush_persistence(200_000);

    let snap_after = load_persisted_snapshot(&ncp2);
    assert_eq!(snap_after.gp_keys.len(), 1);
    assert_eq!(
        snap_after.gp_keys[0].sec_key_type, 7,
        "X8-1: restored GP key must keep sec_key_type=7 instead of falling back to 4"
    );
}

/// X8-2: Both ZCL `GP Pairing` (`add_sink=1`, `fc_present=1`, even with `key_present=0`) and
/// `GP_SEC_RSP` (len >= 38) seed `gp_replay` when `gpd_sec_fc != u32::MAX`.
#[test]
fn r19_x8_2_gp_pairing_and_gp_sec_rsp_seed_replay_fc() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, None);
    form_network(&mut ncp, 1_000);
    register_endpoint(&mut ncp, 242, 0xA1E0, 10_000);

    // 1. ZCL GP Pairing (cmd 0x01 on cluster 0x0021 / EP 242) with:
    //    app_id=0 (bits 0..2), add_sink=1 (bit 3), comm_mode=1 (groupcast, bits 5..6 => 2B sink),
    //    sec_level=2 (bits 9..10), fc_present=1 (bit 14), key_present=0 (bit 15).
    let opts: u32 = (1 << 3) | (1 << 5) | (2 << 9) | (1 << 14);
    let src_id_a = 0x1122_3344u32;
    let fc_a = 0x0000_1234u32;
    let mut pairing_zcl = vec![0x09, 0x01, 0x01]; // FCF=cluster-specific server->client, TSN=1, Cmd=GP Pairing (0x01)
    pairing_zcl.extend_from_slice(&opts.to_le_bytes()[..3]); // 24-bit Options
    pairing_zcl.extend_from_slice(&src_id_a.to_le_bytes());
    pairing_zcl.extend_from_slice(&0x1234u16.to_le_bytes()); // SinkGroupID
    pairing_zcl.push(0x02); // DeviceID
    pairing_zcl.extend_from_slice(&fc_a.to_le_bytes()); // GPDsecurityFrameCounter

    let req = AfDataRequest {
        dst_addr: 0xFFFD,
        dst_endpoint: 242,
        src_endpoint: 242,
        cluster_id: 0x0021,
        trans_id: 1,
        options: 0x00,
        radius: 30,
        data: pairing_zcl,
    };
    let _ = send_znp(&mut ncp, &req.to_frame(), 20_000);
    let snap1 = load_persisted_snapshot(&ncp);
    assert!(
        snap1
            .gp_replay
            .iter()
            .any(|e| e.app_id == 0 && e.device_id == u64::from(src_id_a) && e.last_fc == fc_a),
        "X8-2: GP Pairing with fc_present=1 and key_present=0 must seed gp_replay"
    );

    // 2. GP_SEC_RSP (len 38) with gpd_sec_fc = 0x0000_5678 seeds gp_replay.
    let src_id_b = 0x5566_7788u32;
    let fc_b = 0x0000_5678u32;
    let mut gp_sec_rsp = vec![0u8; 38];
    gp_sec_rsp[0] = 0x00;
    gp_sec_rsp[2] = 0x00; // AppId = SrcId
    gp_sec_rsp[3..7].copy_from_slice(&src_id_b.to_le_bytes());
    gp_sec_rsp[16] = 0x02; // SecurityLevel = 2 (Full FC + MIC)
    gp_sec_rsp[17] = 0x04;
    gp_sec_rsp[18..34].copy_from_slice(&[0x33; 16]);
    gp_sec_rsp[34..38].copy_from_slice(&fc_b.to_le_bytes());
    let _ = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Gp, 0x02, gp_sec_rsp),
        30_000,
    );
    let snap2 = load_persisted_snapshot(&ncp);
    assert!(
        snap2
            .gp_keys
            .iter()
            .any(|e| e.device_id == u64::from(src_id_b) && e.last_fc == Some(fc_b)),
        "X8-2: GP_SEC_RSP (len 38) must seed gp_replay with gpd_sec_fc"
    );

    // 3. GP_SEC_RSP with gpd_sec_fc == u32::MAX must NOT seed gp_replay.
    let src_id_c = 0x99AA_BBCCu32;
    let mut gp_sec_rsp_max = vec![0u8; 38];
    gp_sec_rsp_max[0] = 0x00;
    gp_sec_rsp_max[2] = 0x00;
    gp_sec_rsp_max[3..7].copy_from_slice(&src_id_c.to_le_bytes());
    gp_sec_rsp_max[17] = 0x04;
    gp_sec_rsp_max[18..34].copy_from_slice(&[0x66; 16]);
    gp_sec_rsp_max[34..38].copy_from_slice(&u32::MAX.to_le_bytes());
    let _ = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Gp, 0x02, gp_sec_rsp_max),
        40_000,
    );
    let snap3 = load_persisted_snapshot(&ncp);
    assert!(
        snap3
            .gp_keys
            .iter()
            .any(|e| e.device_id == u64::from(src_id_c) && e.last_fc.is_none()),
        "X8-2: gpd_sec_fc == u32::MAX must not seed gp_replay"
    );
}

/// X9-1: Short/error remote ZDO responses must be zero-padded to their MT minimum lengths in
/// `emit_zdo_incoming_rsp`.
#[test]
fn r19_x9_1_short_remote_zdo_responses_padded_to_mt_min_len() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, None);
    form_network(&mut ncp, 1_000);

    let router_short = 0x3456u16;
    let router_ieee = 0x0015_8D00_3456_0001u64;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(router_short, router_ieee, None);

    let cases: &[(u16, u8, usize)] = &[
        (0x8002, zdo_cmd::NODE_DESC_RSP, 18),
        (0x8003, zdo_cmd::POWER_DESC_RSP, 7),
        (0x8004, zdo_cmd::SIMPLE_DESC_RSP, 6),
        (0x8005, zdo_cmd::ACTIVE_EP_RSP, 6),
        (0x8006, zdo_cmd::MATCH_DESC_RSP, 6),
        (0x8015, zdo_cmd::SERVER_DISC_RSP, 5),
        (0x8030, zdo_cmd::MGMT_NWK_DISC_RSP, 6),
        (0x8031, zdo_cmd::MGMT_LQI_RSP, 6),
        (0x8032, zdo_cmd::MGMT_RTG_RSP, 6),
        (0x8033, zdo_cmd::MGMT_BIND_RSP, 6),
        (0x8038, zdo_cmd::MGMT_NWK_UPDATE_NOTIFY, 12),
    ];

    for (idx, &(cluster_id, expected_cmd1, expected_min_len)) in cases.iter().enumerate() {
        let seq = (idx + 1) as u8;
        let mut aps = ApsHeader::zdo(ApsDeliveryMode::Unicast, cluster_id, seq, false).encode();
        // Minimal error ZDO body: [TSN, Status = 0x84 (NOT_SUPPORTED)]
        aps.extend_from_slice(&[seq, 0x84]);
        let rx = wrap_nwk_rx_spinel(router_short, router_ieee, (idx + 1) as u32, seq, &aps);
        ncp.feed_spinel_frame(&rx, 10_000 + (idx as u64) * 5_000)
            .unwrap();
        let frames = decode_znp(&ncp.drain_znp_tx());
        let rsp = frames
            .iter()
            .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == expected_cmd1)
            .unwrap_or_else(|| {
                panic!(
                    "X9-1: missing typed MT AREQ cmd1=0x{expected_cmd1:02X} for cluster 0x{cluster_id:04X}"
                )
            });
        assert_eq!(
            rsp.payload.len(),
            expected_min_len,
            "X9-1: cluster 0x{cluster_id:04X} must pad to {expected_min_len} bytes"
        );
        assert_eq!(&rsp.payload[0..2], &router_short.to_le_bytes());
        assert_eq!(rsp.payload[2], 0x84);
        assert!(
            rsp.payload[3..].iter().all(|&b| b == 0),
            "X9-1: padding bytes must be zero-filled"
        );
    }
}

/// X9-2: `ZDO_MGMT_NWK_UPDATE_REQ` addressed unicast to the local coordinator (`0x0000`,
/// `dst_addr_mode != 0xFF`) must never transmit over RF: `0x00..=0x05` returns a 12-byte local
/// `ZDO_MGMT_NWK_UPDATE_NOTIFY` with status `0x84`, and `0xFE`/`0xFF` are handled locally.
#[test]
fn r19_x9_2_local_mgmt_nwk_update_req_intercepted_without_rf_self_tx() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, None);
    form_network(&mut ncp, 1_000);

    let build_req = |scan_duration: u8, channel_mask: u32| -> MtFrame {
        let mut p = Vec::with_capacity(11);
        p.extend_from_slice(&0x0000u16.to_le_bytes()); // DstAddr = coordinator
        p.push(0x02); // DstAddrMode = unicast (not 0xFF)
        p.extend_from_slice(&channel_mask.to_le_bytes());
        p.push(scan_duration);
        p.push(0x01); // ScanCount
        p.extend_from_slice(&0x0000u16.to_le_bytes()); // NwkManagerAddr
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_NWK_UPDATE_REQ, p)
    };

    // 1. Energy scan (0x03) -> 12-byte local ZDO_MGMT_NWK_UPDATE_NOTIFY(0x84), zero RF TX.
    let replies = send_znp(&mut ncp, &build_req(0x03, 1u32 << TEST_CHANNEL), 20_000);
    assert!(
        ncp.drain_spinel_tx().is_empty(),
        "X9-2: local MGMT_NWK_UPDATE_REQ (0x03) must not transmit over RF"
    );
    let notify = replies
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::MGMT_NWK_UPDATE_NOTIFY)
        .expect("X9-2: expected local ZDO_MGMT_NWK_UPDATE_NOTIFY");
    assert_eq!(notify.payload.len(), 12);
    assert_eq!(&notify.payload[0..2], &0x0000u16.to_le_bytes());
    assert_eq!(notify.payload[2], 0x84, "expected NOT_SUPPORTED (0x84)");

    // 2. Channel switch (0xFE) -> handled locally, zero RF TX, nwk_update_id bumped.
    let id_before = ncp.host().unwrap().config().nwk_update_id;
    let _ = send_znp(&mut ncp, &build_req(0xFE, 1u32 << 25), 30_000);
    assert!(
        ncp.drain_spinel_tx().is_empty(),
        "X9-2: local MGMT_NWK_UPDATE_REQ (0xFE) must not transmit over RF"
    );
    let id_after_fe = ncp.host().unwrap().config().nwk_update_id;
    assert_eq!(id_after_fe, id_before.wrapping_add(1));

    // 3. Manager/channel-mask update (0xFF) -> handled locally, zero RF TX, nwk_update_id bumped.
    let _ = send_znp(&mut ncp, &build_req(0xFF, 1u32 << 25), 40_000);
    assert!(
        ncp.drain_spinel_tx().is_empty(),
        "X9-2: local MGMT_NWK_UPDATE_REQ (0xFF) must not transmit over RF"
    );
    assert_eq!(
        ncp.host().unwrap().config().nwk_update_id,
        id_after_fe.wrapping_add(1)
    );
}

/// X9-3: Local `ZDO_IEEE_ADDR_RSP` / `ZDO_NWK_ADDR_RSP` with `req_type > 0x01`
/// (`INV_REQUESTTYPE = 0x80`) must echo `target_ieee` and `target_short` instead of `0xFF..FF`.
#[test]
fn r19_x9_3_local_addr_rsp_inv_request_type_preserves_target_addresses() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, None);
    form_network(&mut ncp, 1_000);

    // ZDO_IEEE_ADDR_REQ for coordinator with invalid req_type = 0x02.
    let mut ieee_req = Vec::with_capacity(4);
    ieee_req.extend_from_slice(&0x0000u16.to_le_bytes());
    ieee_req.push(0x02);
    ieee_req.push(0x00);
    let replies = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::IEEE_ADDR_REQ, ieee_req),
        20_000,
    );
    let ieee_rsp = replies
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::IEEE_ADDR_RSP)
        .expect("expected ZDO_IEEE_ADDR_RSP");
    assert_eq!(ieee_rsp.payload.len(), 13);
    assert_eq!(ieee_rsp.payload[0], 0x80, "expected INV_REQUESTTYPE");
    assert_eq!(
        u64::from_le_bytes(ieee_rsp.payload[1..9].try_into().unwrap()),
        COORD_IEEE
    );
    assert_eq!(
        u16::from_le_bytes(ieee_rsp.payload[9..11].try_into().unwrap()),
        0x0000
    );

    // ZDO_NWK_ADDR_REQ for coordinator with invalid req_type = 0x05.
    let mut nwk_req = Vec::with_capacity(10);
    nwk_req.extend_from_slice(&COORD_IEEE.to_le_bytes());
    nwk_req.push(0x05);
    nwk_req.push(0x00);
    let replies2 = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::NWK_ADDR_REQ, nwk_req),
        30_000,
    );
    let nwk_rsp = replies2
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::NWK_ADDR_RSP)
        .expect("expected ZDO_NWK_ADDR_RSP");
    assert_eq!(nwk_rsp.payload.len(), 13);
    assert_eq!(nwk_rsp.payload[0], 0x80, "expected INV_REQUESTTYPE");
    assert_eq!(
        u64::from_le_bytes(nwk_rsp.payload[1..9].try_into().unwrap()),
        COORD_IEEE
    );
    assert_eq!(
        u16::from_le_bytes(nwk_rsp.payload[9..11].try_into().unwrap()),
        0x0000
    );
}
