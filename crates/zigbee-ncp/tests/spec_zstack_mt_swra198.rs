//! Strict TDD spec-compliance tests for TI Z-Stack Monitor and Test API (`SWRA198` Rev 1.19)
//! and Zigbee PRO R23.1 §2.4 (ZDP).
//!
//! Covers:
//! 1. Local coordinator (`0x0000`) ZDO SREQs (`SWRA198` §3.12.1.1–3.12.1.2, §3.12.1.17–3.12.1.19,
//!    pp. 120–121, 134–136; §3.12.2.1–3.12.2.2, §3.12.2.16–3.12.2.18, pp. 165–166, 177–179).
//! 2. `ZDO_NWK_ADDR_RSP` (`0x4580`) & `ZDO_IEEE_ADDR_RSP` (`0x4581`) 13-byte minimum payload
//!    (`SWRA198` §3.12.2.1–3.12.2.2, pp. 165–166 / PDF pp. 179–180).
//! 3. Missing ZDO SREQs: `ZDO_POWER_DESC_REQ` (`0x2503`, §3.12.1.4 p. 122 / PDF p. 136),
//!    `ZDO_MATCH_DESC_REQ` (`0x2506`, §3.12.1.7 p. 125 / PDF p. 139),
//!    `ZDO_MGMT_NWK_UPDATE_REQ` (`0x2537` -> OTA `0x0038`, §3.12.1.23 pp. 140–141 / PDF pp. 154–155,
//!    Zigbee R23.1 §2.4.3.3.9 pp. 148–149), and `ZDO_MSG_CB_REMOVE` (`0x253F`, §3.12.1.25 p. 143 / PDF p. 157).
//! 4. `AF_DATA_CONFIRM` (`0x4480`, §3.2.1.1/§3.2.2.1 p. 17 / PDF p. 31) async delivery status
//!    (`0x00` on APS ACK, `0xB7 ZApsNoAck` on retry exhaustion) when `AF_ACK_REQUEST (0x10)` is set.
//! 5. `AF_DATA_REQUEST` (`0x2401`, §3.2.1.2 pp. 8–9 / PDF pp. 22–23) options/radius &
//!    `AF_INCOMING_MSG` (`0x4481`, §3.2.1.3 p. 18 / PDF p. 32) metadata (`trans_seq_num`,
//!    `msg_result_radius`, `security_use`, `mac_src_addr`).
//! 6. `EX_DEVICE_LIST` (`0x0003`) live direct SED backup export via `SYS_NV_LENGTH` / `SYS_NV_READ`
//!    (`SWRA198` §3.8.1.29–3.8.1.30 pp. 88–89 / PDF pp. 102–103).

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::{
    build_aps_ack_into, decrypt_nwk_frame, encrypt_nwk_frame, ApsDeliveryMode, ApsHeader,
    NwkAuxSecHeader, NwkFrameControl, NwkHeader, CLUSTER_ON_OFF, PROFILE_HA, PROFILE_ZDO,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::nv::{EX_ADDRMGR, EX_DEVICE_LIST, NV_PRECFGKEY, NV_SYS_ID_ZSTACK};
use zigbee_znp::{
    af_cmd, bdb_mode, sys_cmd, zdo_cmd, AfDataConfirm, AfDataRequest, AfIncomingMsg, AfRegisterReq,
    AppCnfBdbSetChannelReq, AppCnfBdbStartCommissioningReq, InMemoryNvStore, MtCmdType, MtFrame,
    MtFrameDecoder, MtSubsys, SysNvKeyReq, SysNvReadReq, SysOsalNvWriteReq, UtilAssocFindDeviceRsp,
    ZdoMsgCbRegisterReq, ZnpStatus,
};

const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const DEVICE_IEEE: u64 = 0x0015_8D00_0234_5678;
const RELAY_IEEE: u64 = 0x0015_8D00_0555_5555;
const DEVICE_SHORT: u16 = 0x3456;
const RELAY_SHORT: u16 = 0x5555;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
];
const TEST_TCLK_SEED: [u8; 32] = [0x5A; 32];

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

fn form_test_network() -> ZigbeeNcp<InMemoryNvStore> {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    let _ = send_znp(
        &mut ncp,
        &SysOsalNvWriteReq {
            id: NV_PRECFGKEY,
            offset: 0,
            value: TEST_NWK_KEY.to_vec(),
        }
        .to_frame(),
        1_000,
    );
    let _ = send_znp(
        &mut ncp,
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << 15,
        }
        .to_frame(),
        2_000,
    );
    let _ = send_znp(
        &mut ncp,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame(),
        3_000,
    );
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();
    ncp
}

fn wrap_nwk_as_spinel(
    pan_id: u16,
    mac_src_short: u16,
    nwk_hdr: &NwkHeader,
    aux: &NwkAuxSecHeader,
    aps_bytes: &[u8],
    mac_seq: u8,
) -> Vec<u8> {
    let enc_nwk = encrypt_nwk_frame(nwk_hdr, aux, aps_bytes, &TEST_NWK_KEY).unwrap();
    let mac_builder = FrameBuilder {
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
        seq_num: Some(mac_seq),
        dst_pan_id: Some(pan_id),
        dst_addr: Addr::Short(0x0000),
        src_pan_id: None,
        src_addr: Addr::Short(mac_src_short),
        aux_security: None,
        header_ies: &[],
        payload: &enc_nwk,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(&mac_builder, &mut psdu).unwrap();

    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: &psdu[..psdu_len],
    };
    let mut raw = vec![0u8; psdu_len + 16];
    let sp_len = encode_spinel_frame(&sp, &mut raw).unwrap();
    raw.truncate(sp_len);
    raw
}

fn inject_remote_zdo(
    ncp: &mut ZigbeeNcp<InMemoryNvStore>,
    src_short: u16,
    cluster_id: u16,
    zdo_payload: &[u8],
    frame_counter: u32,
    now_us: u64,
) -> Vec<MtFrame> {
    let pan_id = ncp.server().pan_id();
    let mut aps = ApsHeader::zdo(
        ApsDeliveryMode::Unicast,
        cluster_id,
        frame_counter as u8,
        false,
    )
    .encode();
    aps.extend_from_slice(zdo_payload);

    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: 0x0000,
        src_addr: src_short,
        radius: 10,
        seq_num: frame_counter as u8,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(frame_counter, DEVICE_IEEE, 0);
    let raw = wrap_nwk_as_spinel(pan_id, src_short, &nwk_hdr, &aux, &aps, frame_counter as u8);
    ncp.feed_spinel_frame(&raw, now_us).unwrap();
    decode_znp(&ncp.drain_znp_tx())
}

// ===========================================================================
// 1. Local coordinator (0x0000) ZDO SREQs (Z2M Network Map)
//    SWRA198 §3.12.1.1–3.12.1.2 (pp. 120–121), §3.12.1.17–3.12.1.19 (pp. 134–136),
//    §3.12.2.1–3.12.2.2 (pp. 165–166), §3.12.2.16–3.12.2.18 (pp. 177–179)
// ===========================================================================

#[test]
fn local_coord_zdo_sreqs_answered_locally_without_rf_tx() {
    let mut ncp = form_test_network();

    // Seed a direct router (0x2001) via Device_annce, a direct sleepy SED (0x2002),
    // and a multi-hop device (0x2003) routed via 0x2001.
    let router_ieee = 0x0015_8D00_1111_2001u64;
    let sed_ieee = 0x0015_8D00_1111_2002u64;
    let far_ieee = 0x0015_8D00_1111_2003u64;
    {
        let host = ncp.host_mut().unwrap();
        host.import_backup_device(0x2001, router_ieee, None);
        host.import_backup_device(0x2002, sed_ieee, None);
        host.import_backup_device(0x2003, far_ieee, None);
        assert!(host.mark_backup_end_device(0x2002, false));
        host.seed_source_route(0x2003, &[0x2001], 10_000);
    }
    // Inject a direct Device_annce from router 0x2001 so it enters the 1-hop neighbor table.
    let mut annce = vec![0x01]; // TSN
    annce.extend_from_slice(&0x2001u16.to_le_bytes());
    annce.extend_from_slice(&router_ieee.to_le_bytes());
    annce.push(0x8E); // FFD + mains + rxOnWhenIdle + allocAddr
    let pan_id = ncp.server().pan_id();
    let mut aps = ApsHeader::zdo(ApsDeliveryMode::Broadcast, 0x0013, 1, false).encode();
    aps.extend_from_slice(&annce);
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: 0xFFFD,
        src_addr: 0x2001,
        radius: 10,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(1, router_ieee, 0);
    let raw = wrap_nwk_as_spinel(pan_id, 0x2001, &nwk_hdr, &aux, &aps, 1);
    ncp.feed_spinel_frame(&raw, 15_000).unwrap();
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();

    // 1a. ZDO_MGMT_LQI_REQ (0x2531) targeting 0x0000 -> ZDO_MGMT_LQI_RSP (0x45B1) locally
    let lqi_req = MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_LQI_REQ, vec![0x00, 0x00, 0x00]);
    let rsp = send_znp(&mut ncp, &lqi_req, 20_000);
    assert!(
        ncp.drain_spinel_tx().is_empty(),
        "local ZDO_MGMT_LQI_REQ(0x0000) must NOT transmit over RF"
    );
    let lqi_areq = rsp
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::MGMT_LQI_RSP
        })
        .expect("expected local ZDO_MGMT_LQI_RSP (0x45B1)");
    assert_eq!(&lqi_areq.payload[0..2], &0x0000u16.to_le_bytes()); // SrcAddr
    assert_eq!(lqi_areq.payload[2], 0x00); // Status = SUCCESS
    assert_eq!(lqi_areq.payload[3], 2); // NeighborTableEntries = 2 (0x2001 + 0x2002)
    assert_eq!(lqi_areq.payload[4], 0); // StartIndex
    assert_eq!(lqi_areq.payload[5], 2); // NeighborTableListCount
    assert_eq!(lqi_areq.payload.len(), 6 + 2 * 22);

    // 1b. ZDO_MGMT_RTG_REQ (0x2532) targeting 0x0000 -> ZDO_MGMT_RTG_RSP (0x45B2) locally
    let rtg_req = MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_RTG_REQ, vec![0x00, 0x00, 0x00]);
    let rsp = send_znp(&mut ncp, &rtg_req, 25_000);
    assert!(
        ncp.drain_spinel_tx().is_empty(),
        "local ZDO_MGMT_RTG_REQ(0x0000) must NOT transmit over RF"
    );
    let rtg_areq = rsp
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::MGMT_RTG_RSP
        })
        .expect("expected local ZDO_MGMT_RTG_RSP (0x45B2)");
    assert_eq!(&rtg_areq.payload[0..2], &0x0000u16.to_le_bytes()); // SrcAddr
    assert_eq!(rtg_areq.payload[2], 0x00); // Status
    assert_eq!(rtg_areq.payload[3], 1); // RoutingTableEntries
    assert_eq!(rtg_areq.payload[4], 0); // StartIndex
    assert_eq!(rtg_areq.payload[5], 1); // RoutingTableListCount
    assert_eq!(&rtg_areq.payload[6..8], &0x2003u16.to_le_bytes()); // DstAddr
    assert_eq!(rtg_areq.payload[8], 0x00); // Active
    assert_eq!(&rtg_areq.payload[9..11], &0x2001u16.to_le_bytes()); // NextHop

    // 1c. ZDO_MGMT_BIND_REQ (0x2533) targeting 0x0000 -> ZDO_MGMT_BIND_RSP (0x45B3) locally
    let bind_req = MtFrame::sreq(
        MtSubsys::Zdo,
        zdo_cmd::MGMT_BIND_REQ,
        vec![0x00, 0x00, 0x00],
    );
    let rsp = send_znp(&mut ncp, &bind_req, 30_000);
    assert!(
        ncp.drain_spinel_tx().is_empty(),
        "local ZDO_MGMT_BIND_REQ(0x0000) must NOT transmit over RF"
    );
    let bind_areq = rsp
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::MGMT_BIND_RSP
        })
        .expect("expected local ZDO_MGMT_BIND_RSP (0x45B3)");
    assert_eq!(bind_areq.payload, vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);

    // 1d. ZDO_IEEE_ADDR_REQ (0x2501) targeting 0x0000 (extended) -> ZDO_IEEE_ADDR_RSP (0x4581)
    let ieee_req = MtFrame::sreq(
        MtSubsys::Zdo,
        zdo_cmd::IEEE_ADDR_REQ,
        vec![0x00, 0x00, 0x01, 0x00],
    );
    let rsp = send_znp(&mut ncp, &ieee_req, 35_000);
    assert!(
        ncp.drain_spinel_tx().is_empty(),
        "local ZDO_IEEE_ADDR_REQ(0x0000) must NOT transmit over RF"
    );
    let ieee_areq = rsp
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::IEEE_ADDR_RSP
        })
        .expect("expected local ZDO_IEEE_ADDR_RSP (0x4581)");
    assert_eq!(ieee_areq.payload[0], 0x00); // Status
    assert_eq!(&ieee_areq.payload[1..9], &COORD_IEEE.to_le_bytes());
    assert_eq!(&ieee_areq.payload[9..11], &0x0000u16.to_le_bytes());
    assert_eq!(ieee_areq.payload[11], 0); // StartIndex
    assert_eq!(ieee_areq.payload[12], 1); // NumAssocDev (Y5-2: EndDevice children only)
    assert_eq!(ieee_areq.payload.len(), 13 + 2);

    // 1e. ZDO_NWK_ADDR_REQ (0x2500) targeting coordinator IEEE (single) -> ZDO_NWK_ADDR_RSP (0x4580)
    let mut nwk_payload = COORD_IEEE.to_le_bytes().to_vec();
    nwk_payload.push(0x00); // Single device response
    nwk_payload.push(0x00); // StartIndex
    let nwk_req = MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::NWK_ADDR_REQ, nwk_payload);
    let rsp = send_znp(&mut ncp, &nwk_req, 40_000);
    assert!(
        ncp.drain_spinel_tx().is_empty(),
        "local ZDO_NWK_ADDR_REQ(coord_ieee) must NOT transmit over RF"
    );
    let nwk_areq = rsp
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::NWK_ADDR_RSP
        })
        .expect("expected local ZDO_NWK_ADDR_RSP (0x4580)");
    assert_eq!(nwk_areq.payload.len(), 13);
    assert_eq!(nwk_areq.payload[0], 0x00);
    assert_eq!(&nwk_areq.payload[1..9], &COORD_IEEE.to_le_bytes());
    assert_eq!(&nwk_areq.payload[9..11], &0x0000u16.to_le_bytes());
    assert_eq!(nwk_areq.payload[11], 0x00); // StartIndex
    assert_eq!(nwk_areq.payload[12], 0x00); // NumAssocDev
}

// ===========================================================================
// 2. ZDO_NWK_ADDR_RSP (0x4580) & ZDO_IEEE_ADDR_RSP (0x4581) 13-byte minimum
//    SWRA198 §3.12.2.1–3.12.2.2 (pp. 165–166 / PDF pp. 179–180)
// ===========================================================================

#[test]
fn nwk_and_ieee_addr_rsp_pad_11_byte_single_device_ota_to_13_bytes() {
    let mut ncp = form_test_network();

    // 11-byte OTA body (12 bytes with TSN): [TSN, Status, IEEE(8), NwkAddr(2)]
    let mut ota_single = vec![0x11, 0x00];
    ota_single.extend_from_slice(&DEVICE_IEEE.to_le_bytes());
    ota_single.extend_from_slice(&DEVICE_SHORT.to_le_bytes());

    let mut expected = ota_single[1..].to_vec();
    expected.extend_from_slice(&[0x00, 0x00]); // padded startindex=0, numassocdev=0
    assert_eq!(expected.len(), 13);

    let frames = inject_remote_zdo(&mut ncp, DEVICE_SHORT, 0x8000, &ota_single, 1, 10_000);
    let nwk_rsp = frames
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::NWK_ADDR_RSP
        })
        .expect("expected ZDO_NWK_ADDR_RSP (0x4580)");
    assert_eq!(nwk_rsp.payload, expected);

    let frames = inject_remote_zdo(&mut ncp, DEVICE_SHORT, 0x8001, &ota_single, 2, 20_000);
    let ieee_rsp = frames
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::IEEE_ADDR_RSP
        })
        .expect("expected ZDO_IEEE_ADDR_RSP (0x4581)");
    assert_eq!(ieee_rsp.payload, expected);
}

// ===========================================================================
// 3. Missing ZDO SREQs: POWER_DESC_REQ (0x2503), MATCH_DESC_REQ (0x2506),
//    MGMT_NWK_UPDATE_REQ (0x2537 -> OTA 0x0038), MSG_CB_REMOVE (0x253F)
//    SWRA198 §3.12.1.4 p.122, §3.12.1.7 p.125, §3.12.1.23 pp.140–141, §3.12.1.25 p.143
//    Zigbee PRO R23.1 §2.4.3.1.4, §2.4.3.1.7, §2.4.3.3.9 (pp. 130, 132, 148–149)
// ===========================================================================

#[test]
fn missing_zdo_sreqs_power_desc_match_desc_mgmt_nwk_update_and_msg_cb_remove() {
    let mut ncp = form_test_network();

    // Register AF endpoint 1 (HA profile, in cluster 0x0006, out cluster 0x0019)
    let _ = send_znp(
        &mut ncp,
        &AfRegisterReq {
            endpoint: 1,
            app_prof_id: PROFILE_HA,
            app_device_id: 0x0050,
            app_dev_ver: 0x01,
            latency_req: 0x00,
            in_clusters: vec![0x0006],
            out_clusters: vec![0x0019],
        }
        .to_frame(),
        5_000,
    );

    // 3a. ZDO_POWER_DESC_REQ (0x2503) to coordinator 0x0000 -> ZDO_POWER_DESC_RSP (0x4583)
    let pwr_local = MtFrame::sreq(
        MtSubsys::Zdo,
        zdo_cmd::POWER_DESC_REQ,
        vec![0x00, 0x00, 0x00, 0x00],
    );
    let rsp = send_znp(&mut ncp, &pwr_local, 10_000);
    assert!(ncp.drain_spinel_tx().is_empty());
    let pwr_areq = rsp
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::POWER_DESC_RSP
        })
        .expect("expected local ZDO_POWER_DESC_RSP (0x4583)");
    assert_eq!(
        pwr_areq.payload,
        vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0xC1]
    );

    // 3b. ZDO_MATCH_DESC_REQ (0x2506) to coordinator 0x0000 -> ZDO_MATCH_DESC_RSP (0x4586)
    let mut match_payload = Vec::new();
    match_payload.extend_from_slice(&0x0000u16.to_le_bytes()); // DstAddr
    match_payload.extend_from_slice(&0x0000u16.to_le_bytes()); // NwkAddrOfInterest
    match_payload.extend_from_slice(&PROFILE_HA.to_le_bytes()); // ProfileId
    match_payload.push(1); // NumInClusters
    match_payload.extend_from_slice(&0x0006u16.to_le_bytes()); // InCluster[0]
    match_payload.push(0); // NumOutClusters
    let match_local = MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MATCH_DESC_REQ, match_payload);
    let rsp = send_znp(&mut ncp, &match_local, 15_000);
    assert!(ncp.drain_spinel_tx().is_empty());
    let match_areq = rsp
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::MATCH_DESC_RSP
        })
        .expect("expected local ZDO_MATCH_DESC_RSP (0x4586)");
    assert_eq!(
        match_areq.payload,
        vec![0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01]
    );

    // 3c. ZDO_MGMT_NWK_UPDATE_REQ (0x2537) -> OTA ZDP cluster 0x0038 (Mgmt_NWK_Update_req)
    // SWRA198 §3.12.1.23: DstAddr(2), DstAddrMode(1), ChannelMask(4), ScanDuration(1), ScanCount(1), NwkManagerAddr(2)
    let mut upd_payload = Vec::new();
    upd_payload.extend_from_slice(&DEVICE_SHORT.to_le_bytes()); // DstAddr
    upd_payload.push(0x02); // ADDRESS_16_BIT
    upd_payload.extend_from_slice(&0x07FFF800u32.to_le_bytes()); // ChannelMask (all 11..26)
    upd_payload.push(0x03); // ScanDuration = 3 (ED scan)
    upd_payload.push(0x01); // ScanCount = 1
    upd_payload.extend_from_slice(&0x0000u16.to_le_bytes()); // NwkManagerAddr
    let upd_req = MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_NWK_UPDATE_REQ, upd_payload);
    let rsp = send_znp(&mut ncp, &upd_req, 20_000);
    assert!(
        rsp.iter().any(|f| {
            f.cmd_type == MtCmdType::Srsp
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::MGMT_NWK_UPDATE_REQ
                && f.payload == [0x00]
        }),
        "expected SRSP Success for ZDO_MGMT_NWK_UPDATE_REQ"
    );
    let tx_frames = ncp.drain_spinel_tx();
    let unicast_raw = tx_frames
        .iter()
        .find(|raw| {
            decode_spinel_frame(raw)
                .ok()
                .and_then(|sp| parse_frame(sp.payload).ok())
                .is_some_and(|m| m.prefix.dst_addr == Addr::Short(DEVICE_SHORT))
        })
        .expect("expected OTA Mgmt_NWK_Update_req unicast TX to DEVICE_SHORT");
    let sp = decode_spinel_frame(unicast_raw).unwrap();
    let mac = parse_frame(sp.payload).unwrap();
    let nwk = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None).unwrap();
    let (aps, aps_len) = ApsHeader::parse(&nwk.payload).unwrap();
    assert_eq!(aps.profile_id, Some(PROFILE_ZDO));
    assert_eq!(
        aps.cluster_id,
        Some(0x0038),
        "ZDO_MGMT_NWK_UPDATE_REQ (0x2537) MUST map to OTA ZDP cluster 0x0038"
    );
    let zdo_body = &nwk.payload[aps_len..];
    // OTA Mgmt_NWK_Update_req (R23.1 §2.4.3.3.9): [TSN(1), ScanChannels(4), ScanDuration(1), ScanCount(1)]
    assert_eq!(zdo_body.len(), 7);
    assert_eq!(&zdo_body[1..5], &0x07FFF800u32.to_le_bytes());
    assert_eq!(zdo_body[5], 0x03);
    assert_eq!(zdo_body[6], 0x01);

    // 3d. ZDO_MSG_CB_REMOVE (0x253F) removes a registered callback
    let _ = send_znp(
        &mut ncp,
        &ZdoMsgCbRegisterReq { cluster_id: 0x8005 }.to_frame(),
        30_000,
    );
    assert!(ncp.server().has_zdo_callback(0x8005));

    let rem_req = MtFrame::sreq(
        MtSubsys::Zdo,
        zdo_cmd::MSG_CB_REMOVE,
        0x8005u16.to_le_bytes().to_vec(),
    );
    let rsp = send_znp(&mut ncp, &rem_req, 35_000);
    assert!(rsp.iter().any(|f| {
        f.cmd_type == MtCmdType::Srsp
            && f.subsys == MtSubsys::Zdo
            && f.cmd1 == zdo_cmd::MSG_CB_REMOVE
            && f.payload == [0x00]
    }));
    assert!(!ncp.server().has_zdo_callback(0x8005));

    // Subsequent incoming Active_EP_rsp must NOT emit ZDO_MSG_CB_INCOMING (0x45FF)
    let ota = [0x44, 0x00, 0x56, 0x34, 0x01, 0x01];
    let frames = inject_remote_zdo(&mut ncp, DEVICE_SHORT, 0x8005, &ota, 1, 40_000);
    assert!(
        !frames
            .iter()
            .any(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::MSG_CB_INCOMING),
        "ZDO_MSG_CB_INCOMING must stop after ZDO_MSG_CB_REMOVE"
    );
}

// ===========================================================================
// 4. AF_DATA_CONFIRM (0x4480) async delivery status when AF_ACK_REQUEST (0x10) set
//    SWRA198 §3.2.1.1 / §3.2.2.1 (p. 17 / PDF p. 31)
// ===========================================================================

#[test]
fn af_data_confirm_async_on_aps_ack_and_zaps_no_ack_on_retry_exhaustion() {
    let mut ncp = form_test_network();
    let pan_id = ncp.server().pan_id();

    // 4a. Unicast with AF_ACK_REQUEST (0x10): NO confirm on enqueue, confirm(0x00) on APS ACK
    let req1 = AfDataRequest {
        dst_addr: DEVICE_SHORT,
        dst_endpoint: 1,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 0x2A,
        options: 0x10, // AF_ACK_REQUEST
        radius: 30,
        data: vec![0x01, 0x01, 0x01],
    };
    let rsp1 = send_znp(&mut ncp, &req1.to_frame(), 50_000);
    assert!(
        rsp1.iter().any(|f| {
            f.cmd_type == MtCmdType::Srsp
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::DATA_REQUEST
                && f.payload == [0x00]
        }),
        "expected SRSP Success"
    );
    assert!(
        !rsp1
            .iter()
            .any(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == af_cmd::DATA_CONFIRM),
        "AF_DATA_CONFIRM must NOT be emitted synthetically on enqueue when AF_ACK_REQUEST is set"
    );

    let spinel_tx = ncp.drain_spinel_tx();
    let unicast_raw = spinel_tx
        .iter()
        .find(|raw| {
            decode_spinel_frame(raw)
                .ok()
                .and_then(|sp| parse_frame(sp.payload).ok())
                .is_some_and(|m| m.prefix.dst_addr == Addr::Short(DEVICE_SHORT))
        })
        .expect("expected unicast TX to DEVICE_SHORT");
    let sp = decode_spinel_frame(unicast_raw).unwrap();
    let mac = parse_frame(sp.payload).unwrap();
    let nwk = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None).unwrap();
    let (aps, _) = ApsHeader::parse(&nwk.payload).unwrap();
    assert!(aps.ack_request, "APS ack_request must be set");

    // Inject matching APS ACK from DEVICE_SHORT
    let mut ack_buf = [0u8; 8];
    let ack_len = build_aps_ack_into(&aps, &mut ack_buf);
    let ack_nwk = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: 0x0000,
        src_addr: DEVICE_SHORT,
        radius: 10,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(1, DEVICE_IEEE, 0);
    let raw_ack = wrap_nwk_as_spinel(pan_id, DEVICE_SHORT, &ack_nwk, &aux, &ack_buf[..ack_len], 1);
    ncp.feed_spinel_frame(&raw_ack, 60_000).unwrap();

    let znp_after_ack = decode_znp(&ncp.drain_znp_tx());
    let cnf1_frame = znp_after_ack
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::DATA_CONFIRM
        })
        .expect("expected AF_DATA_CONFIRM after APS ACK");
    let cnf1 = AfDataConfirm::decode(&cnf1_frame.payload).unwrap();
    assert_eq!(cnf1.status, ZnpStatus::Success.as_u8());
    assert_eq!(cnf1.endpoint, 1);
    assert_eq!(cnf1.trans_id, 0x2A);

    // 4b. Unicast with AF_ACK_REQUEST (0x10) and NO APS ACK -> AF_DATA_CONFIRM(0xB7 ZApsNoAck)
    let req2 = AfDataRequest {
        dst_addr: DEVICE_SHORT,
        dst_endpoint: 1,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 0x2B,
        options: 0x10, // AF_ACK_REQUEST
        radius: 30,
        data: vec![0x01, 0x02, 0x00],
    };
    let rsp2 = send_znp(&mut ncp, &req2.to_frame(), 100_000);
    assert!(
        !rsp2
            .iter()
            .any(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == af_cmd::DATA_CONFIRM),
        "no synthetic AF_DATA_CONFIRM on enqueue"
    );
    let _ = ncp.drain_spinel_tx();

    // Step through 3 APS retries (1.5 s each) + final timeout (total 4 * 1.5 s = 6 s)
    let mut now = 100_000u64;
    let mut got_no_ack = None;
    for _ in 0..8 {
        now += 1_600_000;
        ncp.tick(now);
        let _ = ncp.drain_spinel_tx();
        for f in decode_znp(&ncp.drain_znp_tx()) {
            if f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::DATA_CONFIRM
            {
                got_no_ack = Some(AfDataConfirm::decode(&f.payload).unwrap());
            }
        }
    }
    let cnf2 = got_no_ack.expect("expected AF_DATA_CONFIRM(0xB7 ZApsNoAck) on retry exhaustion");
    assert_eq!(cnf2.status, ZnpStatus::ApsNoAck.as_u8());
    assert_eq!(cnf2.status, 0xB7);
    assert_eq!(cnf2.endpoint, 1);
    assert_eq!(cnf2.trans_id, 0x2B);
}

// ===========================================================================
// 5. AF_DATA_REQUEST options/radius & AF_INCOMING_MSG metadata
//    SWRA198 §3.2.1.2 (pp. 8–9 / PDF pp. 22–23), §3.2.1.3 (p. 18 / PDF p. 32)
// ===========================================================================

#[test]
fn af_data_request_options_radius_and_af_incoming_msg_metadata() {
    let mut ncp = form_test_network();
    let pan_id = ncp.server().pan_id();

    // 5a. Unicast with options=0x00 (no AF_ACK_REQUEST) and custom radius=7
    let req = AfDataRequest {
        dst_addr: DEVICE_SHORT,
        dst_endpoint: 1,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 0x33,
        options: 0x00, // NO AF_ACK_REQUEST
        radius: 7,
        data: vec![0x01, 0x05, 0x01],
    };
    let rsp = send_znp(&mut ncp, &req.to_frame(), 50_000);
    // Without AF_ACK_REQUEST, confirm is emitted immediately on enqueue.
    let cnf_frame = rsp
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::DATA_CONFIRM
        })
        .expect("expected immediate AF_DATA_CONFIRM when AF_ACK_REQUEST is clear");
    let cnf = AfDataConfirm::decode(&cnf_frame.payload).unwrap();
    assert_eq!(cnf.status, ZnpStatus::Success.as_u8());
    assert_eq!(cnf.trans_id, 0x33);

    let spinel_tx = ncp.drain_spinel_tx();
    let unicast_raw = spinel_tx
        .iter()
        .find(|raw| {
            decode_spinel_frame(raw)
                .ok()
                .and_then(|sp| parse_frame(sp.payload).ok())
                .is_some_and(|m| m.prefix.dst_addr == Addr::Short(DEVICE_SHORT))
        })
        .expect("expected unicast TX to DEVICE_SHORT");
    let sp = decode_spinel_frame(unicast_raw).unwrap();
    let mac = parse_frame(sp.payload).unwrap();
    let nwk = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None).unwrap();
    assert_eq!(nwk.header.radius, 7, "NWK radius must honor req.radius");
    let (aps, _) = ApsHeader::parse(&nwk.payload).unwrap();
    assert!(
        !aps.ack_request,
        "APS ack_request must be false when AF_ACK_REQUEST (0x10) is clear"
    );

    // Must NOT retry since ack_request is false
    ncp.tick(2_000_000);
    let retries: Vec<_> = ncp
        .drain_spinel_tx()
        .into_iter()
        .filter(|raw| {
            decode_spinel_frame(raw)
                .ok()
                .and_then(|s| parse_frame(s.payload).ok())
                .is_some_and(|m| m.prefix.dst_addr == Addr::Short(DEVICE_SHORT))
        })
        .collect();
    assert!(retries.is_empty(), "non-ACK unicast must not be retried");

    // 5b. Incoming multi-hop ZCL frame: verify trans_seq_num (aps_counter),
    //     msg_result_radius (nwk.radius), security_use, and mac_src_addr (1-hop relay)
    let mut aps_in = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 0x7B, false).encode();
    // ZCL frame with TSN=0x09 (intentionally different from aps_counter=0x7B!)
    aps_in.extend_from_slice(&[0x18, 0x09, 0x0B, 0x01, 0x00]);
    let nwk_in = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: 0x0000,
        src_addr: DEVICE_SHORT,
        radius: 12,
        seq_num: 2,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(2, RELAY_IEEE, 0);
    let raw_in = wrap_nwk_as_spinel(pan_id, RELAY_SHORT, &nwk_in, &aux, &aps_in, 2);
    ncp.feed_spinel_frame(&raw_in, 2_100_000).unwrap();

    let znp_in = decode_znp(&ncp.drain_znp_tx());
    let inc_frame = znp_in
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::INCOMING_MSG
        })
        .expect("expected AF_INCOMING_MSG");
    let inc = AfIncomingMsg::decode(&inc_frame.payload).unwrap();
    assert_eq!(inc.src_addr, DEVICE_SHORT);
    assert_eq!(
        inc.mac_src_addr,
        Some(RELAY_SHORT),
        "mac_src_addr must be 1-hop MAC source (relay), not NWK src_addr"
    );
    assert_eq!(
        inc.trans_seq_num, 0x7B,
        "trans_seq_num must be aps.aps_counter, not ZCL TSN"
    );
    assert_eq!(
        inc.msg_result_radius,
        Some(12),
        "msg_result_radius must be nwk_header.radius"
    );
    assert_eq!(
        inc.security_use, 0,
        "security_use must reflect aps.security (0 for NWK-only secured frame)"
    );
}

// ===========================================================================
// 6. EX_DEVICE_LIST (0x0003) live direct SED backup export
//    SWRA198 §3.8.1.29–3.8.1.30 (pp. 88–89 / PDF pp. 102–103)
// ===========================================================================

#[test]
fn ex_device_list_backup_export_synthesizes_live_direct_seds() {
    let mut ncp = form_test_network();

    let sed_sleepy_ieee = 0x0015_8D00_4400_0001u64;
    let sed_rxon_ieee = 0x0015_8D00_4400_0002u64;
    let router_ieee = 0x0015_8D00_4400_0003u64;
    {
        let host = ncp.host_mut().unwrap();
        host.import_backup_device(0x4401, sed_sleepy_ieee, None);
        host.import_backup_device(0x4402, sed_rxon_ieee, None);
        host.import_backup_device(0x4403, router_ieee, None);
        assert!(host.mark_backup_end_device(0x4401, false)); // CHILD_RFD (0x01)
        assert!(host.mark_backup_end_device(0x4402, true)); // CHILD_RFD_RX_IDLE (0x02)
    }

    // Query SYS_NV_LENGTH for EX_DEVICE_LIST sub_ids 0, 1, 2
    let len0_rsp = send_znp(
        &mut ncp,
        &SysNvKeyReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_DEVICE_LIST,
            sub_id: 0,
        }
        .to_frame(sys_cmd::NV_LENGTH),
        10_000,
    );
    assert_eq!(
        u32::from_le_bytes(len0_rsp[0].payload.clone().try_into().unwrap()),
        28,
        "EX_DEVICE_LIST[0] must report 28-byte associated_devices_t length"
    );

    let len1_rsp = send_znp(
        &mut ncp,
        &SysNvKeyReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_DEVICE_LIST,
            sub_id: 1,
        }
        .to_frame(sys_cmd::NV_LENGTH),
        11_000,
    );
    assert_eq!(
        u32::from_le_bytes(len1_rsp[0].payload.clone().try_into().unwrap()),
        28,
        "EX_DEVICE_LIST[1] must report 28-byte associated_devices_t length"
    );

    let len2_rsp = send_znp(
        &mut ncp,
        &SysNvKeyReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_DEVICE_LIST,
            sub_id: 2,
        }
        .to_frame(sys_cmd::NV_LENGTH),
        12_000,
    );
    assert_eq!(
        u32::from_le_bytes(len2_rsp[0].payload.clone().try_into().unwrap()),
        0,
        "EX_DEVICE_LIST[2] must be 0 (router 0x4403 is not a direct end-device child)"
    );

    // Read EX_DEVICE_LIST[0] and EX_DEVICE_LIST[1] and verify addr_idx matches EX_ADDRMGR
    for (sub_id, expected_short, expected_ieee, expected_rel) in [
        (0u16, 0x4401u16, sed_sleepy_ieee, 0x01u8),
        (1u16, 0x4402u16, sed_rxon_ieee, 0x02u8),
    ] {
        let rd = send_znp(
            &mut ncp,
            &SysNvReadReq {
                sys_id: NV_SYS_ID_ZSTACK,
                item_id: EX_DEVICE_LIST,
                sub_id,
                offset: 0,
                len: 28,
            }
            .to_frame(),
            20_000 + u64::from(sub_id) * 1_000,
        );
        assert_eq!(rd[0].cmd1, sys_cmd::NV_READ);
        assert_eq!(rd[0].payload[0], ZnpStatus::Success.as_u8());
        assert_eq!(rd[0].payload[1], 28);
        let rec = UtilAssocFindDeviceRsp::decode(&rd[0].payload[2..30]).unwrap();
        assert_eq!(rec.short_addr, expected_short);
        assert_eq!(rec.node_relation, expected_rel);

        // Cross-check EX_ADDRMGR[rec.addr_idx] resolves to the exact same IEEE & short!
        let am = send_znp(
            &mut ncp,
            &SysNvReadReq {
                sys_id: NV_SYS_ID_ZSTACK,
                item_id: EX_ADDRMGR,
                sub_id: rec.addr_idx,
                offset: 0,
                len: 11,
            }
            .to_frame(),
            30_000 + u64::from(sub_id) * 1_000,
        );
        assert_eq!(am[0].payload[0], ZnpStatus::Success.as_u8());
        assert_eq!(&am[0].payload[3..5], &expected_short.to_le_bytes());
        assert_eq!(&am[0].payload[5..13], &expected_ieee.to_le_bytes());
    }
}
