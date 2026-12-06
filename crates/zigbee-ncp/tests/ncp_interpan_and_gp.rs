//! End-to-end integration tests for Inter-PAN / Touchlink (`13-0402` §10),
//! Zigbee Green Power (`14-0563`) stub-NWK RX (`GP_DATA_IND`), and EP 242
//! `PROFILE_GP` (`0xA1E0`) Green Power Proxy Basic ZCL roundtrip.

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::{
    decrypt_nwk_frame, encode_gp_frame_into, encrypt_nwk_frame, ApsDeliveryMode, ApsFrameType,
    ApsHeader, GpAppId, GpDirection, GpFrame, GpSecurityLevel, HostEvent, NwkAuxSecHeader,
    NwkFrameControl, NwkFrameType, NwkHeader, CLUSTER_GREEN_POWER, CLUSTER_TOUCHLINK,
    ENDPOINT_GREEN_POWER, NWK_INTERPAN_FCF, PROFILE_GP, PROFILE_ZLL,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    af_cmd, bdb_mode, gp_cmd, AfDataConfirm, AfDataRequest, AfDataRequestExt, AfIncomingMsg,
    AfIncomingMsgExt, AfInterPanCtlReq, AfRegisterReq, AppCnfBdbSetChannelReq,
    AppCnfBdbStartCommissioningReq, GpDataIndRef, InMemoryNvStore, InterPanCtlCmd, MtCmdType,
    MtFrame, MtFrameDecoder, MtSubsys, SysOsalNvWriteReq, ZnpStatus, NV_PANID, NV_PRECFGKEY,
};

const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const BULB_IEEE: u64 = 0x0017_8801_08AB_CDEF;
const ROUTER_IEEE: u64 = 0x0015_8D00_0234_5678;
const ROUTER_SHORT: u16 = 0x1234;
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 15;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
];

fn decode_znp_frames(raw_frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in raw_frames {
        out.extend(dec.feed(raw));
    }
    out
}

fn wrap_spinel_rx_psdu(psdu: &[u8]) -> Vec<u8> {
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: psdu,
    };
    let mut raw = vec![0u8; psdu.len() + 16];
    let len = encode_spinel_frame(&sp, &mut raw).unwrap();
    raw.truncate(len);
    raw
}

fn send_znp(ncp: &mut ZigbeeNcp<InMemoryNvStore>, frame: &MtFrame, now_us: u64) -> Vec<MtFrame> {
    ncp.feed_znp_bytes(&frame.encode(), now_us);
    decode_znp_frames(&ncp.drain_znp_tx())
}

fn form_test_network() -> ZigbeeNcp<InMemoryNvStore> {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0x5A; 32]));

    // Write PAN ID and preconfigured network key before formation.
    let _ = send_znp(
        &mut ncp,
        &SysOsalNvWriteReq {
            id: NV_PANID,
            offset: 0,
            value: TEST_PAN_ID.to_le_bytes().to_vec(),
        }
        .to_frame(),
        1_000,
    );
    let _ = send_znp(
        &mut ncp,
        &SysOsalNvWriteReq {
            id: NV_PRECFGKEY,
            offset: 0,
            value: TEST_NWK_KEY.to_vec(),
        }
        .to_frame(),
        2_000,
    );
    let _ = send_znp(
        &mut ncp,
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << TEST_CHANNEL,
        }
        .to_frame(),
        3_000,
    );
    let _ = send_znp(
        &mut ncp,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame(),
        4_000,
    );
    // Flush initial boot Link Status broadcast so test steps observe only their own TX frames.
    ncp.tick(5_000);
    let _ = ncp.drain_spinel_tx();
    assert!(ncp.host().is_some());
    assert_eq!(ncp.host().unwrap().config().pan_id, TEST_PAN_ID);
    assert_eq!(ncp.host().unwrap().config().channel, TEST_CHANNEL);
    ncp
}

#[test]
fn interpan_touchlink_ctl_tx_rx_and_channel_restore() {
    let mut ncp = form_test_network();

    // 1. Register Inter-PAN proxy endpoint 12.
    let reg_rsps = send_znp(
        &mut ncp,
        &AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Reg.as_u8(),
            data: [12, 0, 0, 0],
            data_len: 1,
        }
        .to_frame(),
        10_000,
    );
    assert_eq!(reg_rsps.len(), 1);
    assert_eq!(reg_rsps[0].cmd_type, MtCmdType::Srsp);
    assert_eq!(reg_rsps[0].subsys, MtSubsys::Af);
    assert_eq!(reg_rsps[0].cmd1, af_cmd::INTER_PAN_CTL);
    assert_eq!(reg_rsps[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(ncp.server().interpan_endpoint(), Some(12));

    // 2. Switch radio channel to Touchlink primary channel 11 via AF_INTER_PAN_CTL(Set, 11).
    let set_rsps = send_znp(
        &mut ncp,
        &AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Set.as_u8(),
            data: [11, 0, 0, 0],
            data_len: 1,
        }
        .to_frame(),
        20_000,
    );
    assert_eq!(set_rsps.len(), 1);
    assert_eq!(set_rsps[0].payload, vec![ZnpStatus::Success.as_u8()]);

    let spinel_set = ncp.drain_spinel_tx();
    assert_eq!(spinel_set.len(), 1);
    let sp = decode_spinel_frame(&spinel_set[0]).unwrap();
    assert_eq!(sp.cmd, SpinelCmd::PropValueSet);
    assert_eq!(sp.prop, Some(SpinelProp::PhyChan));
    assert_eq!(sp.payload, &[11]);

    // 3. Send Touchlink ScanRequest via AF_DATA_REQUEST_EXT (broadcast 0xFFFF, dst_pan_id=0xFFFF).
    let scan_req_zcl = vec![0x11, 0x01, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0x02, 0x12];
    let mut bcast_addr = [0u8; 8];
    bcast_addr[..2].copy_from_slice(&0xFFFFu16.to_le_bytes());
    let tx_rsps = send_znp(
        &mut ncp,
        &AfDataRequestExt {
            dst_addr_mode: 0x02,
            dst_addr: bcast_addr,
            dst_endpoint: 0xFE,
            dst_pan_id: 0xFFFF,
            src_endpoint: 12,
            cluster_id: CLUSTER_TOUCHLINK,
            trans_id: 0x33,
            options: 0x00,
            radius: 30,
            data: scan_req_zcl.clone(),
        }
        .to_frame(),
        30_000,
    );
    // Expect SRSP(Success) + AF_DATA_CONFIRM(Success, ep=12, trans_id=0x33).
    assert!(tx_rsps
        .iter()
        .any(|f| f.cmd_type == MtCmdType::Srsp && f.cmd1 == af_cmd::DATA_REQUEST_EXT));
    let confirm = tx_rsps
        .iter()
        .find(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == af_cmd::DATA_CONFIRM)
        .expect("AF_DATA_CONFIRM expected");
    let confirm = AfDataConfirm::decode(&confirm.payload).unwrap();
    assert_eq!(confirm.status, ZnpStatus::Success.as_u8());
    assert_eq!(confirm.endpoint, 12);
    assert_eq!(confirm.trans_id, 0x33);

    // Inspect emitted Spinel StreamRaw MAC frame.
    let spinel_tx = ncp.drain_spinel_tx();
    assert_eq!(spinel_tx.len(), 1);
    let sp = decode_spinel_frame(&spinel_tx[0]).unwrap();
    assert_eq!(sp.cmd, SpinelCmd::PropValueSet);
    assert_eq!(sp.prop, Some(SpinelProp::StreamRaw));
    let mac = parse_frame(sp.payload).unwrap();
    assert_eq!(mac.prefix.fcf.frame_type, FrameType::Data);
    assert!(!mac.prefix.fcf.pan_id_compression);
    assert!(!mac.prefix.fcf.ack_request);
    assert_eq!(mac.prefix.dst_pan_id, Some(0xFFFF));
    assert_eq!(mac.prefix.dst_addr, Addr::Short(0xFFFF));
    assert_eq!(mac.prefix.src_pan_id, Some(TEST_PAN_ID));
    assert_eq!(mac.prefix.src_addr, Addr::Extended(COORD_IEEE));
    assert_eq!(&mac.payload[..2], &NWK_INTERPAN_FCF);
    let (aps, aps_len) = ApsHeader::parse(&mac.payload[2..]).unwrap();
    assert_eq!(aps.frame_type, ApsFrameType::InterPan);
    assert_eq!(aps.delivery_mode, ApsDeliveryMode::Broadcast);
    assert_eq!(aps.cluster_id, Some(CLUSTER_TOUCHLINK));
    assert_eq!(aps.profile_id, Some(PROFILE_ZLL));
    assert_eq!(&mac.payload[2 + aps_len..], scan_req_zcl.as_slice());

    // 4. Inject incoming Inter-PAN ScanResponse from an unjoined bulb on PAN 0x4321.
    let scan_rsp_zcl = vec![0x19, 0x01, 0x01, 0xDE, 0xAD, 0xBE, 0xEF, 0x02];
    let rsp_aps = ApsHeader::interpan(
        ApsDeliveryMode::Unicast,
        None,
        CLUSTER_TOUCHLINK,
        PROFILE_ZLL,
    );
    let mut rsp_mac_payload = Vec::new();
    rsp_mac_payload.extend_from_slice(&NWK_INTERPAN_FCF);
    rsp_mac_payload.extend_from_slice(&rsp_aps.encode());
    rsp_mac_payload.extend_from_slice(&scan_rsp_zcl);

    let rsp_builder = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::Data,
            security_enabled: false,
            frame_pending: false,
            ack_request: true,
            pan_id_compression: false,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Extended,
            frame_version: FrameVersion::Ieee2003,
            src_addr_mode: AddrMode::Extended,
        },
        seq_num: Some(7),
        dst_pan_id: Some(TEST_PAN_ID),
        dst_addr: Addr::Extended(COORD_IEEE),
        src_pan_id: Some(0x4321),
        src_addr: Addr::Extended(BULB_IEEE),
        aux_security: None,
        header_ies: &[],
        payload: &rsp_mac_payload,
    };
    let mut rsp_psdu = [0u8; MAX_PSDU_LEN];
    let rsp_len = build_frame(&rsp_builder, &mut rsp_psdu).unwrap();

    let ev = ncp
        .feed_spinel_frame(&wrap_spinel_rx_psdu(&rsp_psdu[..rsp_len]), 40_000)
        .unwrap();
    assert!(matches!(
        ev,
        Some(HostEvent::InterPanFrame {
            src_pan_id: 0x4321,
            src_ieee: Some(BULB_IEEE),
            src_short: None,
            cluster_id: CLUSTER_TOUCHLINK,
            profile_id: PROFILE_ZLL,
            group_id: None,
            was_broadcast: false,
            ..
        })
    ));

    let znp_inds = decode_znp_frames(&ncp.drain_znp_tx());
    assert_eq!(znp_inds.len(), 1);
    assert_eq!(znp_inds[0].cmd_type, MtCmdType::Areq);
    assert_eq!(znp_inds[0].subsys, MtSubsys::Af);
    assert_eq!(znp_inds[0].cmd1, af_cmd::INCOMING_MSG_EXT);
    let inc = AfIncomingMsgExt::decode(&znp_inds[0].payload).unwrap();
    assert_eq!(inc.group_id, 0);
    assert_eq!(inc.cluster_id, CLUSTER_TOUCHLINK);
    assert_eq!(inc.src_addr_mode, 0x03);
    assert_eq!(inc.src_addr, BULB_IEEE.to_le_bytes());
    assert_eq!(inc.src_endpoint, 0xFE);
    assert_eq!(inc.src_pan_id, 0x4321);
    assert_eq!(inc.dst_endpoint, 12);
    assert_eq!(inc.was_broadcast, 0);
    assert_eq!(inc.security_use, 0);
    assert_eq!(inc.data, scan_rsp_zcl);

    // 5. Send Touchlink IEEE unicast IdentifyRequest to the unjoined bulb.
    let identify_zcl = vec![0x11, 0x02, 0x06, 0xDE, 0xAD, 0xBE, 0xEF, 0x05, 0x00];
    let _ = send_znp(
        &mut ncp,
        &AfDataRequestExt {
            dst_addr_mode: 0x03,
            dst_addr: BULB_IEEE.to_le_bytes(),
            dst_endpoint: 0xFE,
            dst_pan_id: 0xFFFF,
            src_endpoint: 12,
            cluster_id: CLUSTER_TOUCHLINK,
            trans_id: 0x34,
            options: 0x00,
            radius: 30,
            data: identify_zcl.clone(),
        }
        .to_frame(),
        50_000,
    );
    let spinel_uni = ncp.drain_spinel_tx();
    assert_eq!(spinel_uni.len(), 1);
    let sp_uni = decode_spinel_frame(&spinel_uni[0]).unwrap();
    let mac_uni = parse_frame(sp_uni.payload).unwrap();
    assert!(mac_uni.prefix.fcf.ack_request);
    assert_eq!(mac_uni.prefix.dst_addr, Addr::Extended(BULB_IEEE));
    let (aps_uni, aps_uni_len) = ApsHeader::parse(&mac_uni.payload[2..]).unwrap();
    assert_eq!(aps_uni.frame_type, ApsFrameType::InterPan);
    assert_eq!(aps_uni.delivery_mode, ApsDeliveryMode::Unicast);
    assert_eq!(&mac_uni.payload[2 + aps_uni_len..], identify_zcl.as_slice());

    // 6. Restore network channel via AF_INTER_PAN_CTL(Clr) -> emits PhyChan(15).
    let clr_rsps = send_znp(
        &mut ncp,
        &AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Clr.as_u8(),
            data: [0; 4],
            data_len: 0,
        }
        .to_frame(),
        60_000,
    );
    assert_eq!(clr_rsps.len(), 1);
    assert_eq!(clr_rsps[0].payload, vec![ZnpStatus::Success.as_u8()]);

    let spinel_clr = ncp.drain_spinel_tx();
    assert_eq!(spinel_clr.len(), 1);
    let sp_clr = decode_spinel_frame(&spinel_clr[0]).unwrap();
    assert_eq!(sp_clr.cmd, SpinelCmd::PropValueSet);
    assert_eq!(sp_clr.prop, Some(SpinelProp::PhyChan));
    assert_eq!(sp_clr.payload, &[TEST_CHANNEL]);
}

#[test]
fn green_power_stub_nwk_rx_emits_gp_data_ind() {
    let mut ncp = form_test_network();

    // Build a valid Green Power Data Frame (GPDF): SrcId 0x01020304, Toggle command 0x22.
    let gp = GpFrame {
        nwk_fcf: 0x0F,
        auto_commissioning: false,
        ext_nwk_fcf_present: false,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::NoSecurity,
        security_key: false,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: Some(0x0102_0304),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: None,
        command_id: 0x22,
        command_payload: &[],
        mic: None,
        payload_offset: 0,
    };
    let mut gpdf = [0u8; 32];
    let gpdf_len = encode_gp_frame_into(&gp, &mut gpdf).unwrap();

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
        seq_num: Some(0x42),
        dst_pan_id: Some(0xFFFF),
        dst_addr: Addr::Short(0xFFFF),
        src_pan_id: None,
        src_addr: Addr::None,
        aux_security: None,
        header_ies: &[],
        payload: &gpdf[..gpdf_len],
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(&builder, &mut psdu).unwrap();

    let ev = ncp
        .feed_spinel_frame(&wrap_spinel_rx_psdu(&psdu[..psdu_len]), 100_000)
        .unwrap();
    assert!(matches!(
        ev,
        Some(HostEvent::GreenPowerFrame {
            seq_num: 0x42,
            dst_pan_id: 0xFFFF,
            src_addr_mode: 0x00,
            dst_addr_mode: 0x02,
            ..
        })
    ));

    let znp_inds = decode_znp_frames(&ncp.drain_znp_tx());
    assert_eq!(znp_inds.len(), 1);
    assert_eq!(znp_inds[0].cmd_type, MtCmdType::Areq);
    assert_eq!(znp_inds[0].subsys, MtSubsys::Gp);
    assert_eq!(znp_inds[0].cmd1, gp_cmd::DATA_IND);

    let ind = GpDataIndRef::decode(&znp_inds[0].payload).unwrap();
    assert_eq!(ind.status, ZnpStatus::Success.as_u8());
    assert_eq!(ind.seq_num, 0x42);
    assert_eq!(ind.src_addr_mode, 0x00);
    assert_eq!(ind.dst_addr_mode, 0x02);
    assert_eq!(ind.dst_pan_id, 0xFFFF);
    assert_eq!(&ind.dst_addr[..2], &0xFFFFu16.to_le_bytes());
    assert_eq!(ind.gp_mpdu, &gpdf[..gpdf_len]);
}

#[test]
fn ep242_green_power_profile_zcl_read_roundtrip() {
    let mut ncp = form_test_network();

    // Register EP 242 with PROFILE_GP (0xA1E0) and bind a router short address.
    let reg_rsps = send_znp(
        &mut ncp,
        &AfRegisterReq {
            endpoint: ENDPOINT_GREEN_POWER,
            app_prof_id: PROFILE_GP,
            app_device_id: 0x0061,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![],
            out_clusters: vec![CLUSTER_GREEN_POWER],
        }
        .to_frame(),
        10_000,
    );
    assert_eq!(reg_rsps.len(), 1);
    assert_eq!(reg_rsps[0].payload, vec![ZnpStatus::Success.as_u8()]);

    // 1. TX: Send ZCL ReadAttributes on EP 242, cluster 0x0021 (Green Power Proxy Basic).
    let read_req_zcl = vec![0x00, 0x11, 0x00, 0x10, 0x00]; // Global ReadAttributes attr 0x0010
    let tx_rsps = send_znp(
        &mut ncp,
        &AfDataRequest {
            dst_addr: ROUTER_SHORT,
            dst_endpoint: ENDPOINT_GREEN_POWER,
            src_endpoint: ENDPOINT_GREEN_POWER,
            cluster_id: CLUSTER_GREEN_POWER,
            trans_id: 0x55,
            options: 0x00,
            radius: 30,
            data: read_req_zcl.clone(),
        }
        .to_frame(),
        20_000,
    );
    assert!(tx_rsps
        .iter()
        .any(|f| f.cmd_type == MtCmdType::Areq && f.cmd1 == af_cmd::DATA_CONFIRM));

    let spinel_tx = ncp.drain_spinel_tx();
    assert_eq!(spinel_tx.len(), 1);
    let sp = decode_spinel_frame(&spinel_tx[0]).unwrap();
    let mac = parse_frame(sp.payload).unwrap();
    let decrypted = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).unwrap();
    let (aps, aps_len) = ApsHeader::parse(&decrypted.payload).unwrap();
    assert_eq!(aps.frame_type, ApsFrameType::Data);
    assert_eq!(aps.profile_id, Some(PROFILE_GP));
    assert_eq!(aps.dst_endpoint, Some(ENDPOINT_GREEN_POWER));
    assert_eq!(aps.src_endpoint, Some(ENDPOINT_GREEN_POWER));
    assert_eq!(aps.cluster_id, Some(CLUSTER_GREEN_POWER));
    assert_eq!(&decrypted.payload[aps_len..], read_req_zcl.as_slice());

    // 2. RX: Inject router's ZCL ReadAttributesResponse on EP 242 with PROFILE_GP (0xA1E0).
    let read_rsp_zcl = vec![0x18, 0x11, 0x01, 0x10, 0x00, 0x00, 0x20, 0x05];
    let rsp_aps = ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: false,
        ack_request: false,
        extended_header: false,
        dst_endpoint: Some(ENDPOINT_GREEN_POWER),
        group_id: None,
        cluster_id: Some(CLUSTER_GREEN_POWER),
        profile_id: Some(PROFILE_GP),
        src_endpoint: Some(ENDPOINT_GREEN_POWER),
        aps_counter: 0x22,
    };
    let mut aps_frame = rsp_aps.encode();
    aps_frame.extend_from_slice(&read_rsp_zcl);

    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl {
            frame_type: NwkFrameType::Data,
            protocol_version: 2,
            discover_route: zigbee_host::NwkDiscoverRoute::Suppress,
            multicast: false,
            security: true,
            source_route: false,
            dst_ieee: false,
            src_ieee: false,
            end_device_initiator: false,
        },
        dst_addr: 0x0000,
        src_addr: ROUTER_SHORT,
        radius: 30,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux_sec = NwkAuxSecHeader::network_key(100, ROUTER_IEEE, 0);
    let encrypted_nwk = encrypt_nwk_frame(&nwk_hdr, &aux_sec, &aps_frame, &TEST_NWK_KEY).unwrap();

    let rx_builder = FrameBuilder {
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
        seq_num: Some(2),
        dst_pan_id: Some(TEST_PAN_ID),
        dst_addr: Addr::Short(0x0000),
        src_pan_id: None,
        src_addr: Addr::Short(ROUTER_SHORT),
        aux_security: None,
        header_ies: &[],
        payload: &encrypted_nwk,
    };
    let mut rx_psdu = [0u8; MAX_PSDU_LEN];
    let rx_len = build_frame(&rx_builder, &mut rx_psdu).unwrap();

    let ev = ncp
        .feed_spinel_frame(&wrap_spinel_rx_psdu(&rx_psdu[..rx_len]), 30_000)
        .unwrap();
    assert_eq!(
        ev,
        Some(HostEvent::ZclFrame {
            src_addr: ROUTER_SHORT,
            src_ep: ENDPOINT_GREEN_POWER,
            cluster_id: CLUSTER_GREEN_POWER,
            payload: read_rsp_zcl.clone(),
        })
    );

    let znp_inds = decode_znp_frames(&ncp.drain_znp_tx());
    assert_eq!(znp_inds.len(), 1);
    assert_eq!(znp_inds[0].cmd_type, MtCmdType::Areq);
    assert_eq!(znp_inds[0].subsys, MtSubsys::Af);
    assert_eq!(znp_inds[0].cmd1, af_cmd::INCOMING_MSG);

    let inc = AfIncomingMsg::decode(&znp_inds[0].payload).unwrap();
    assert_eq!(inc.src_addr, ROUTER_SHORT);
    assert_eq!(inc.src_endpoint, ENDPOINT_GREEN_POWER);
    assert_eq!(inc.dst_endpoint, ENDPOINT_GREEN_POWER);
    assert_eq!(inc.cluster_id, CLUSTER_GREEN_POWER);
    assert_eq!(inc.data, read_rsp_zcl);
}
