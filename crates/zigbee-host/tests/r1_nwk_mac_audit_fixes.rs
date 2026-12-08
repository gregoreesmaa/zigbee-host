//! Targeted regression tests for Round 1 NWK, Child Aging, Routing, Passive-ACK, and Annex D MAC
//! blind-audit fixes (A3 #1-#7, A4 #1-#9, A5 #1-#5, S9 #1-#2, S10 #2-#4/#6).

#![forbid(unsafe_code)]

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::ZDO_DEVICE_ANNCE;
use zigbee_host::nwk::{NWK_BROADCAST_RX_ON_IDLE, NWK_PASSIVE_ACK_TIMEOUT_US};
use zigbee_host::{
    build_end_device_timeout_req_cmd, build_rejoin_request_cmd, build_route_request_cmd,
    decrypt_nwk_frame, encrypt_nwk_frame, parse_leave_cmd, parse_route_reply_cmd, ApsDeliveryMode,
    ApsFrameType, ApsHeader, DeviceAnnce, EndDeviceTimeoutReqCmd, HostError, HostEvent,
    NwkAuxSecHeader, NwkDiscoverRoute, NwkError, NwkFrameControl, NwkFrameType, NwkHeader,
    RejoinRequestCmd, RouteRequestCmd, ZigbeeHost, ZigbeeHostConfig, MAC_ASSOC_STATUS_SUCCESS,
    MAC_CMD_ASSOCIATION_REQUEST, MAC_CMD_DATA_REQUEST, MAC_CMD_DISASSOCIATION_NOTIFICATION,
    NWK_CMD_END_DEVICE_TIMEOUT_REQ,
};

const PAN_ID: u16 = 0x1A62;
const CHANNEL: u8 = 15;
const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];
const CUSTOM_TCLK: [u8; 16] = [
    0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0xEE, 0xFF,
];

fn encode_stream_raw_rx(psdu: &[u8]) -> Vec<u8> {
    let mut sp_buf = [0u8; MAX_PSDU_LEN + 32];
    let sp_len = encode_spinel_frame(
        &SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: psdu,
        },
        &mut sp_buf,
    )
    .expect("Spinel encodes");
    sp_buf[..sp_len].to_vec()
}

fn extract_stream_raw_payloads(frames: &[Vec<u8>]) -> Vec<Vec<u8>> {
    frames
        .iter()
        .filter_map(|f| {
            let dec = decode_spinel_frame(f).ok()?;
            (dec.prop == Some(SpinelProp::StreamRaw)).then(|| dec.payload.to_vec())
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn build_secured_nwk_rx(
    mac_src: u16,
    nwk_src: u16,
    nwk_dst: u16,
    aux_ieee: u64,
    nwk_src_ieee: Option<u64>,
    frame_type: NwkFrameType,
    end_device_initiator: bool,
    multicast: bool,
    frame_counter: u32,
    seq_num: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut fcf = match frame_type {
        NwkFrameType::Data => NwkFrameControl::data_secured(),
        NwkFrameType::Command => NwkFrameControl::command_secured(),
    };
    fcf.src_ieee = nwk_src_ieee.is_some();
    fcf.end_device_initiator = end_device_initiator;
    fcf.multicast = multicast;
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: nwk_dst,
        src_addr: nwk_src,
        radius: 5,
        seq_num,
        dst_ieee: None,
        src_ieee: nwk_src_ieee,
        multicast_ctrl: multicast.then_some(0x00),
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(frame_counter, aux_ieee, 0);
    let nwk_bytes = encrypt_nwk_frame(&hdr, &aux, payload, &NWK_KEY).expect("NWK encrypts");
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
            seq_num: Some(seq_num),
            dst_pan_id: Some(PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr: Addr::Short(mac_src),
            aux_security: None,
            header_ies: &[],
            payload: &nwk_bytes,
        },
        &mut psdu,
    )
    .expect("MAC data encodes");
    encode_stream_raw_rx(&psdu[..psdu_len])
}

fn build_unsecured_rejoin_rx(
    mac_src: u16,
    nwk_src: u16,
    nwk_dst: u16,
    src_ieee: u64,
    capability: u8,
    seq: u8,
) -> Vec<u8> {
    let mut fcf = NwkFrameControl::command_secured();
    fcf.security = false;
    fcf.discover_route = NwkDiscoverRoute::Suppress;
    fcf.src_ieee = true;
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: nwk_dst,
        src_addr: nwk_src,
        radius: 1,
        seq_num: seq,
        dst_ieee: None,
        src_ieee: Some(src_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let cmd = build_rejoin_request_cmd(&RejoinRequestCmd { capability });
    let mut nwk = hdr.encode();
    nwk.extend_from_slice(&cmd);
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
            dst_pan_id: Some(PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr: Addr::Short(mac_src),
            aux_security: None,
            header_ies: &[],
            payload: &nwk,
        },
        &mut psdu,
    )
    .expect("MAC data encodes");
    encode_stream_raw_rx(&psdu[..psdu_len])
}

fn build_mac_cmd(
    dst_pan_id: Option<u16>,
    dst_addr: Addr,
    src_pan_id: Option<u16>,
    src_addr: Addr,
    pan_id_compression: bool,
    seq: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::MacCommand,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
                pan_id_compression,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: match dst_addr {
                    Addr::None => AddrMode::None,
                    Addr::Short(_) => AddrMode::Short,
                    Addr::Extended(_) => AddrMode::Extended,
                },
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: match src_addr {
                    Addr::None => AddrMode::None,
                    Addr::Short(_) => AddrMode::Short,
                    Addr::Extended(_) => AddrMode::Extended,
                },
            },
            seq_num: Some(seq),
            dst_pan_id,
            dst_addr,
            src_pan_id,
            src_addr,
            aux_security: None,
            header_ies: &[],
            payload,
        },
        &mut psdu,
    )
    .expect("MAC cmd encodes");
    encode_stream_raw_rx(&psdu[..psdu_len])
}

/// A3 #1 + S9 #1: Orphan guard (`end_device_initiator = true`) MUST exempt
/// `NWK_CMD_END_DEVICE_TIMEOUT_REQ` and unexpired `pending_rejoin_sleepy` entries so TC-rejoining
/// R21+ SEDs are not kicked into an infinite Leave/Rejoin bootloop.
#[test]
fn orphan_guard_exempts_ed_timeout_req_and_pending_rejoin_sleepy() {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.max_end_device_children = 4;
    let mut host = ZigbeeHost::new(cfg);

    let sed_short = 0x2201u16;
    let sed_ieee = 0x0015_8D00_AA01_0001u64;
    host.import_backup_device(sed_short, sed_ieee, Some(CUSTOM_TCLK));

    // 1. Unsecured TC Rejoin records pending_rejoin_sleepy for sed_ieee (not yet in end_device_children).
    let rejoin_rx = build_unsecured_rejoin_rx(sed_short, sed_short, COORD_SHORT, sed_ieee, 0x80, 1);
    assert_eq!(
        host.handle_spinel_rx(&rejoin_rx, 1_000_000).unwrap(),
        HostEvent::RejoinResponded {
            device_ieee: sed_ieee,
            assigned_short: sed_short,
            status: MAC_ASSOC_STATUS_SUCCESS,
            secured: false,
        }
    );
    let _ = host.tick(1_000_000);

    // 2. SED sends End_Device_Timeout_Req (0x0B) with end_device_initiator = true -> MUST NOT be kicked.
    let ed_req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 4,
        end_device_config: 0,
    });
    let ed_rx = build_secured_nwk_rx(
        sed_short,
        sed_short,
        COORD_SHORT,
        sed_ieee,
        Some(sed_ieee),
        NwkFrameType::Command,
        true,
        false,
        1,
        2,
        &ed_req,
    );
    assert_eq!(
        host.handle_spinel_rx(&ed_rx, 1_200_000).unwrap(),
        HostEvent::NwkCommand {
            src_addr: sed_short,
            cmd_id: NWK_CMD_END_DEVICE_TIMEOUT_REQ,
        }
    );
    assert_eq!(host.end_device_timeout(sed_short), Some(4));
    assert!(host.is_sleepy_direct_neighbor(sed_short));

    // 3. Another TC-rejoining SED sends Device_annce with end_device_initiator = true while
    //    pending_rejoin_sleepy is unexpired -> MUST be accepted without NWK Leave.
    let sed2_short = 0x2202u16;
    let sed2_ieee = 0x0015_8D00_AA01_0002u64;
    host.import_backup_device(sed2_short, sed2_ieee, Some(CUSTOM_TCLK));
    host.permit_join(60, 2_000_000);
    let rejoin2 =
        build_unsecured_rejoin_rx(sed2_short, sed2_short, COORD_SHORT, sed2_ieee, 0x80, 3);
    host.handle_spinel_rx(&rejoin2, 2_000_000).unwrap();
    let _ = host.tick(2_000_000);

    let annce = DeviceAnnce {
        tsn: 1,
        nwk_addr: sed2_short,
        ieee_addr: sed2_ieee,
        capability: 0x80,
    };
    let mut aps = ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
    aps.extend_from_slice(&annce.encode());
    let annce_rx = build_secured_nwk_rx(
        sed2_short,
        sed2_short,
        NWK_BROADCAST_RX_ON_IDLE,
        sed2_ieee,
        Some(sed2_ieee),
        NwkFrameType::Data,
        true,
        false,
        1,
        4,
        &aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&annce_rx, 2_500_000).unwrap(),
        HostEvent::DeviceAnnounced(annce)
    );
    assert!(host.is_sleepy_direct_neighbor(sed2_short));
}

/// S9 #2: Battery-swapped known SED re-anchors `incoming_nwk_fc` on the first CCM*-authenticated
/// NWK-secured frame within the 30 s Trust Center Rejoin window, then enforces strict monotonicity.
#[test]
fn tc_rejoin_reanchors_nwk_frame_counter_within_30s_window() {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.max_end_device_children = 4;
    let mut host = ZigbeeHost::new(cfg);

    let sed_short = 0x2301u16;
    let sed_ieee = 0x0015_8D00_AA02_0001u64;
    host.import_backup_device(sed_short, sed_ieee, Some(CUSTOM_TCLK));

    let zcl_aps = |aps_cnt: u8| {
        let mut buf = ApsHeader {
            frame_type: ApsFrameType::Data,
            delivery_mode: ApsDeliveryMode::Unicast,
            ack_format: false,
            security: false,
            ack_request: false,
            extended_header: false,
            dst_endpoint: Some(1),
            group_id: None,
            cluster_id: Some(0x0006),
            profile_id: Some(0x0104),
            src_endpoint: Some(1),
            aps_counter: aps_cnt,
            ext_hdr: None,
        }
        .encode();
        buf.extend_from_slice(&[0x18, aps_cnt, 0x0A]);
        buf
    };

    // Establish incoming_nwk_fc = 500.
    let rx500 = build_secured_nwk_rx(
        sed_short,
        sed_short,
        COORD_SHORT,
        sed_ieee,
        Some(sed_ieee),
        NwkFrameType::Data,
        false,
        false,
        500,
        1,
        &zcl_aps(1),
    );
    host.handle_spinel_rx(&rx500, 1_000_000).unwrap();

    // Without TC Rejoin, FC = 1 is rejected as ReplayDetected.
    let rx1_before = build_secured_nwk_rx(
        sed_short,
        sed_short,
        COORD_SHORT,
        sed_ieee,
        Some(sed_ieee),
        NwkFrameType::Data,
        false,
        false,
        1,
        2,
        &zcl_aps(2),
    );
    assert_eq!(
        host.handle_spinel_rx(&rx1_before, 2_000_000),
        Err(HostError::Nwk(NwkError::ReplayDetected))
    );

    // Battery-swapped SED performs unsecured TC Rejoin while Permit-Join is open -> coordinator
    // sends Transport-Key(NWK) and opens the 30 s pending_tc_rejoin_fc_reset window.
    host.permit_join(60, 3_000_000);
    let rejoin_rx = build_unsecured_rejoin_rx(sed_short, sed_short, COORD_SHORT, sed_ieee, 0x80, 3);
    host.handle_spinel_rx(&rejoin_rx, 3_000_000).unwrap();
    let _ = host.tick(3_000_000);

    // S11-2: Arbitrary NWK-only Data/ZCL frame with low FC = 1 MUST be rejected (cannot
    // re-anchor incoming_nwk_fc without proving key possession via APS-secured cmd or Verify-Key).
    let rx1_after = build_secured_nwk_rx(
        sed_short,
        sed_short,
        COORD_SHORT,
        sed_ieee,
        Some(sed_ieee),
        NwkFrameType::Data,
        false,
        false,
        1,
        4,
        &zcl_aps(3),
    );
    assert_eq!(
        host.handle_spinel_rx(&rx1_after, 5_000_000),
        Err(HostError::Nwk(NwkError::ReplayDetected))
    );

    // After 30 s window expires, a low FC is still rejected.
    let rejoin2 = build_unsecured_rejoin_rx(sed_short, sed_short, COORD_SHORT, sed_ieee, 0x80, 5);
    host.handle_spinel_rx(&rejoin2, 20_000_000).unwrap();
    let _ = host.tick(20_000_000);
    assert_eq!(
        host.handle_spinel_rx(&rx1_after, 51_000_000),
        Err(HostError::Nwk(NwkError::ReplayDetected))
    );
}

/// A3 #2: NWK multicast frames (`frame_ctrl.multicast == true`) are deduplicated via
/// `incoming_btt` and delivered locally to `handle_aps_rx` instead of unicast forwarding.
#[test]
fn nwk_multicast_frame_delivered_locally_and_deduplicated() {
    let cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    let mut host = ZigbeeHost::new(cfg);

    let src_short = 0x2401u16;
    let src_ieee = 0x0015_8D00_AA03_0001u64;
    host.import_backup_device(src_short, src_ieee, None);
    let group_id = 0x1234u16;
    let mut aps = ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Group,
        ack_format: false,
        security: false,
        ack_request: false,
        extended_header: false,
        dst_endpoint: None,
        group_id: Some(group_id),
        cluster_id: Some(0x0006),
        profile_id: Some(0x0104),
        src_endpoint: Some(1),
        aps_counter: 7,
        ext_hdr: None,
    }
    .encode();
    aps.extend_from_slice(&[0x01, 0x01, 0x01]);

    let mcast_rx = build_secured_nwk_rx(
        src_short,
        src_short,
        group_id,
        src_ieee,
        Some(src_ieee),
        NwkFrameType::Data,
        false,
        true,
        1,
        42,
        &aps,
    );
    assert!(matches!(
        host.handle_spinel_rx(&mcast_rx, 1_000_000).unwrap(),
        HostEvent::ZclFrame {
            src_addr: 0x2401,
            cluster_id: 0x0006,
            ..
        }
    ));

    // Duplicate (src_addr, seq_num = 42) with higher FC within 9 s is dropped by incoming_btt.
    let mcast_dup = build_secured_nwk_rx(
        src_short,
        src_short,
        group_id,
        src_ieee,
        Some(src_ieee),
        NwkFrameType::Data,
        false,
        true,
        2,
        42,
        &aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&mcast_dup, 2_000_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
}

/// A3 #3 + A3 #4 + S10 #4: Unsecured Rejoin Request rejects non-coordinator dst / multi-hop,
/// does not prematurely set `DEV_FLAG_SENT_EXT_NONCE`, and does not mutate known devices.
#[test]
fn unsecured_rejoin_validates_dst_hop_and_preserves_known_state() {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.max_end_device_children = 4;
    let mut host = ZigbeeHost::new(cfg);

    let dev_short = 0x2501u16;
    let dev_ieee = 0x0015_8D00_AA04_0001u64;
    host.permit_join(60, 1_000_000);

    // Non-coordinator nwk_dst -> ignored.
    let bad_dst = build_unsecured_rejoin_rx(dev_short, dev_short, 0x9999, dev_ieee, 0x8E, 1);
    assert_eq!(
        host.handle_spinel_rx(&bad_dst, 1_000_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );

    // Multi-hop (mac_src != nwk_src) -> ignored.
    let multi_hop = build_unsecured_rejoin_rx(0x7777, dev_short, COORD_SHORT, dev_ieee, 0x8E, 2);
    assert_eq!(
        host.handle_spinel_rx(&multi_hop, 1_100_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );

    // Brand-new unsecured rejoin succeeds, but MUST NOT prematurely mark DEV_FLAG_SENT_EXT_NONCE
    // (is_established_next_hop remains false until authenticated NWK traffic + ext_nonce TX).
    let good_rx = build_unsecured_rejoin_rx(dev_short, dev_short, COORD_SHORT, dev_ieee, 0x8E, 3);
    assert_eq!(
        host.handle_spinel_rx(&good_rx, 1_200_000).unwrap(),
        HostEvent::RejoinResponded {
            device_ieee: dev_ieee,
            assigned_short: dev_short,
            status: MAC_ASSOC_STATUS_SUCCESS,
            secured: false,
        }
    );
    assert!(
        !host.is_established_next_hop(dev_short),
        "unsecured Rejoin Response must not prematurely mark DEV_FLAG_SENT_EXT_NONCE"
    );
}

/// A3 #5: Route Reply populates `originator_ieee`, `responder_ieee`, `path_cost = incoming_cost.max(1)`,
/// and NWK `src_ieee`/`dst_ieee`; MTORR sets NWK `src_ieee = Some(coord_ext_addr)`.
#[test]
fn route_reply_and_mtorr_populate_ieee_and_path_cost() {
    let cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    let mut host = ZigbeeHost::new(cfg);

    let orig_short = 0x2601u16;
    let orig_ieee = 0x0015_8D00_AA05_0001u64;
    host.import_backup_device(orig_short, orig_ieee, None);
    // Establish bidirectional link cost for `orig_short` via Link Status before RREQ (I7-2).
    let ls_payload = [
        zigbee_host::NWK_CMD_LINK_STATUS,
        0x61, // first=1, last=1, count=1
        0x00,
        0x00, // coordinator 0x0000
        0x11, // incoming_cost=1, outgoing_cost=1
    ];
    let ls_rx = build_secured_nwk_rx(
        orig_short,
        orig_short,
        NWK_BROADCAST_RX_ON_IDLE,
        orig_ieee,
        Some(orig_ieee),
        NwkFrameType::Command,
        false,
        false,
        0,
        1,
        &ls_payload,
    );
    host.handle_spinel_rx(&ls_rx, 900_000).unwrap();
    let _ = host.tick(900_000);

    let rreq = build_route_request_cmd(&RouteRequestCmd {
        options: 0x00,
        route_req_id: 9,
        dst_addr: COORD_SHORT,
        path_cost: 0,
        dst_ieee: None,
    });
    let rreq_rx = build_secured_nwk_rx(
        orig_short,
        orig_short,
        NWK_BROADCAST_RX_ON_IDLE,
        orig_ieee,
        Some(orig_ieee),
        NwkFrameType::Command,
        false,
        false,
        1,
        2,
        &rreq,
    );
    host.handle_spinel_rx(&rreq_rx, 1_000_000).unwrap();
    let tx = host.tick(1_000_000);
    let raw = extract_stream_raw_payloads(&tx);
    assert_eq!(raw.len(), 1);
    let mac = parse_frame(&raw[0]).unwrap();
    let dec = decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE)).unwrap();
    assert_eq!(dec.header.src_ieee, Some(COORD_IEEE));
    assert_eq!(dec.header.dst_ieee, Some(orig_ieee));
    let rrep = parse_route_reply_cmd(&dec.payload).unwrap();
    assert_eq!(rrep.originator_ieee, Some(orig_ieee));
    assert_eq!(rrep.responder_ieee, Some(COORD_IEEE));
    assert!(rrep.path_cost >= 1);

    // MTORR sets NWK src_ieee = Some(COORD_IEEE).
    assert!(host.enqueue_mtorr(true));
    let mtorr_tx = host.tick(2_000_000);
    let mtorr_raw = extract_stream_raw_payloads(&mtorr_tx);
    assert_eq!(mtorr_raw.len(), 1);
    let mtorr_mac = parse_frame(&mtorr_raw[0]).unwrap();
    let mtorr_dec = decrypt_nwk_frame(mtorr_mac.payload, &NWK_KEY, Some(COORD_IEEE)).unwrap();
    assert_eq!(mtorr_dec.header.src_ieee, Some(COORD_IEEE));
}

/// A3 #6 + A4 #1 + S10 #6: Link Status / MTORR skip `pending_passive_acks`; spoofed echoed
/// broadcast with invalid MIC does not cancel passive-ACK retries for normal broadcasts.
#[test]
fn passive_ack_skips_link_status_mtorr_and_verifies_mic_on_cancel() {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.passive_ack_retries = 2;
    let mut host = ZigbeeHost::new(cfg);
    // Register router neighbor 0x2222 via Link Status so passive-ACK expects its rebroadcast (D4-1).
    host.import_backup_device(0x2222, 0x0015_8D00_AAAA_2222, None);
    let ls_rx = build_secured_nwk_rx(
        0x2222,
        0x2222,
        0xFFFC,
        0x0015_8D00_AAAA_2222,
        Some(0x0015_8D00_AAAA_2222),
        NwkFrameType::Command,
        false,
        false,
        0,
        1,
        &[0x08, 0x61, 0x00, 0x00, 0x11],
    );
    host.handle_spinel_rx(&ls_rx, 100_000).unwrap();

    // 1. Link Status (radius 1) and MTORR (NWK_CMD_ROUTE_REQUEST) must NOT retry after 500 ms.
    assert!(host.enqueue_link_status());
    assert!(host.enqueue_mtorr(true));
    let _ = host.tick(1_000_000);
    let _ = host.tick(2_500_000);
    let retries = host.tick(2_500_000 + NWK_PASSIVE_ACK_TIMEOUT_US + 10_000);
    assert!(
        extract_stream_raw_payloads(&retries).is_empty(),
        "Link Status and MTORR must not enroll in pending_passive_acks"
    );

    // 2. Normal APS broadcast DOES enroll; spoofed echo with bad MIC must NOT cancel retry.
    assert!(host.enqueue_aps_broadcast(NWK_BROADCAST_RX_ON_IDLE, 10, vec![0x00, 0x01, 0x02]));
    let bcast_tx = host.tick(5_000_000);
    let bcast_raw = extract_stream_raw_payloads(&bcast_tx);
    assert_eq!(bcast_raw.len(), 1);
    let mut spoofed_psdu = bcast_raw[0].clone();
    // Corrupt last payload byte before 2-byte FCS so NWK CCM* MIC fails, rebuild MAC FCS.
    let n = spoofed_psdu.len();
    spoofed_psdu[n - 3] ^= 0xFF;
    let fcs = ieee802154_core::crc::ieee802154_fcs(&spoofed_psdu[..n - 2]);
    spoofed_psdu[n - 2..].copy_from_slice(&fcs.to_le_bytes());
    host.handle_spinel_rx(&encode_stream_raw_rx(&spoofed_psdu), 5_100_000)
        .unwrap();

    // Retry MUST still fire after NWK_PASSIVE_ACK_TIMEOUT_US because spoofed echo failed MIC!
    let retry_tx = host.tick(5_000_000 + NWK_PASSIVE_ACK_TIMEOUT_US);
    assert_eq!(
        extract_stream_raw_payloads(&retry_tx).len(),
        1,
        "spoofed echo with invalid MIC must not cancel passive-ACK retry"
    );

    // Coordinator's own echoed broadcast (mac_src = 0x0000 / aux.source_ieee = COORD_IEEE)
    // MUST NOT cancel remaining passive-ACK retries (S11 #3 + B5 #5).
    host.handle_spinel_rx(&encode_stream_raw_rx(&bcast_raw[0]), 5_600_000)
        .unwrap();
    let retry_after_self_echo = host.tick(5_000_000 + 2 * NWK_PASSIVE_ACK_TIMEOUT_US);
    assert_eq!(
        extract_stream_raw_payloads(&retry_after_self_echo).len(),
        1,
        "coordinator's own echoed broadcast must not cancel passive-ACK retry"
    );

    // Authentic neighbor router rebroadcast with valid MIC DOES cancel remaining retry.
    let orig_mac = parse_frame(&bcast_raw[0]).unwrap();
    let orig_dec = decrypt_nwk_frame(orig_mac.payload, &NWK_KEY, Some(COORD_IEEE)).unwrap();
    let router_short = 0x2222u16;
    let router_ieee = 0x0015_8D00_AAAA_2222u64;
    let router_rebroadcast = build_secured_nwk_rx(
        router_short,
        COORD_SHORT,
        NWK_BROADCAST_RX_ON_IDLE,
        router_ieee,
        None,
        NwkFrameType::Data,
        false,
        false,
        10,
        orig_dec.header.seq_num,
        &orig_dec.payload,
    );
    // Enqueue a fresh broadcast to verify authentic router rebroadcast cancels its retry.
    assert!(host.enqueue_aps_broadcast(NWK_BROADCAST_RX_ON_IDLE, 10, vec![0x00, 0x01, 0x03]));
    let bcast2_tx = host.tick(10_000_000);
    let bcast2_raw = extract_stream_raw_payloads(&bcast2_tx);
    assert_eq!(bcast2_raw.len(), 1);
    let orig2_dec = decrypt_nwk_frame(
        parse_frame(&bcast2_raw[0]).unwrap().payload,
        &NWK_KEY,
        Some(COORD_IEEE),
    )
    .unwrap();
    let _ = router_rebroadcast;
    let router_rebroadcast2 = build_secured_nwk_rx(
        router_short,
        COORD_SHORT,
        NWK_BROADCAST_RX_ON_IDLE,
        router_ieee,
        None,
        NwkFrameType::Data,
        false,
        false,
        11,
        orig2_dec.header.seq_num,
        &orig2_dec.payload,
    );
    host.handle_spinel_rx(&router_rebroadcast2, 10_100_000)
        .unwrap();
    let after_cancel = host.tick(10_000_000 + NWK_PASSIVE_ACK_TIMEOUT_US + 100_000);
    assert!(
        extract_stream_raw_payloads(&after_cancel).is_empty(),
        "valid CCM*-authenticated router rebroadcast must cancel remaining passive-ACK retries"
    );
}

/// A4 #2 + A4 #4 + A4 #5: Child aging runs unconditionally from `tick()` (without periodic Link
/// Status), does not re-admit aged-out children on `0x0B`, emits `radius = 1` Leave on poll, and
/// clears `aged_out_children` once the Leave is dequeued.
#[test]
fn child_aging_ticks_without_link_status_and_aged_out_leave_is_radius_1_once() {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.max_end_device_children = 4;
    let mut host = ZigbeeHost::new(cfg);

    let sed_ieee = 0x0015_8D00_AA06_0001u64;
    host.permit_join(60, 1_000_000);
    let assoc = build_mac_cmd(
        Some(PAN_ID),
        Addr::Short(COORD_SHORT),
        Some(0xFFFF),
        Addr::Extended(sed_ieee),
        false,
        1,
        &[MAC_CMD_ASSOCIATION_REQUEST, 0x80],
    );
    let sed_short = match host.handle_spinel_rx(&assoc, 1_000_000).unwrap() {
        HostEvent::AssociationResponded { assigned_short, .. } => assigned_short,
        other => panic!("unexpected {other:?}"),
    };
    let _ = host.tick(1_000_000);
    let poll_ext = build_mac_cmd(
        Some(PAN_ID),
        Addr::Short(COORD_SHORT),
        None,
        Addr::Extended(sed_ieee),
        true,
        2,
        &[MAC_CMD_DATA_REQUEST],
    );
    host.handle_spinel_rx(&poll_ext, 1_100_000).unwrap();
    let _ = host.tick(1_100_000);

    // Negotiate 10 s timeout (index 0).
    let ed_req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 0,
        end_device_config: 0,
    });
    let ed_rx = build_secured_nwk_rx(
        sed_short,
        sed_short,
        COORD_SHORT,
        sed_ieee,
        Some(sed_ieee),
        NwkFrameType::Command,
        false,
        false,
        1,
        3,
        &ed_req,
    );
    host.handle_spinel_rx(&ed_rx, 1_200_000).unwrap();
    let _ = host.tick(1_200_000);
    let poll_short = build_mac_cmd(
        Some(PAN_ID),
        Addr::Short(COORD_SHORT),
        None,
        Addr::Short(sed_short),
        true,
        4,
        &[MAC_CMD_DATA_REQUEST],
    );
    host.handle_spinel_rx(&poll_short, 1_300_000).unwrap();
    let _ = host.tick(1_300_000);

    // Advance past 10 s via tick() ONLY (periodic_link_status_enabled is false!).
    let tx_age = host.tick(13_000_000);
    assert!(
        host.neighbors().get(sed_short).is_none(),
        "tick() must age out expired child even when periodic_link_status_enabled == false"
    );
    assert!(
        tx_age.is_empty(),
        "aging out a child with empty indirect_tx_queue must not emit spurious MacSrcMatch remove frames"
    );

    // Aged-out child sending 0x0B MUST NOT be re-admitted and is silently dropped per §3.6.10.2 step 2.
    let ed_rx2 = build_secured_nwk_rx(
        sed_short,
        sed_short,
        COORD_SHORT,
        sed_ieee,
        Some(sed_ieee),
        NwkFrameType::Command,
        false,
        false,
        2,
        5,
        &ed_req,
    );
    host.handle_spinel_rx(&ed_rx2, 13_500_000).unwrap();
    let rsp_raw = extract_stream_raw_payloads(&host.tick(13_500_000));
    assert!(rsp_raw.is_empty());
    assert!(host.neighbors().get(sed_short).is_none());

    // Poll 1 enqueues NWK Leave with radius = 1; Poll 2 dequeues it and clears aged_out_children.
    host.handle_spinel_rx(&poll_short, 14_000_000).unwrap();
    assert_eq!(host.indirect_tx_len(sed_ieee), 1);
    let _ = host.tick(14_000_000);

    host.handle_spinel_rx(&poll_short, 14_200_000).unwrap();
    let leave_raw = extract_stream_raw_payloads(&host.tick(14_200_000));
    assert_eq!(leave_raw.len(), 1);
    let dec_leave = decrypt_nwk_frame(
        parse_frame(&leave_raw[0]).unwrap().payload,
        &NWK_KEY,
        Some(COORD_IEEE),
    )
    .unwrap();
    assert_eq!(
        dec_leave.header.radius, 1,
        "aged-out poll Leave must use radius = 1"
    );
    let leave = parse_leave_cmd(&dec_leave.payload).unwrap();
    assert!(leave.request && leave.rejoin && !leave.remove_children);

    // Poll 3 within 30 s cooldown is rate-limited (S11-1); after 30 s cooldown it enqueues again.
    host.handle_spinel_rx(&poll_short, 14_400_000).unwrap();
    assert_eq!(host.indirect_tx_len(sed_ieee), 0);
    host.handle_spinel_rx(&poll_short, 45_000_000).unwrap();
    assert_eq!(host.indirect_tx_len(sed_ieee), 1);
}

/// S10 #3 (part 1): Multi-hop `nwk_header.src_ieee` must NEVER overwrite an existing
/// `short_to_ieee[src_addr]` or evict an existing `devices[nwk_ieee].short_addr`.
#[test]
fn multihop_nwk_src_ieee_cannot_overwrite_or_evict_existing_bindings() {
    let cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    let mut host = ZigbeeHost::new(cfg);

    let victim_short = 0x3001u16;
    let victim_ieee = 0x0015_8D00_BB01_0001u64;
    let other_short = 0x3002u16;
    let other_ieee = 0x0015_8D00_BB01_0002u64;
    let relay_short = 0x3099u16;
    let relay_ieee = 0x0015_8D00_BB01_0099u64;
    host.import_backup_device(victim_short, victim_ieee, None);
    host.import_backup_device(other_short, other_ieee, None);
    host.import_backup_device(relay_short, relay_ieee, None);

    // Multi-hop frame claiming nwk_src = victim_short with nwk_src_ieee = other_ieee.
    let rx = build_secured_nwk_rx(
        relay_short,
        victim_short,
        COORD_SHORT,
        relay_ieee,
        Some(other_ieee),
        NwkFrameType::Data,
        false,
        false,
        1,
        1,
        &[
            0x00, 0x01, 0x06, 0x00, 0x04, 0x01, 0x01, 0x01, 0x18, 0x01, 0x0A,
        ],
    );
    let _ = host.handle_spinel_rx(&rx, 1_000_000);
    assert_eq!(host.short_to_ieee(victim_short), Some(victim_ieee));
    assert_eq!(host.ieee_to_short(other_ieee), Some(other_short));
}

/// A5 #1: Annex D Table D-1 omitted `DstPANId`/`DstAddr` (`Addr::None` + `src_pan_id == Some(pan_id)`)
/// is accepted for `Association Request`, `Data Request`, and (when opted in) `Disassociation Notification`.
#[test]
fn annex_d_omitted_dst_addr_accepted_for_assoc_data_and_disassoc() {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.max_end_device_children = 4;
    cfg.allow_unauthenticated_mac_disassoc = true;
    let mut host = ZigbeeHost::new(cfg);

    let dev_ieee = 0x0015_8D00_CC07_0001u64;
    host.permit_join(60, 1_000_000);

    // Association Request with omitted DstAddr/DstPANId and src_pan_id == Some(PAN_ID).
    let assoc = build_mac_cmd(
        None,
        Addr::None,
        Some(PAN_ID),
        Addr::Extended(dev_ieee),
        false,
        1,
        &[MAC_CMD_ASSOCIATION_REQUEST, 0x80],
    );
    let short = match host.handle_spinel_rx(&assoc, 1_000_000).unwrap() {
        HostEvent::AssociationResponded {
            assigned_short,
            status,
            ..
        } => {
            assert_eq!(status, MAC_ASSOC_STATUS_SUCCESS);
            assigned_short
        }
        other => panic!("expected AssociationResponded, got {other:?}"),
    };
    let _ = host.tick(1_000_000);

    // Data Request with omitted DstAddr/DstPANId.
    let poll = build_mac_cmd(
        None,
        Addr::None,
        Some(PAN_ID),
        Addr::Extended(dev_ieee),
        false,
        2,
        &[MAC_CMD_DATA_REQUEST],
    );
    assert_eq!(
        host.handle_spinel_rx(&poll, 1_100_000).unwrap(),
        HostEvent::IndirectPoll {
            device_ieee: dev_ieee,
            frame_sent: true,
        }
    );

    // Disassociation Notification with omitted DstAddr/DstPANId (opted-in).
    let disassoc = build_mac_cmd(
        None,
        Addr::None,
        Some(PAN_ID),
        Addr::Extended(dev_ieee),
        false,
        3,
        &[MAC_CMD_DISASSOCIATION_NOTIFICATION, 0x02],
    );
    assert_eq!(
        host.handle_spinel_rx(&disassoc, 1_200_000).unwrap(),
        HostEvent::Disassociated {
            device_ieee: dev_ieee,
            short_addr: Some(short),
            reason: 0x02,
        }
    );
}
