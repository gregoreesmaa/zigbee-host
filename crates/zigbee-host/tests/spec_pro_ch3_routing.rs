//! Zigbee PRO `05-3474-23` (Rev 23.1) Chapter 3 Routing Compliance Suite.
//!
//! Exact specification citations (PDF: `05-3474-23-csg-zigbee-specificationR23.1.pdf`):
//! 1. §3.4.3 `Network Status` (`0x03`) — Table 3-56 (PDF pp. 299–302), §3.6.1.10.5 (PDF pp. 362–363),
//!    §3.6.4.8.1 (PDF pp. 390–391):
//!    - Handles `LINK_FAILURE (0x02)`, `LEGACY_LINK_FAILURE (0x01)`, and `ADDRESS_CONFLICT (0x0D)`.
//!    - Parses valid 2-byte `Network Status` frames without `target_addr` (e.g., `0x13 UNKNOWN_COMMAND`,
//!      `0x0F PAN_ID_UPDATE`) without returning `TooShort`.
//!    - Emits `SOURCE_ROUTE_FAILURE (0x0B)` when forwarding a source-routed frame fails, and
//!      `LINK_FAILURE (0x02)` otherwise.
//! 2. §3.4.1–3.4.2 & §3.6.4.5 (R22 §3.6.3.5) `Route Request` (`0x01`) & `Route Reply` (`0x02`) —
//!    PDF pp. 294–298, 385–388:
//!    - Coordinator answers incoming unicast `Route Request` targeting a direct End-Device child
//!      (`end_device_children`) with `Route Reply`.
//!    - Incoming `Route Reply` (`0x02`) is parsed and handled (not silently dropped).
//! 3. §3.4.8 & §3.6.4.4 (R22 §3.6.3.4) `Link Status` (`0x08`) neighbor aging —
//!    PDF pp. 307–309, 381–383:
//!    - Neighbor `age` resets ONLY on `Link Status` (`0x08`), not arbitrary data frames.
//!    - After `> 3` missed Link Status intervals (`nwkRouterAgeLimit = 3`), zeroes `outgoing_cost`
//!      before eviction rather than premature hard-eviction.
//! 4. §3.6.4.5.1 & Annex K.5 Periodic Concentrator `MTORR` (`nwkConcentratorDiscoveryTime`) —
//!    PDF pp. 384, 647:
//!    - Configurable periodic `MTORR` via `ZigbeeHostConfig::mtorr_period_us` (default `None`).

#![forbid(unsafe_code)]

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::{
    build_link_status_cmd, build_network_status_cmd, build_route_reply_cmd,
    build_route_request_cmd, decrypt_nwk_frame, encrypt_nwk_frame, parse_link_status_cmd,
    parse_network_status_cmd, parse_rejoin_response_cmd, parse_route_reply_cmd,
    parse_route_request_cmd, DeviceType, HostError, HostEvent, LinkStatusEntry, NetworkStatusCmd,
    NwkAuxSecHeader, NwkError, NwkFrameControl, NwkFrameType, NwkHeader, RouteReplyCmd,
    RouteRequestCmd, SourceRouteSubframe, ZigbeeHost, ZigbeeHostConfig, DEFAULT_MTORR_PERIOD_US,
    LINK_STATUS_MAX_MISSED, LINK_STATUS_PERIOD_US, MAC_ASSOC_STATUS_SUCCESS, NWK_BROADCAST_ROUTERS,
    NWK_CMD_NETWORK_STATUS, NWK_CMD_REJOIN_RESPONSE, NWK_CMD_ROUTE_REPLY, NWK_CMD_ROUTE_REQUEST,
    NWK_STATUS_ADDRESS_CONFLICT, NWK_STATUS_LEGACY_LINK_FAILURE, NWK_STATUS_LINK_FAILURE,
    NWK_STATUS_PAN_ID_UPDATE, NWK_STATUS_SOURCE_ROUTE_FAILURE, NWK_STATUS_UNKNOWN_COMMAND,
};

const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 15;
const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const TEST_NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];

fn wrap_mac_data_spinel(mac_src: u16, seq: u8, nwk_bytes: &[u8]) -> Vec<u8> {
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
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr: Addr::Short(mac_src),
            aux_security: None,
            header_ies: &[],
            payload: nwk_bytes,
        },
        &mut psdu,
    )
    .expect("MAC data frame encodes");

    let mut sp_buf = [0u8; MAX_PSDU_LEN + 32];
    let sp_len = encode_spinel_frame(
        &SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &psdu[..psdu_len],
        },
        &mut sp_buf,
    )
    .expect("Spinel frame encodes");
    sp_buf[..sp_len].to_vec()
}

#[allow(clippy::too_many_arguments)]
fn build_secured_nwk_spinel(
    mac_src: u16,
    nwk_src: u16,
    nwk_dst: u16,
    aux_ieee: u64,
    frame_type: NwkFrameType,
    frame_counter: u32,
    source_route: Option<SourceRouteSubframe>,
    payload: &[u8],
) -> Vec<u8> {
    let mut fcf = match frame_type {
        NwkFrameType::Data => NwkFrameControl::data_secured(),
        NwkFrameType::Command => NwkFrameControl::command_secured(),
    };
    fcf.source_route = source_route.is_some();
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: nwk_dst,
        src_addr: nwk_src,
        radius: 10,
        seq_num: (frame_counter & 0xFF) as u8,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route,
    };
    let aux = NwkAuxSecHeader::network_key(frame_counter, aux_ieee, 0);
    let enc = encrypt_nwk_frame(&hdr, &aux, payload, &TEST_NWK_KEY).expect("NWK encrypts");
    wrap_mac_data_spinel(mac_src, (frame_counter & 0xFF) as u8, &enc)
}

fn decode_outgoing_spinel_nwk(spinel_bytes: &[u8]) -> (Addr, NwkHeader, Vec<u8>) {
    let sp = decode_spinel_frame(spinel_bytes).expect("valid outgoing Spinel frame");
    assert_eq!(sp.header.iid, Iid::Zigbee);
    assert_eq!(sp.prop, Some(SpinelProp::StreamRaw));
    let mac = parse_frame(sp.payload).expect("valid outgoing MAC frame");
    assert_eq!(mac.prefix.fcf.frame_type, FrameType::Data);
    let dec = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE))
        .expect("outgoing NWK decrypts");
    (mac.prefix.dst_addr, dec.header, dec.payload)
}

// ============================================================================
// 1. Network Status (`0x03`) — 05-3474-23 §3.4.3 (PDF pp. 299–302),
//    §3.6.1.10.5 (PDF pp. 362–363), §3.6.4.8.1 (PDF pp. 390–391)
// ============================================================================

#[test]
fn network_status_handles_link_failure_legacy_link_failure_and_address_conflict() {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.max_end_device_children = 4;
    let mut host = ZigbeeHost::new(cfg);

    let reporter_short = 0x2001u16;
    let reporter_ieee = 0x0015_8D00_AA01_0001u64;
    let target_a = 0x3001u16;
    let target_b = 0x3002u16;
    let conflict_relay = 0x2002u16;
    let behind_conflict = 0x3003u16;

    // Seed two routes for target_a so LINK_FAILURE fails over to backup, then exhausts -> MTORR.
    host.seed_source_route(target_a, &[0x2002], 1_000);
    host.seed_source_route(target_a, &[0x2001], 2_000);
    assert_eq!(
        host.source_routes().get_relays(target_a),
        Some(&[0x2001][..])
    );

    // 1a. LINK_FAILURE (0x02) per §3.4.3 Table 3-56 (PDF p. 300): promotes backup route [0x2002].
    let lf = build_network_status_cmd(&NetworkStatusCmd {
        status_code: NWK_STATUS_LINK_FAILURE,
        target_addr: Some(target_a),
    });
    let rx1 = build_secured_nwk_spinel(
        reporter_short,
        reporter_short,
        COORD_SHORT,
        reporter_ieee,
        NwkFrameType::Command,
        1,
        None,
        &lf,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx1, 10_000).unwrap(),
        HostEvent::NwkCommand {
            src_addr: reporter_short,
            cmd_id: NWK_CMD_NETWORK_STATUS,
        }
    );
    assert_eq!(
        host.source_routes().get_relays(target_a),
        Some(&[0x2002][..]),
        "LINK_FAILURE (0x02) must fail over primary source route to backup"
    );

    // 1b. LEGACY_LINK_FAILURE (0x01) per §3.4.3 Table 3-56 (PDF p. 300): treated identically to 0x02.
    host.seed_source_route(target_b, &[0x2003], 3_000);
    let legacy_lf = build_network_status_cmd(&NetworkStatusCmd {
        status_code: NWK_STATUS_LEGACY_LINK_FAILURE,
        target_addr: Some(target_b),
    });
    let rx2 = build_secured_nwk_spinel(
        reporter_short,
        reporter_short,
        COORD_SHORT,
        reporter_ieee,
        NwkFrameType::Command,
        2,
        None,
        &legacy_lf,
    );
    host.handle_spinel_rx(&rx2, 20_000).unwrap();
    assert_eq!(
        host.source_routes().get_relays(target_b),
        None,
        "LEGACY_LINK_FAILURE (0x01) must invalidate exhausted source route"
    );
    let tx_mtorr = host.tick(20_000);
    assert!(
        tx_mtorr.iter().any(|f| {
            let (_, _, p) = decode_outgoing_spinel_nwk(f);
            p.first() == Some(&NWK_CMD_ROUTE_REQUEST)
        }),
        "exhausting routes on LEGACY_LINK_FAILURE must trigger failover MTORR"
    );

    // 1c. ADDRESS_CONFLICT (0x0D) per §3.4.3 Table 3-56 (PDF p. 301) & §3.6.1.10.5 (PDF pp. 362–363):
    // Invalidates stale source routes for the conflicting address AND routes relaying through it.
    host.seed_source_route(conflict_relay, &[0x2001], 25_000);
    host.seed_source_route(behind_conflict, &[conflict_relay, 0x2001], 25_000);
    let ac = build_network_status_cmd(&NetworkStatusCmd {
        status_code: NWK_STATUS_ADDRESS_CONFLICT,
        target_addr: Some(conflict_relay),
    });
    let rx3 = build_secured_nwk_spinel(
        reporter_short,
        reporter_short,
        COORD_SHORT,
        reporter_ieee,
        NwkFrameType::Command,
        3,
        None,
        &ac,
    );
    host.handle_spinel_rx(&rx3, 30_000).unwrap();
    assert_eq!(
        host.source_routes().get_relays(conflict_relay),
        None,
        "ADDRESS_CONFLICT must purge source routes for conflicting address"
    );
    assert_eq!(
        host.source_routes().get_relays(behind_conflict),
        None,
        "ADDRESS_CONFLICT must purge source routes relaying through conflicting address"
    );

    // 1d. ADDRESS_CONFLICT for a direct End-Device child: coordinator reassigns short address and
    // sends NWK-encrypted unsolicited Rejoin Response (0x07) per §3.6.1.10.5 (PDF p. 363).
    let child_short = 0x4010u16;
    let child_ieee = 0x0015_8D00_CC01_0001u64;
    host.import_backup_device(child_short, child_ieee, None);
    assert!(host.mark_backup_end_device(child_short, true)); // rx_on_when_idle = true
    let ac_child = build_network_status_cmd(&NetworkStatusCmd {
        status_code: NWK_STATUS_ADDRESS_CONFLICT,
        target_addr: Some(child_short),
    });
    let rx4 = build_secured_nwk_spinel(
        reporter_short,
        reporter_short,
        COORD_SHORT,
        reporter_ieee,
        NwkFrameType::Command,
        4,
        None,
        &ac_child,
    );
    host.handle_spinel_rx(&rx4, 40_000).unwrap();
    let new_child_short = host.ieee_to_short(child_ieee).expect("child still bound");
    assert_ne!(
        new_child_short, child_short,
        "direct end-device child must be reassigned a new non-conflicting short address"
    );
    let tx_rejoin = host.tick(40_000);
    let rsp_frame = tx_rejoin
        .iter()
        .find(|f| {
            let (_, _, p) = decode_outgoing_spinel_nwk(f);
            p.first() == Some(&NWK_CMD_REJOIN_RESPONSE)
        })
        .expect("must emit unsolicited NWK-secured Rejoin Response to conflicting child");
    let (_, nwk_hdr, payload) = decode_outgoing_spinel_nwk(rsp_frame);
    assert!(nwk_hdr.frame_ctrl.security);
    let rsp = parse_rejoin_response_cmd(&payload).expect("valid Rejoin Response");
    assert_eq!(rsp.network_addr, new_child_short);
    assert_eq!(rsp.status, MAC_ASSOC_STATUS_SUCCESS);
}

#[test]
fn network_status_parses_2byte_frames_without_target_addr() {
    // 05-3474-23 §3.4.3.3.1 Table 3-56 (PDF pp. 300–302) & §3.4.3.3.2 (PDF p. 302):
    // Destination address is present IF AND ONLY IF status is routing failure or address conflict.
    let unknown_cmd_raw = [NWK_CMD_NETWORK_STATUS, NWK_STATUS_UNKNOWN_COMMAND];
    let parsed_unknown =
        parse_network_status_cmd(&unknown_cmd_raw).expect("2-byte UNKNOWN_COMMAND must parse");
    assert_eq!(
        parsed_unknown,
        NetworkStatusCmd {
            status_code: NWK_STATUS_UNKNOWN_COMMAND,
            target_addr: None,
        }
    );
    assert_eq!(build_network_status_cmd(&parsed_unknown), unknown_cmd_raw);

    let pan_update_raw = [NWK_CMD_NETWORK_STATUS, NWK_STATUS_PAN_ID_UPDATE];
    let parsed_pan =
        parse_network_status_cmd(&pan_update_raw).expect("2-byte PAN_ID_UPDATE must parse");
    assert_eq!(
        parsed_pan,
        NetworkStatusCmd {
            status_code: NWK_STATUS_PAN_ID_UPDATE,
            target_addr: None,
        }
    );
    assert_eq!(build_network_status_cmd(&parsed_pan), pan_update_raw);

    // Status codes that require target_addr still return TooShort on 2-byte frames.
    assert_eq!(
        parse_network_status_cmd(&[NWK_CMD_NETWORK_STATUS, NWK_STATUS_LINK_FAILURE]),
        Err(NwkError::TooShort)
    );
    assert_eq!(
        parse_network_status_cmd(&[NWK_CMD_NETWORK_STATUS, NWK_STATUS_ADDRESS_CONFLICT]),
        Err(NwkError::TooShort)
    );

    // End-to-end host RX of a 2-byte Network Status (0x13 UNKNOWN_COMMAND) succeeds without error.
    let mut host = ZigbeeHost::new(ZigbeeHostConfig::new(
        TEST_PAN_ID,
        COORD_IEEE,
        TEST_NWK_KEY,
        TEST_CHANNEL,
    ));
    let rx = build_secured_nwk_spinel(
        0x2001,
        0x2001,
        COORD_SHORT,
        0x0015_8D00_BB01_0001,
        NwkFrameType::Command,
        1,
        None,
        &unknown_cmd_raw,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx, 10_000).unwrap(),
        HostEvent::NwkCommand {
            src_addr: 0x2001,
            cmd_id: NWK_CMD_NETWORK_STATUS,
        }
    );
}

#[test]
fn forwarding_failure_emits_source_route_failure_or_link_failure() {
    // 05-3474-23 §3.4.3.3.1 Table 3-56 (PDF p. 300) & §3.6.4.8.1 (PDF p. 390):
    // - Source-routed forwarding failure -> 0x0B SOURCE_ROUTE_FAILURE.
    // - Non-source-routed unicast forwarding failure -> 0x02 LINK_FAILURE (not legacy 0x00).
    let mut host = ZigbeeHost::new(ZigbeeHostConfig::new(
        TEST_PAN_ID,
        COORD_IEEE,
        TEST_NWK_KEY,
        TEST_CHANNEL,
    ));
    let src_ieee = 0x0015_8D00_DD01_0001u64;

    // 1. Source-routed frame with invalid/unroutable next hop (0xFFFF) -> 0x0B SOURCE_ROUTE_FAILURE.
    let sr_rx = build_secured_nwk_spinel(
        0x2001,
        0x3001,
        0x4001,
        src_ieee,
        NwkFrameType::Data,
        1,
        Some(SourceRouteSubframe {
            relay_index: 1,
            relays: vec![0xFFFF, COORD_SHORT],
        }),
        &[0x40, 0x00, 0x06, 0x00, 0x04, 0x01, 0x01],
    );
    assert_eq!(
        host.handle_spinel_rx(&sr_rx, 10_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
    let tx1 = host.tick(10_000);
    assert_eq!(tx1.len(), 1);
    let (_, _, payload1) = decode_outgoing_spinel_nwk(&tx1[0]);
    let ns1 = parse_network_status_cmd(&payload1).expect("valid Network Status");
    assert_eq!(ns1.status_code, NWK_STATUS_SOURCE_ROUTE_FAILURE);
    assert_eq!(ns1.target_addr, Some(0x4001));

    // 2. Non-source-routed unicast to unknown destination -> 0x02 LINK_FAILURE.
    let plain_rx = build_secured_nwk_spinel(
        0x2001,
        0x3001,
        0x4002,
        src_ieee,
        NwkFrameType::Data,
        2,
        None,
        &[0x40, 0x00, 0x06, 0x00, 0x04, 0x01, 0x02],
    );
    assert_eq!(
        host.handle_spinel_rx(&plain_rx, 20_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
    let tx2 = host.tick(20_000);
    assert_eq!(tx2.len(), 1);
    let (_, _, payload2) = decode_outgoing_spinel_nwk(&tx2[0]);
    let ns2 = parse_network_status_cmd(&payload2).expect("valid Network Status");
    assert_eq!(ns2.status_code, NWK_STATUS_LINK_FAILURE);
    assert_eq!(ns2.target_addr, Some(0x4002));
}

// ============================================================================
// 2. Route Request (`0x01`) & Route Reply (`0x02`) —
//    05-3474-23 §3.4.1–3.4.2 (PDF pp. 294–298) & §3.6.4.5 (PDF pp. 385–388)
// ============================================================================

#[test]
fn route_request_for_direct_end_device_child_replies_with_route_reply() {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.max_end_device_children = 4;
    let mut host = ZigbeeHost::new(cfg);

    let child_short = 0x5010u16;
    let child_ieee = 0x0015_8D00_EE01_0001u64;
    host.import_backup_device(child_short, child_ieee, None);
    assert!(host.mark_backup_end_device(child_short, false));

    let requester_short = 0x2010u16;
    let requester_ieee = 0x0015_8D00_EE02_0002u64;
    host.import_backup_device(requester_short, requester_ieee, None);
    // Establish bidirectional link cost for `requester_short` via Link Status before RREQ (I7-2).
    let ls_payload = [
        zigbee_host::NWK_CMD_LINK_STATUS,
        0x61, // first=1, last=1, count=1
        0x00,
        0x00, // coordinator 0x0000
        0x11, // incoming_cost=1, outgoing_cost=1
    ];
    let ls_rx = build_secured_nwk_spinel(
        requester_short,
        requester_short,
        NWK_BROADCAST_ROUTERS,
        requester_ieee,
        NwkFrameType::Command,
        1,
        None,
        &ls_payload,
    );
    host.handle_spinel_rx(&ls_rx, 9_000).unwrap();
    let _ = host.tick(9_000);

    let rreq = build_route_request_cmd(&RouteRequestCmd {
        options: 0,
        route_req_id: 0x42,
        dst_addr: child_short,
        path_cost: 2,
        dst_ieee: Some(child_ieee),
    });
    let rx = build_secured_nwk_spinel(
        requester_short,
        requester_short,
        NWK_BROADCAST_ROUTERS,
        requester_ieee,
        NwkFrameType::Command,
        2,
        None,
        &rreq,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx, 10_000).unwrap(),
        HostEvent::NwkCommand {
            src_addr: requester_short,
            cmd_id: NWK_CMD_ROUTE_REQUEST,
        }
    );

    let tx = host.tick(10_000);
    assert_eq!(
        tx.len(),
        1,
        "coordinator must answer Route Request targeting its direct End-Device child"
    );
    let (mac_dst, nwk_hdr, payload) = decode_outgoing_spinel_nwk(&tx[0]);
    assert_eq!(mac_dst, Addr::Short(requester_short));
    assert_eq!(nwk_hdr.frame_ctrl.frame_type, NwkFrameType::Command);
    let reply = parse_route_reply_cmd(&payload).expect("valid Route Reply");
    assert_eq!(reply.route_req_id, 0x42);
    assert_eq!(reply.originator_addr, requester_short);
    assert_eq!(reply.responder_addr, child_short);
    assert_eq!(reply.responder_ieee, Some(child_ieee));

    // Route Request for an unrelated non-child address must NOT elicit a Route Reply.
    let rreq_other = build_route_request_cmd(&RouteRequestCmd {
        options: 0,
        route_req_id: 0x43,
        dst_addr: 0x6789,
        path_cost: 1,
        dst_ieee: None,
    });
    let rx_other = build_secured_nwk_spinel(
        requester_short,
        requester_short,
        NWK_BROADCAST_ROUTERS,
        requester_ieee,
        NwkFrameType::Command,
        3,
        None,
        &rreq_other,
    );
    host.handle_spinel_rx(&rx_other, 20_000).unwrap();
    assert!(
        host.tick(20_000).is_empty(),
        "must not answer Route Request for non-child third-party address"
    );
}

#[test]
fn incoming_route_reply_is_parsed_and_handled() {
    let mut host = ZigbeeHost::new(ZigbeeHostConfig::new(
        TEST_PAN_ID,
        COORD_IEEE,
        TEST_NWK_KEY,
        TEST_CHANNEL,
    ));
    let relay_short = 0x2001u16;
    let relay_ieee = 0x0015_8D00_FF01_0001u64;
    let responder_short = 0x3055u16;
    host.import_backup_device(relay_short, relay_ieee, None);
    host.import_backup_device(responder_short, 0x0015_8D00_FF01_3055, None);

    // 1. Truncated Route Reply must return NwkError::TooShort (not silently ignored in `_ => {}`).
    let truncated = [NWK_CMD_ROUTE_REPLY, 0x00, 0x01];
    let rx_bad = build_secured_nwk_spinel(
        relay_short,
        relay_short,
        COORD_SHORT,
        relay_ieee,
        NwkFrameType::Command,
        1,
        None,
        &truncated,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_bad, 10_000),
        Err(HostError::Nwk(NwkError::TooShort))
    );

    // 2. Valid Route Reply for coordinator-originated discovery caches the source route to responder.
    let rrep = build_route_reply_cmd(&RouteReplyCmd {
        options: 0,
        route_req_id: 7,
        originator_addr: COORD_SHORT,
        responder_addr: responder_short,
        path_cost: 2,
        originator_ieee: None,
        responder_ieee: None,
    });
    let rx_ok = build_secured_nwk_spinel(
        relay_short,
        responder_short,
        COORD_SHORT,
        relay_ieee,
        NwkFrameType::Command,
        2,
        None,
        &rrep,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_ok, 20_000).unwrap(),
        HostEvent::NwkCommand {
            src_addr: responder_short,
            cmd_id: NWK_CMD_ROUTE_REPLY,
        }
    );
    assert_eq!(
        host.source_routes().get_relays(responder_short),
        Some(&[relay_short][..]),
        "Route Reply originated by coordinator must record route via MAC next-hop"
    );
}

// ============================================================================
// 3. Link Status (`0x08`) Neighbor Aging —
//    05-3474-23 §3.4.8 (PDF pp. 307–309) & §3.6.4.4.2 / §3.6.4.4.4 (PDF pp. 381–383)
// ============================================================================

#[test]
fn link_status_neighbor_age_resets_only_on_link_status_and_zeros_outgoing_cost_after_3_misses() {
    assert_eq!(LINK_STATUS_MAX_MISSED, 3);
    let mut host = ZigbeeHost::new(ZigbeeHostConfig::new(
        TEST_PAN_ID,
        COORD_IEEE,
        TEST_NWK_KEY,
        TEST_CHANNEL,
    ));
    host.set_periodic_link_status(true);

    let r_short = 0x2201u16;
    let r_ieee = 0x0015_8D00_7701_0001u64;
    host.import_backup_device(r_short, r_ieee, None);
    let mut fc = 1u32;

    // Establish router neighbor via incoming Link Status (0x08) reporting coordinator cost = 2.
    let ls_cmd = build_link_status_cmd(
        &[LinkStatusEntry {
            neighbor_addr: COORD_SHORT,
            incoming_cost: 2,
            outgoing_cost: 1,
        }],
        true,
        true,
    );
    let rx_ls = build_secured_nwk_spinel(
        r_short,
        r_short,
        NWK_BROADCAST_ROUTERS,
        r_ieee,
        NwkFrameType::Command,
        fc,
        None,
        &ls_cmd,
    );
    fc += 1;
    host.handle_spinel_rx(&rx_ls, 1_000).unwrap();
    let nb = host.neighbors().get(r_short).expect("router registered");
    assert_eq!(nb.device_type, DeviceType::Router);
    assert_eq!(nb.age, 0);
    assert_eq!(nb.outgoing_cost, 2);

    // Tick 1 (age 0 -> 1) and Tick 2 (age 1 -> 2).
    let t0 = 10_000_000u64;
    let _ = host.tick(t0);
    assert_eq!(host.neighbors().get(r_short).unwrap().age, 1);
    let _ = host.tick(t0 + LINK_STATUS_PERIOD_US);
    assert_eq!(host.neighbors().get(r_short).unwrap().age, 2);

    // Send an arbitrary NWK Data frame from r_short: MUST NOT reset age to 0 (§3.6.4.4.2 PDF p. 381)!
    let data_rx = build_secured_nwk_spinel(
        r_short,
        r_short,
        COORD_SHORT,
        r_ieee,
        NwkFrameType::Data,
        fc,
        None,
        &[
            0x40, 0x01, 0x06, 0x00, 0x04, 0x01, 0x01, 0x01, 0x18, 0x01, 0x0A, 0x00, 0x00, 0x10,
            0x01,
        ],
    );
    fc += 1;
    let _ = host.handle_spinel_rx(&data_rx, t0 + LINK_STATUS_PERIOD_US + 1_000);
    assert_eq!(
        host.neighbors().get(r_short).unwrap().age,
        2,
        "arbitrary NWK Data frame must NOT reset neighbor Link Status age"
    );

    // Tick 3 (age 2 -> 3 == nwkRouterAgeLimit): NOT yet > 3, outgoing_cost remains 2.
    let _ = host.tick(t0 + 2 * LINK_STATUS_PERIOD_US);
    let nb3 = host
        .neighbors()
        .get(r_short)
        .expect("router must not be prematurely evicted at age == 3");
    assert_eq!(nb3.age, 3);
    assert_eq!(nb3.outgoing_cost, 2);

    // Tick 4 (age 3 -> 4 > nwkRouterAgeLimit = 3): outgoing_cost MUST be zeroed (0),
    // and entry MUST still be present (not prematurely hard-evicted) per §3.6.4.4.4 (PDF p. 382).
    let tx4 = host.tick(t0 + 3 * LINK_STATUS_PERIOD_US);
    let nb4 = host
        .neighbors()
        .get(r_short)
        .expect("router must remain present with outgoing_cost=0 at age == 4 before eviction");
    assert_eq!(nb4.age, 4);
    assert_eq!(nb4.outgoing_cost, 0);
    // Emitted Link Status at tick 4 advertises outgoing_cost = 0 for r_short.
    let (_, _, ls_payload) = decode_outgoing_spinel_nwk(&tx4[0]);
    let (_, _, ls_entries) = parse_link_status_cmd(&ls_payload).expect("valid Link Status");
    let advertised = ls_entries
        .iter()
        .find(|e| e.neighbor_addr == r_short)
        .expect("stale router advertised with outgoing_cost=0 before eviction");
    assert_eq!(advertised.outgoing_cost, 0);

    // Incoming Link Status (0x08) resets age back to 0 and restores outgoing_cost.
    let rx_ls2 = build_secured_nwk_spinel(
        r_short,
        r_short,
        NWK_BROADCAST_ROUTERS,
        r_ieee,
        NwkFrameType::Command,
        fc,
        None,
        &ls_cmd,
    );
    host.handle_spinel_rx(&rx_ls2, t0 + 3 * LINK_STATUS_PERIOD_US + 500_000)
        .unwrap();
    let nb_recovered = host.neighbors().get(r_short).unwrap();
    assert_eq!(nb_recovered.age, 0);
    assert_eq!(nb_recovered.outgoing_cost, 2);
}

// ============================================================================
// 4. Periodic Concentrator MTORR —
//    05-3474-23 §3.6.4.5.1 (PDF p. 384) & Annex K.5 (PDF p. 647)
// ============================================================================

#[test]
fn periodic_concentrator_mtorr_configurable_in_host_config() {
    assert_eq!(DEFAULT_MTORR_PERIOD_US, 60_000_000);

    // 1. Default config has periodic MTORR disabled (mtorr_period_us == None) -> tick() emits nothing.
    let default_cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    assert_eq!(default_cfg.mtorr_period_us, None);
    let mut host_off = ZigbeeHost::new(default_cfg);
    assert!(host_off.tick(1_000_000).is_empty());
    assert!(host_off.tick(100_000_000).is_empty());

    // 2. Opt-in periodic MTORR emits Route Request (MTORR, many_to_one = 0b01) every period_us.
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.mtorr_period_us = Some(DEFAULT_MTORR_PERIOD_US);
    let mut host = ZigbeeHost::new(cfg);

    let t0 = 5_000_000u64;
    let tx1 = host.tick(t0);
    assert_eq!(tx1.len(), 1, "first tick must emit periodic MTORR");
    let (mac_dst1, nwk1, payload1) = decode_outgoing_spinel_nwk(&tx1[0]);
    assert_eq!(mac_dst1, Addr::Short(0xFFFF));
    assert_eq!(nwk1.dst_addr, NWK_BROADCAST_ROUTERS);
    let req1 = parse_route_request_cmd(&payload1).expect("valid MTORR Route Request");
    assert_eq!(
        (req1.options >> 3) & 0x03,
        0x01,
        "many_to_one = with route record table"
    );
    assert_eq!(req1.dst_addr, NWK_BROADCAST_ROUTERS);

    // 1 us before period elapses -> no MTORR emitted.
    assert!(host.tick(t0 + DEFAULT_MTORR_PERIOD_US - 1).is_empty());

    // At t0 + period -> second MTORR emitted with incremented route_req_id.
    let tx2 = host.tick(t0 + DEFAULT_MTORR_PERIOD_US);
    assert_eq!(
        tx2.len(),
        1,
        "second periodic MTORR must emit when period elapses"
    );
    let (_, _, payload2) = decode_outgoing_spinel_nwk(&tx2[0]);
    let req2 = parse_route_request_cmd(&payload2).expect("valid second MTORR");
    assert_eq!(req2.route_req_id, req1.route_req_id.wrapping_add(1));
}
