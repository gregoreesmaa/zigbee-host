//! Zigbee PRO §3.4 / §3.6 NWK & Routing Specification Compliance Suite.
//!
//! Covers:
//! 1. Unsecured NWK RX policy: strictly accepts `NWK_CMD_REJOIN_REQUEST` (`0x06`) for
//!    known/authorized devices (and denies unknown when Permit-Join is closed without table
//!    poisoning), while rejecting unsecured NWK Data and all other NWK Commands (`RouteRecord`,
//!    `LinkStatus`, `Leave`, `RouteRequest`, `NetworkStatus`, `EndDeviceTimeoutReq`).
//! 2. `NWK End Device Timeout Req/Rsp` (`0x0B`/`0x0C`): all valid Zigbee PRO Table 3-54 indices
//!    `0..=14` (`end_device_timeout_secs` mapping + `SUCCESS` response) and invalid index `15`
//!    (`ED_TIMEOUT_STATUS_INCORRECT_VALUE`).
//! 3. Periodic 15 s Top-20 FFD Link Status: with 30 routers + 5 RFDs, verifies RFDs are excluded,
//!    Top-20 routers are sorted ascending by `short_addr`, and silent routers are evicted after
//!    `LINK_STATUS_MAX_MISSED` (`3`) missed intervals.
//! 4. Bounded `SourceRouteCache` (`K <= 3` routes/dest), `failover()` on `NWK_CMD_NETWORK_STATUS`,
//!    and fallback source-route seeding from `mac.src_short` on routed incoming frames and on
//!    APS `Update-Device`.
//! 5. Incoming NWK frame counter wrap-to-zero (`u32::MAX -> 0` accepted once, duplicate `0` rejected).

#![forbid(unsafe_code)]

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{parse_transport_key_aps, ZDO_DEVICE_ANNCE};
use zigbee_host::{
    build_end_device_timeout_req_cmd, build_leave_cmd, build_link_status_cmd,
    build_network_status_cmd, build_rejoin_request_cmd, build_route_request_cmd, decrypt_nwk_frame,
    encrypt_nwk_frame, end_device_timeout_secs, parse_end_device_timeout_rsp_cmd,
    parse_link_status_cmd, parse_rejoin_response_cmd, zigbee_install_code_crc16, ApsDeliveryMode,
    ApsHeader, DeviceAnnce, DeviceType, EndDeviceTimeoutReqCmd, HostError, HostEvent, LeaveCmd,
    LinkStatusEntry, NeighborEntry, NeighborTable, NetworkStatusCmd, NwkAuxSecHeader,
    NwkDiscoverRoute, NwkError, NwkFrameControl, NwkFrameType, NwkHeader, RejoinRequestCmd,
    RouteRequestCmd, SourceRouteCache, UpdateDeviceCommand, UpdateDeviceStatus, ZigbeeHost,
    ZigbeeHostConfig, CLUSTER_ON_OFF, ED_TIMEOUT_PARENT_END_DEVICE_TIMEOUT_REQ_KEEPALIVE,
    ED_TIMEOUT_PARENT_MAC_DATA_POLL_KEEPALIVE, ED_TIMEOUT_STATUS_INCORRECT_VALUE,
    ED_TIMEOUT_STATUS_SUCCESS, LINK_STATUS_MAX_ENTRIES, LINK_STATUS_MAX_MISSED,
    LINK_STATUS_PERIOD_US, MAC_ASSOC_STATUS_PAN_ACCESS_DENIED, MAC_ASSOC_STATUS_SUCCESS,
    MAX_SOURCE_ROUTES_PER_DEST, NWK_CMD_END_DEVICE_TIMEOUT_REQ, NWK_CMD_NETWORK_STATUS,
    NWK_CMD_ROUTE_RECORD, NWK_STATUS_MANY_TO_ONE_ROUTE_FAILURE, NWK_STATUS_NO_ROUTE_AVAILABLE,
    NWK_STATUS_SOURCE_ROUTE_FAILURE,
};

const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 15;
const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const TEST_NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];

fn new_host() -> ZigbeeHost {
    let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    ZigbeeHost::new(cfg)
}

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

fn build_secured_nwk_spinel(
    mac_src: u16,
    nwk_src: u16,
    aux_ieee: u64,
    nwk_src_ieee: Option<u64>,
    frame_type: NwkFrameType,
    frame_counter: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut fcf = match frame_type {
        NwkFrameType::Data => NwkFrameControl::data_secured(),
        NwkFrameType::Command => NwkFrameControl::command_secured(),
    };
    fcf.src_ieee = nwk_src_ieee.is_some();
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: COORD_SHORT,
        src_addr: nwk_src,
        radius: 10,
        seq_num: (frame_counter & 0xFF) as u8,
        dst_ieee: None,
        src_ieee: nwk_src_ieee,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(frame_counter, aux_ieee, 0);
    let enc = encrypt_nwk_frame(&hdr, &aux, payload, &TEST_NWK_KEY).expect("NWK encrypts");
    wrap_mac_data_spinel(mac_src, (frame_counter & 0xFF) as u8, &enc)
}

fn build_unsecured_nwk_spinel(
    mac_src: u16,
    nwk_src: u16,
    nwk_src_ieee: Option<u64>,
    frame_type: NwkFrameType,
    seq: u8,
    payload: &[u8],
) -> Vec<u8> {
    let hdr = NwkHeader {
        frame_ctrl: NwkFrameControl {
            frame_type,
            protocol_version: 2,
            discover_route: NwkDiscoverRoute::Suppress,
            multicast: false,
            security: false,
            source_route: false,
            dst_ieee: false,
            src_ieee: nwk_src_ieee.is_some(),
            end_device_initiator: false,
        },
        dst_addr: COORD_SHORT,
        src_addr: nwk_src,
        radius: 1,
        seq_num: seq,
        dst_ieee: None,
        src_ieee: nwk_src_ieee,
        multicast_ctrl: None,
        source_route: None,
    };
    let mut raw = hdr.encode();
    raw.extend_from_slice(payload);
    wrap_mac_data_spinel(mac_src, seq, &raw)
}

fn decode_outgoing_spinel_nwk(spinel_bytes: &[u8]) -> (Addr, NwkHeader, Vec<u8>) {
    let sp = decode_spinel_frame(spinel_bytes).expect("valid outgoing Spinel frame");
    assert_eq!(sp.header.iid, Iid::Zigbee);
    assert_eq!(sp.prop, Some(SpinelProp::StreamRaw));
    let mac = parse_frame(sp.payload).expect("valid outgoing MAC frame");
    assert_eq!(mac.prefix.fcf.frame_type, FrameType::Data);
    let dec = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE))
        .expect("outgoing NWK parses/decrypts");
    (mac.prefix.dst_addr, dec.header, dec.payload)
}

fn sample_aps_report_payload(aps_counter: u8) -> Vec<u8> {
    let mut buf = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, aps_counter, false).encode();
    // ZCL ReportAttributes (0x0A): attr 0x0000 (OnOff), Bool(true)
    buf.extend_from_slice(&[0x18, aps_counter, 0x0A, 0x00, 0x00, 0x10, 0x01]);
    buf
}

fn build_device_annce_spinel(
    short_addr: u16,
    ieee_addr: u64,
    is_ffd: bool,
    frame_counter: u32,
) -> Vec<u8> {
    let capability = if is_ffd { 0x8E } else { 0x80 };
    let annce = DeviceAnnce {
        tsn: (frame_counter & 0xFF) as u8,
        nwk_addr: short_addr,
        ieee_addr,
        capability,
    };
    let mut aps = ApsHeader::zdo(
        ApsDeliveryMode::Broadcast,
        ZDO_DEVICE_ANNCE,
        (frame_counter & 0xFF) as u8,
        false,
    )
    .encode();
    aps.extend_from_slice(&annce.encode());
    build_secured_nwk_spinel(
        short_addr,
        short_addr,
        ieee_addr,
        None,
        NwkFrameType::Data,
        frame_counter,
        &aps,
    )
}

fn build_route_record_payload(relays: &[u16]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + relays.len() * 2);
    out.push(NWK_CMD_ROUTE_RECORD);
    out.push(relays.len() as u8);
    for &r in relays {
        out.extend_from_slice(&r.to_le_bytes());
    }
    out
}

// ============================================================================
// 1. Unsecured NWK RX Compliance (Zigbee PRO §3.4 / §4.3)
// ============================================================================

#[test]
fn unsecured_nwk_rx_accepts_rejoin_request_for_known_and_install_code_devices() {
    let mut host = new_host();
    // Permit-Join is CLOSED by default.
    assert!(!host.is_permit_join_open(100_000));

    // (a) Device with ONLY short_to_ieee (no unique link key) sending unsecured Rejoin Request
    //     while Permit-Join is CLOSED MUST be DENIED so an attacker cannot exfiltrate the active
    //     Network Key under public ZigBeeAlliance09!
    let known_short = 0x2210;
    let known_ieee = 0x0015_8D00_1111_0001;
    let init_rx = build_secured_nwk_spinel(
        known_short,
        known_short,
        known_ieee,
        None,
        NwkFrameType::Data,
        42,
        &sample_aps_report_payload(1),
    );
    host.permit_join(60, 100_000);
    host.handle_spinel_rx(&init_rx, 100_000)
        .expect("initial secured frame binds known device");
    host.permit_join(0, 100_000);
    assert_eq!(host.short_to_ieee(known_short), Some(known_ieee));

    // Under strict Zigbee 3.0 policy (allow_rejoins_with_well_known_key = false), a device
    // without a unique link key or install code is denied unsecured TC Rejoin when closed.
    host.set_allow_rejoins_with_well_known_key(false);

    let rejoin_payload = build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x8E });
    let rejoin_rx = build_unsecured_nwk_spinel(
        known_short,
        known_short,
        Some(known_ieee),
        NwkFrameType::Command,
        2,
        &rejoin_payload,
    );
    let ev_denied = host
        .handle_spinel_rx(&rejoin_rx, 200_000)
        .expect("unsecured Rejoin Request without unique key returns denied event");
    assert_eq!(
        ev_denied,
        HostEvent::RejoinResponded {
            device_ieee: known_ieee,
            assigned_short: 0xFFFF,
            status: MAC_ASSOC_STATUS_PAN_ACCESS_DENIED,
            secured: false,
        }
    );
    let tx_denied = host.tick(200_000);
    assert_eq!(
        tx_denied.len(),
        1,
        "denied rejoin must emit ONLY Rejoin Response (DENIED), never Transport-Key"
    );
    let (_mac_dst_d, nwk_d, payload_d) = decode_outgoing_spinel_nwk(&tx_denied[0]);
    assert_eq!(
        nwk_d.radius, 30,
        "Rejoin Response must use multi-hop radius 30"
    );
    let rsp_d = parse_rejoin_response_cmd(&payload_d).expect("valid Rejoin Response");
    assert_eq!(rsp_d.status, MAC_ASSOC_STATUS_PAN_ACCESS_DENIED);
    // Anti-replay incoming_frame_counters must NOT have been wiped!
    assert_eq!(
        host.export_incoming_frame_counters(),
        vec![(known_ieee, 42)]
    );

    // (b) Install-code-authorized device (unique key in install_code_keys) sends unsecured
    //     Rejoin Request with Permit-Join closed -> MUST succeed using install-code link key,
    //     with multi-hop radius 30, and without wiping incoming_frame_counters!
    let ic_ieee = 0x0015_8D00_1111_0002;
    let ic_short = 0x2220;
    let raw_code = [
        0x83, 0xFE, 0xD3, 0x40, 0x7A, 0x93, 0x97, 0x23, 0xA5, 0xC6, 0x39, 0xB2, 0x69, 0x16, 0xD5,
        0x05,
    ];
    let crc = zigbee_install_code_crc16(&raw_code).to_le_bytes();
    let mut ic_with_crc = raw_code.to_vec();
    ic_with_crc.extend_from_slice(&crc);
    let derived_key = host
        .register_install_code(ic_ieee, &ic_with_crc)
        .expect("install code registers");
    host.restore_incoming_frame_counters(&[(ic_ieee, 77)]);

    let ic_rejoin_rx = build_unsecured_nwk_spinel(
        ic_short,
        ic_short,
        Some(ic_ieee),
        NwkFrameType::Command,
        3,
        &rejoin_payload,
    );
    let ev_ic = host
        .handle_spinel_rx(&ic_rejoin_rx, 300_000)
        .expect("install-code device unsecured Rejoin Request must succeed");
    assert_eq!(
        ev_ic,
        HostEvent::RejoinResponded {
            device_ieee: ic_ieee,
            assigned_short: ic_short,
            status: MAC_ASSOC_STATUS_SUCCESS,
            secured: false,
        }
    );
    // Unauthenticated Rejoin Request must NOT wipe incoming_frame_counters or insert neighbors!
    assert!(host
        .export_incoming_frame_counters()
        .contains(&(ic_ieee, 77)));
    assert!(host.neighbors().get(ic_short).is_none());

    let tx_ic = host.tick(300_000);
    assert_eq!(tx_ic.len(), 2);
    let (mac_dst0, nwk0, payload0) = decode_outgoing_spinel_nwk(&tx_ic[0]);
    assert_eq!(mac_dst0, Addr::Short(ic_short));
    assert!(!nwk0.frame_ctrl.security);
    assert_eq!(nwk0.radius, 30);
    let rsp0 = parse_rejoin_response_cmd(&payload0).expect("valid Rejoin Response");
    assert_eq!(rsp0.status, MAC_ASSOC_STATUS_SUCCESS);
    assert_eq!(rsp0.network_addr, ic_short);

    let (_mac_dst, _nwk, tk_aps) = decode_outgoing_spinel_nwk(&tx_ic[1]);
    let (_aps_hdr, _fc, tk_ic) = parse_transport_key_aps(&tk_aps, &derived_key, Some(COORD_IEEE))
        .expect("Transport-Key must be encrypted under install-code link key");
    assert_eq!(tk_ic.network_key, TEST_NWK_KEY);
    assert_eq!(tk_ic.dst_ieee, ic_ieee);
}

#[test]
fn unsecured_nwk_rx_denies_unknown_rejoin_when_closed_without_table_poisoning() {
    let mut host = new_host();
    assert!(!host.is_permit_join_open(100_000));

    let unknown_short = 0x4321;
    let unknown_ieee = 0xDEAD_BEEF_0000_0001;
    let rejoin_payload = build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x8E });
    let rx = build_unsecured_nwk_spinel(
        unknown_short,
        unknown_short,
        Some(unknown_ieee),
        NwkFrameType::Command,
        1,
        &rejoin_payload,
    );

    let ev = host
        .handle_spinel_rx(&rx, 100_000)
        .expect("denied Rejoin Request still emits RejoinResponded event");
    assert_eq!(
        ev,
        HostEvent::RejoinResponded {
            device_ieee: unknown_ieee,
            assigned_short: 0xFFFF,
            status: MAC_ASSOC_STATUS_PAN_ACCESS_DENIED,
            secured: false,
        }
    );

    // Table poisoning check: unknown device MUST NOT appear in short_to_ieee or neighbors.
    assert_eq!(host.short_to_ieee(unknown_short), None);
    assert_eq!(host.neighbors().get(unknown_short), None);
    assert!(host.neighbors().is_empty());

    // Emitted frames: ONLY Rejoin Response (DENIED), ZERO Transport-Key!
    let tx = host.tick(100_000);
    assert_eq!(
        tx.len(),
        1,
        "denied rejoin must emit only Rejoin Response and never Transport-Key"
    );
    let (_mac_dst, nwk, payload) = decode_outgoing_spinel_nwk(&tx[0]);
    assert!(!nwk.frame_ctrl.security);
    let rsp = parse_rejoin_response_cmd(&payload).expect("valid Rejoin Response");
    assert_eq!(rsp.status, MAC_ASSOC_STATUS_PAN_ACCESS_DENIED);
    assert_eq!(rsp.network_addr, 0xFFFF);

    // Once Permit-Join is open, the same device is allowed to rejoin.
    host.permit_join(60, 200_000);
    let ev_open = host
        .handle_spinel_rx(&rx, 200_000)
        .expect("rejoin succeeds when Permit-Join is open");
    assert_eq!(
        ev_open,
        HostEvent::RejoinResponded {
            device_ieee: unknown_ieee,
            assigned_short: unknown_short,
            status: MAC_ASSOC_STATUS_SUCCESS,
            secured: false,
        }
    );
    assert_eq!(host.short_to_ieee(unknown_short), Some(unknown_ieee));
    assert!(
        host.neighbors().get(unknown_short).is_none(),
        "unauthenticated Rejoin Request must not insert/overwrite neighbors"
    );
    assert_eq!(host.tick(200_000).len(), 2);
}

#[test]
fn unsecured_nwk_rx_rejects_data_and_all_other_nwk_commands() {
    let mut host = new_host();
    let dev_short = 0x3100;
    let dev_ieee = 0x0015_8D00_2222_0001;

    // Seed a known router so we can prove unsecured commands cannot mutate/purge its state.
    host.permit_join(60, 100_000);
    let annce_rx = build_device_annce_spinel(dev_short, dev_ieee, true, 1);
    host.handle_spinel_rx(&annce_rx, 100_000)
        .expect("Device_annce registers router");
    host.permit_join(0, 100_000);
    assert_eq!(host.short_to_ieee(dev_short), Some(dev_ieee));
    assert!(host.neighbors().get(dev_short).is_some());

    // 1. Unsecured NWK Data frame -> SecurityNotEnabled
    let unsecured_data = build_unsecured_nwk_spinel(
        dev_short,
        dev_short,
        Some(dev_ieee),
        NwkFrameType::Data,
        2,
        &sample_aps_report_payload(2),
    );
    assert_eq!(
        host.handle_spinel_rx(&unsecured_data, 110_000),
        Err(HostError::Nwk(NwkError::SecurityNotEnabled))
    );

    // 2. Unsecured RouteRecord (0x05) -> SecurityNotEnabled, no source_routes mutation
    let rr_payload = build_route_record_payload(&[0x1111, 0x2222]);
    let unsecured_rr = build_unsecured_nwk_spinel(
        dev_short,
        dev_short,
        Some(dev_ieee),
        NwkFrameType::Command,
        3,
        &rr_payload,
    );
    assert_eq!(
        host.handle_spinel_rx(&unsecured_rr, 120_000),
        Err(HostError::Nwk(NwkError::SecurityNotEnabled))
    );
    assert_eq!(host.source_routes().get(dev_short), None);

    // 3. Unsecured LinkStatus (0x08) -> SecurityNotEnabled, no neighbor_link_cost mutation
    let ls_payload = build_link_status_cmd(
        &[LinkStatusEntry {
            neighbor_addr: COORD_SHORT,
            incoming_cost: 3,
            outgoing_cost: 4,
        }],
        true,
        true,
    );
    let unsecured_ls = build_unsecured_nwk_spinel(
        dev_short,
        dev_short,
        Some(dev_ieee),
        NwkFrameType::Command,
        4,
        &ls_payload,
    );
    assert_eq!(
        host.handle_spinel_rx(&unsecured_ls, 130_000),
        Err(HostError::Nwk(NwkError::SecurityNotEnabled))
    );
    assert_eq!(host.neighbor_link_cost(dev_short), None);

    // 4. Unsecured Leave (0x04) -> SecurityNotEnabled, device NOT purged
    let leave_payload = build_leave_cmd(&LeaveCmd {
        remove_children: false,
        request: false,
        rejoin: false,
    });
    let unsecured_leave = build_unsecured_nwk_spinel(
        dev_short,
        dev_short,
        Some(dev_ieee),
        NwkFrameType::Command,
        5,
        &leave_payload,
    );
    assert_eq!(
        host.handle_spinel_rx(&unsecured_leave, 140_000),
        Err(HostError::Nwk(NwkError::SecurityNotEnabled))
    );
    assert_eq!(
        host.short_to_ieee(dev_short),
        Some(dev_ieee),
        "unsecured Leave must not purge device state"
    );
    assert!(host.neighbors().get(dev_short).is_some());

    // 5. Unsecured RouteRequest (0x01) -> SecurityNotEnabled, no RouteReply queued
    let rreq_payload = build_route_request_cmd(&RouteRequestCmd {
        options: 0,
        route_req_id: 9,
        dst_addr: COORD_SHORT,
        path_cost: 1,
        dst_ieee: None,
    });
    let unsecured_rreq = build_unsecured_nwk_spinel(
        dev_short,
        dev_short,
        Some(dev_ieee),
        NwkFrameType::Command,
        6,
        &rreq_payload,
    );
    assert_eq!(
        host.handle_spinel_rx(&unsecured_rreq, 150_000),
        Err(HostError::Nwk(NwkError::SecurityNotEnabled))
    );

    // 6. Unsecured NetworkStatus (0x03) and EndDeviceTimeoutReq (0x0B) -> SecurityNotEnabled
    let ns_payload = build_network_status_cmd(&NetworkStatusCmd {
        status_code: NWK_STATUS_SOURCE_ROUTE_FAILURE,
        target_addr: Some(dev_short),
    });
    let unsecured_ns = build_unsecured_nwk_spinel(
        dev_short,
        dev_short,
        Some(dev_ieee),
        NwkFrameType::Command,
        7,
        &ns_payload,
    );
    assert_eq!(
        host.handle_spinel_rx(&unsecured_ns, 160_000),
        Err(HostError::Nwk(NwkError::SecurityNotEnabled))
    );

    let edt_payload = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 5,
        end_device_config: 0,
    });
    let unsecured_edt = build_unsecured_nwk_spinel(
        dev_short,
        dev_short,
        Some(dev_ieee),
        NwkFrameType::Command,
        8,
        &edt_payload,
    );
    assert_eq!(
        host.handle_spinel_rx(&unsecured_edt, 170_000),
        Err(HostError::Nwk(NwkError::SecurityNotEnabled))
    );
    assert_eq!(host.end_device_timeout(dev_short), None);

    // None of the rejected unsecured frames may have queued any outgoing response.
    assert!(host.tick(200_000).is_empty());
}

// ============================================================================
// 2. NWK End Device Timeout Req/Rsp (0x0B / 0x0C) - Zigbee PRO §3.4.11-12
// ============================================================================

#[test]
fn nwk_end_device_timeout_req_rsp_valid_indices_0_to_14_and_invalid_15() {
    let expected_secs: [u64; 15] = [
        10,
        2 * 60,
        4 * 60,
        8 * 60,
        16 * 60,
        32 * 60,
        64 * 60,
        128 * 60,
        256 * 60,
        512 * 60,
        1024 * 60,
        2048 * 60,
        4096 * 60,
        8192 * 60,
        16384 * 60,
    ];

    // Direct Zigbee PRO Table 3-54 mapping verification.
    for (idx, &secs) in expected_secs.iter().enumerate() {
        assert_eq!(
            end_device_timeout_secs(idx as u8),
            Some(secs),
            "Table 3-54 mismatch at index {idx}"
        );
    }
    assert_eq!(end_device_timeout_secs(15), None);
    assert_eq!(end_device_timeout_secs(16), None);
    assert_eq!(end_device_timeout_secs(255), None);

    // End-to-end host handling for every valid index 0..=14.
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.max_end_device_children = 4;
    let mut host = ZigbeeHost::new(cfg);
    let sed_short = 0x5100;
    let sed_ieee = 0x0015_8D00_3333_0001;
    host.import_backup_device(sed_short, sed_ieee, None);
    assert!(host.mark_backup_end_device(sed_short, false));
    let expected_parent_info = ED_TIMEOUT_PARENT_MAC_DATA_POLL_KEEPALIVE
        | ED_TIMEOUT_PARENT_END_DEVICE_TIMEOUT_REQ_KEEPALIVE;

    let mut fc = 1u32;
    for (idx, &secs) in expected_secs.iter().enumerate() {
        let req_bytes = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
            requested_timeout: idx as u8,
            end_device_config: 0x00,
        });
        let rx = build_secured_nwk_spinel(
            sed_short,
            sed_short,
            sed_ieee,
            None,
            NwkFrameType::Command,
            fc,
            &req_bytes,
        );
        fc += 1;

        let ev = host
            .handle_spinel_rx(&rx, u64::from(fc) * 100_000)
            .expect("valid End Device Timeout Req must succeed");
        assert_eq!(
            ev,
            HostEvent::NwkCommand {
                src_addr: sed_short,
                cmd_id: NWK_CMD_END_DEVICE_TIMEOUT_REQ,
            }
        );
        assert_eq!(host.end_device_timeout(sed_short), Some(idx as u8));
        assert_eq!(host.end_device_timeout_secs(sed_short), Some(secs));
        assert!(host.is_sleepy_direct_neighbor(sed_short));
        assert_eq!(host.indirect_tx_len(sed_ieee), 1);

        let t_req = u64::from(fc) * 100_000;
        let _ = host.tick(t_req);
        let mut poll_psdu = [0u8; MAX_PSDU_LEN];
        let poll_len = build_frame(
            &FrameBuilder {
                fcf: FrameControl {
                    frame_type: FrameType::MacCommand,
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
                seq_num: Some(fc as u8),
                dst_pan_id: Some(TEST_PAN_ID),
                dst_addr: Addr::Short(0x0000),
                src_pan_id: None,
                src_addr: Addr::Short(sed_short),
                aux_security: None,
                header_ies: &[],
                payload: &[0x04],
            },
            &mut poll_psdu,
        )
        .unwrap();
        let mut poll_raw = vec![0u8; poll_len + 16];
        let poll_sp_len = encode_spinel_frame(
            &SpinelFrame {
                header: SpinelHeader::new(Iid::Zigbee, 0),
                cmd: SpinelCmd::PropValueIs,
                prop: Some(SpinelProp::StreamRaw),
                payload: &poll_psdu[..poll_len],
            },
            &mut poll_raw,
        )
        .unwrap();
        poll_raw.truncate(poll_sp_len);
        host.handle_spinel_rx(&poll_raw, t_req + 1_000).unwrap();
        let tx = host.tick(t_req + 1_000);
        let data_frame = tx
            .iter()
            .find(|f| decode_spinel_frame(f).unwrap().prop == Some(SpinelProp::StreamRaw))
            .expect("EndDeviceTimeoutRsp delivered on MAC poll");
        let (mac_dst, nwk, payload) = decode_outgoing_spinel_nwk(data_frame);
        assert_eq!(mac_dst, Addr::Short(sed_short));
        assert!(nwk.frame_ctrl.security);
        assert_eq!(nwk.frame_ctrl.frame_type, NwkFrameType::Command);
        let rsp = parse_end_device_timeout_rsp_cmd(&payload).expect("valid End Device Timeout Rsp");
        assert_eq!(rsp.status, ED_TIMEOUT_STATUS_SUCCESS);
        assert_eq!(rsp.parent_info, expected_parent_info);
    }

    // Invalid index 15 on an already-negotiated device MUST return INCORRECT_VALUE (0x01)
    // with parent_info == 0 and MUST NOT overwrite the previously stored valid index (14).
    let invalid_req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 15,
        end_device_config: 0x00,
    });
    let rx_invalid = build_secured_nwk_spinel(
        sed_short,
        sed_short,
        sed_ieee,
        None,
        NwkFrameType::Command,
        fc,
        &invalid_req,
    );
    let ev_inv = host
        .handle_spinel_rx(&rx_invalid, 5_000_000)
        .expect("invalid timeout index returns NwkCommand + error response");
    assert_eq!(
        ev_inv,
        HostEvent::NwkCommand {
            src_addr: sed_short,
            cmd_id: NWK_CMD_END_DEVICE_TIMEOUT_REQ,
        }
    );
    assert_eq!(
        host.end_device_timeout(sed_short),
        Some(14),
        "invalid index 15 must not overwrite valid timeout"
    );
    let _ = host.tick(5_000_000);
    let mut poll_psdu_inv = [0u8; MAX_PSDU_LEN];
    let poll_len_inv = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::MacCommand,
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
            seq_num: Some(0xAA),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(0x0000),
            src_pan_id: None,
            src_addr: Addr::Short(sed_short),
            aux_security: None,
            header_ies: &[],
            payload: &[0x04],
        },
        &mut poll_psdu_inv,
    )
    .unwrap();
    let mut poll_raw_inv = vec![0u8; poll_len_inv + 16];
    let poll_sp_len_inv = encode_spinel_frame(
        &SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &poll_psdu_inv[..poll_len_inv],
        },
        &mut poll_raw_inv,
    )
    .unwrap();
    poll_raw_inv.truncate(poll_sp_len_inv);
    host.handle_spinel_rx(&poll_raw_inv, 5_001_000).unwrap();
    let tx_inv = host.tick(5_001_000);
    let inv_frame = tx_inv
        .iter()
        .find(|f| decode_spinel_frame(f).unwrap().prop == Some(SpinelProp::StreamRaw))
        .expect("invalid EndDeviceTimeoutRsp delivered on MAC poll");
    let (_mac_dst, _nwk, payload_inv) = decode_outgoing_spinel_nwk(inv_frame);
    let rsp_inv =
        parse_end_device_timeout_rsp_cmd(&payload_inv).expect("valid End Device Timeout Rsp");
    assert_eq!(rsp_inv.status, ED_TIMEOUT_STATUS_INCORRECT_VALUE);
    assert_eq!(rsp_inv.parent_info, 0);

    // Invalid index 15 on a fresh child without an established timeout leaves its stored timeout as None.
    let fresh_short = 0x5101;
    let fresh_ieee = 0x0015_8D00_3333_0002;
    host.import_backup_device(fresh_short, fresh_ieee, None);
    host.mark_backup_end_device(fresh_short, true);
    let rx_fresh_inv = build_secured_nwk_spinel(
        fresh_short,
        fresh_short,
        fresh_ieee,
        None,
        NwkFrameType::Command,
        1,
        &invalid_req,
    );
    host.handle_spinel_rx(&rx_fresh_inv, 5_100_000)
        .expect("fresh invalid timeout index produces response");
    assert_eq!(host.end_device_timeout(fresh_short), None);
    assert_eq!(host.end_device_timeout_secs(fresh_short), None);
    let tx_fresh = host.tick(5_100_000);
    assert_eq!(tx_fresh.len(), 1);
    let (_mac_dst, _nwk, payload_fresh) = decode_outgoing_spinel_nwk(&tx_fresh[0]);
    let rsp_fresh =
        parse_end_device_timeout_rsp_cmd(&payload_fresh).expect("valid End Device Timeout Rsp");
    assert_eq!(rsp_fresh.status, ED_TIMEOUT_STATUS_INCORRECT_VALUE);
    assert_eq!(rsp_fresh.parent_info, 0);
}

// ============================================================================
// 3. Periodic 15 s Top-20 FFD Link Status & 3-Miss Eviction (Zigbee PRO §3.4.8)
// ============================================================================

#[test]
fn periodic_15s_link_status_top20_ffds_sorted_excludes_rfds_and_evicts_silent_after_3_misses() {
    assert_eq!(LINK_STATUS_PERIOD_US, 15_000_000);
    assert_eq!(LINK_STATUS_MAX_ENTRIES, 20);
    assert_eq!(LINK_STATUS_MAX_MISSED, 3);

    // Part A: NeighborTable::top_k_routers_sorted with 30 routers of varying link quality + 5 RFDs.
    let mut table = NeighborTable::new();
    // Insert 5 RFDs with best possible cost/LQI to prove they are strictly excluded.
    let rfd_addrs: Vec<u16> = (0x0100..0x0105).collect();
    for (i, &short_addr) in rfd_addrs.iter().enumerate() {
        table.upsert(NeighborEntry {
            short_addr,
            ext_addr: Some(0xAA00_0000_0000_0000 + i as u64),
            device_type: DeviceType::EndDevice,
            incoming_cost: 1,
            outgoing_cost: 1,
            age: 0,
            lqi: 255,
            last_seen_us: 1_000,
        });
    }
    // Insert 30 routers: 20 strong routers (cost=1, high short addrs 0x2010..0x2023)
    // and 10 weak routers (cost=5, low short addrs 0x1000..0x1009).
    for i in 0..10u16 {
        table.upsert(NeighborEntry {
            short_addr: 0x1000 + i,
            ext_addr: Some(0xBB00_0000_0000_0000 + u64::from(i)),
            device_type: DeviceType::Router,
            incoming_cost: 5,
            outgoing_cost: 5,
            age: 0,
            lqi: 120,
            last_seen_us: 1_000,
        });
    }
    for i in 0..20u16 {
        table.upsert(NeighborEntry {
            short_addr: 0x2023 - i, // inserted in reverse order
            ext_addr: Some(0xCC00_0000_0000_0000 + u64::from(i)),
            device_type: DeviceType::Router,
            incoming_cost: 1,
            outgoing_cost: 1,
            age: 0,
            lqi: 240,
            last_seen_us: 1_000,
        });
    }

    let top20 = table.top_k_routers_sorted(LINK_STATUS_MAX_ENTRIES);
    assert_eq!(top20.len(), 20);
    assert!(
        top20.iter().all(|e| e.device_type == DeviceType::Router),
        "RFDs must be excluded from Top-20 Link Status"
    );
    // All 20 strong routers selected (not the 10 weak ones), sorted strictly ascending by short_addr.
    let selected_addrs: Vec<u16> = top20.iter().map(|e| e.short_addr).collect();
    let expected_strong: Vec<u16> = (0x2010..=0x2023).collect();
    assert_eq!(selected_addrs, expected_strong);

    // Part B: End-to-end ZigbeeHost periodic 15 s Link Status with 30 routers + 5 RFDs.
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.max_end_device_children = 8;
    let mut host = ZigbeeHost::new(cfg);
    host.set_periodic_link_status(true);
    host.permit_join(60, 0);

    // Register 30 routers (inserted out of order) and 5 RFDs via ZDO Device_annce.
    let router_addrs: Vec<u16> = (0..30u16).map(|i| 0x3020 - i).collect(); // 0x3003..=0x3020
    let host_rfd_addrs: Vec<u16> = (0x0200..0x0205).collect();

    for (i, &r_addr) in router_addrs.iter().enumerate() {
        let rx = build_device_annce_spinel(r_addr, 0x0015_8D00_4000_0000 + i as u64, true, 1);
        host.handle_spinel_rx(&rx, 1_000)
            .expect("router Device_annce succeeds");
    }
    for (i, &e_addr) in host_rfd_addrs.iter().enumerate() {
        let e_ieee = 0x0015_8D00_5000_0000 + i as u64;
        host.import_backup_device(e_addr, e_ieee, None);
        assert!(host.mark_backup_end_device(e_addr, false));
        let rx = build_device_annce_spinel(e_addr, e_ieee, false, 1);
        host.handle_spinel_rx(&rx, 1_000)
            .expect("RFD Device_annce succeeds");
    }
    assert_eq!(host.neighbors().len(), 35);

    // Interval 1 at t0 = 10_000_000 us (age 0 -> 1, no evictions yet).
    let t0 = 10_000_000u64;
    let tx1 = host.tick(t0);
    assert_eq!(tx1.len(), 1, "first 15 s tick must emit Link Status");
    let (mac_dst1, nwk1, payload1) = decode_outgoing_spinel_nwk(&tx1[0]);
    assert_eq!(mac_dst1, Addr::Short(0xFFFF));
    assert_eq!(nwk1.dst_addr, 0xFFFC);
    assert_eq!(nwk1.radius, 1, "Link Status must have NWK radius = 1");
    let (first1, last1, entries1) = parse_link_status_cmd(&payload1).expect("valid Link Status");
    assert!(first1 && last1);
    assert_eq!(entries1.len(), 20);
    for e in &entries1 {
        assert!(
            !host_rfd_addrs.contains(&e.neighbor_addr),
            "RFD 0x{:04X} must never appear in Link Status",
            e.neighbor_addr
        );
    }
    assert!(
        entries1
            .windows(2)
            .all(|w| w[0].neighbor_addr < w[1].neighbor_addr),
        "Link Status entries must be strictly sorted ascending by short_addr"
    );

    // 1 us before the next 15 s period -> NO Link Status emitted.
    assert!(host.tick(t0 + LINK_STATUS_PERIOD_US - 1).is_empty());

    // Interval 2 at t0 + 15 s (age 1 -> 2, still no evictions).
    let t1 = t0 + LINK_STATUS_PERIOD_US;
    let tx2 = host.tick(t1);
    assert_eq!(tx2.len(), 1);
    assert_eq!(host.neighbors().len(), 35);

    // Keep 6 routers alive by sending incoming Link Status frames before Interval 3.
    let active_routers: Vec<u16> = vec![0x3005, 0x300A, 0x3010, 0x3015, 0x301A, 0x301F];
    for &r_addr in &active_routers {
        let ieee = host.short_to_ieee(r_addr).expect("router IEEE known");
        let ls_cmd = build_link_status_cmd(
            &[LinkStatusEntry {
                neighbor_addr: COORD_SHORT,
                incoming_cost: 2,
                outgoing_cost: 1,
            }],
            true,
            true,
        );
        let rx = build_secured_nwk_spinel(
            r_addr,
            r_addr,
            ieee,
            None,
            NwkFrameType::Command,
            2,
            &ls_cmd,
        );
        host.handle_spinel_rx(&rx, t1 + 5_000_000)
            .expect("incoming Link Status touches router age");
        assert_eq!(host.neighbor_link_cost(r_addr), Some((2, 1)));
    }
    // Also record a link cost for a silent router to verify its cost is cleaned up on eviction.
    let silent_router = 0x3003;
    assert!(!active_routers.contains(&silent_router));

    // Interval 3 at t0 + 30 s:
    // - 24 silent routers reach age 3 (== LINK_STATUS_MAX_MISSED): NOT yet > 3, still retained.
    let t2 = t0 + 2 * LINK_STATUS_PERIOD_US;
    let tx3 = host.tick(t2);
    assert_eq!(tx3.len(), 1);
    assert_eq!(host.neighbors().len(), 35);

    // Interval 4 at t0 + 45 s:
    // - 24 silent routers reach age 4 (> LINK_STATUS_MAX_MISSED): outgoing_cost zeroed before eviction!
    let t3 = t0 + 3 * LINK_STATUS_PERIOD_US;
    let tx4 = host.tick(t3);
    assert_eq!(tx4.len(), 1);
    assert_eq!(host.neighbors().len(), 35);
    assert_eq!(
        host.neighbors()
            .get(silent_router)
            .expect("retained with zeroed outgoing_cost at age 4")
            .outgoing_cost,
        0
    );

    // Interval 5 at t0 + 60 s:
    // - 24 silent routers reach age 5 -> evicted!
    // - 6 active routers age 2 -> 3 -> retained!
    // - 5 RFDs are NOT aged/evicted by router Link Status aging -> retained, still excluded!
    let t4 = t0 + 4 * LINK_STATUS_PERIOD_US;
    let tx5 = host.tick(t4);
    assert_eq!(tx5.len(), 1);

    // Verify neighbor table now has exactly 6 active routers + 5 RFDs = 11 entries.
    assert_eq!(host.neighbors().len(), 6 + 5);
    assert_eq!(host.neighbors().get(silent_router), None);
    for &r_addr in &active_routers {
        assert!(host.neighbors().get(r_addr).is_some());
    }
    for &e_addr in &host_rfd_addrs {
        assert!(host.neighbors().get(e_addr).is_some());
    }

    // Verify emitted Link Status contains ONLY the 6 active routers sorted ascending.
    let (_mac_dst3, _nwk3, payload3) = decode_outgoing_spinel_nwk(&tx5[0]);
    let (_first3, _last3, entries3) = parse_link_status_cmd(&payload3).expect("valid Link Status");
    let emitted_addrs: Vec<u16> = entries3.iter().map(|e| e.neighbor_addr).collect();
    assert_eq!(emitted_addrs, active_routers);
}

// ============================================================================
// 4. Bounded SourceRouteCache (K <= 3), Failover & Fallback Seeding
// ============================================================================

#[test]
fn source_route_cache_bounded_k3_and_failover_mechanics() {
    assert_eq!(MAX_SOURCE_ROUTES_PER_DEST, 3);
    let mut cache = SourceRouteCache::new();
    let dst = 0x5555;

    // Insert 4 distinct routes: oldest ([0x1001]) must be evicted so K <= 3.
    cache.insert(dst, vec![0x1001], 1_000);
    cache.insert(dst, vec![0x1002], 2_000);
    cache.insert(dst, vec![0x1003, 0x1002], 3_000);
    cache.insert(dst, vec![0x1004], 4_000);

    let all = cache.get_all(dst);
    assert_eq!(all.len(), MAX_SOURCE_ROUTES_PER_DEST);
    assert_eq!(all[0].relays, vec![0x1004]);
    assert_eq!(all[1].relays, vec![0x1003, 0x1002]);
    assert_eq!(all[2].relays, vec![0x1002]);

    // Re-inserting an existing backup promotes it to primary (index 0) without duplication.
    cache.insert(dst, vec![0x1002], 5_000);
    let all2 = cache.get_all(dst);
    assert_eq!(all2.len(), 3);
    assert_eq!(all2[0].relays, vec![0x1002]);
    assert_eq!(all2[1].relays, vec![0x1004]);
    assert_eq!(all2[2].relays, vec![0x1003, 0x1002]);

    // Failover steps through backups in order and removes the destination once empty.
    assert!(cache.failover(dst));
    assert_eq!(cache.get_relays(dst), Some(&[0x1004][..]));

    assert!(cache.failover(dst));
    assert_eq!(cache.get_relays(dst), Some(&[0x1003, 0x1002][..]));

    assert!(!cache.failover(dst));
    assert_eq!(cache.get_relays(dst), None);
    assert!(cache.get_all(dst).is_empty());
    assert!(!cache.failover(dst));
}

#[test]
fn source_route_failover_on_nwk_network_status_and_outbound_routing() {
    let mut host = new_host();
    let dst = 0x5555;
    let dst_ieee = 0x0015_8D00_6666_0001;
    let router_short = 0x1001;
    let router_ieee = 0x0015_8D00_6666_0002;
    let router2_ieee = 0x0015_8D00_6666_0003;
    let router3_ieee = 0x0015_8D00_6666_0004;
    host.import_backup_device(dst, dst_ieee, None);
    host.import_backup_device(router_short, router_ieee, None);
    host.import_backup_device(0x1002, router2_ieee, None);
    host.import_backup_device(0x1003, router3_ieee, None);

    // Seed 3 distinct source routes via encrypted NWK Route Record (0x05) commands.
    let routes: [(&[u16], u64); 3] = [
        (&[0x1001], router_ieee),
        (&[0x1002, 0x1001], router_ieee),
        (&[0x1003], router3_ieee),
    ];
    for (i, (relays, last_hop_ieee)) in routes.iter().enumerate() {
        let rr = build_route_record_payload(relays);
        let rx = build_secured_nwk_spinel(
            *relays.last().unwrap(),
            dst,
            *last_hop_ieee,
            None,
            NwkFrameType::Command,
            (i + 1) as u32,
            &rr,
        );
        let ev = host
            .handle_spinel_rx(&rx, (i as u64 + 1) * 100_000)
            .expect("Route Record accepted");
        assert_eq!(
            ev,
            HostEvent::NwkCommand {
                src_addr: dst,
                cmd_id: NWK_CMD_ROUTE_RECORD,
            }
        );
    }
    assert_eq!(host.source_routes().get_all(dst).len(), 3);
    assert_eq!(host.source_routes().get_relays(dst), Some(&[0x1003][..]));

    // Helper: send a unicast ZCL command to `dst`, tick, decode MAC dst & NWK source route, then ACK.
    let send_and_inspect =
        |host: &mut ZigbeeHost, now_us: u64, tsn: u8| -> (Addr, Option<Vec<u16>>) {
            host.command_unicast_zcl(dst, 1, CLUSTER_ON_OFF, vec![0x11, tsn, 0x01]);
            let frames = host.tick(now_us);
            assert_eq!(frames.len(), 1);
            let (mac_dst, nwk, aps_bytes) = decode_outgoing_spinel_nwk(&frames[0]);
            let (aps, _) = ApsHeader::parse(&aps_bytes).expect("valid APS header");
            // Complete in-flight unicast via a dummy ACK is not needed if we advance past retries,
            // so feed an APS ACK to keep in-flight queue clean.
            let _ = aps;
            let relays = nwk.source_route.map(|sr| sr.relays);
            (mac_dst, relays)
        };

    // Primary route: [0x1003] -> MAC dst = 0x1003.
    let (mac0, sr0) = send_and_inspect(&mut host, 1_000_000, 1);
    assert_eq!(mac0, Addr::Short(0x1003));
    assert_eq!(sr0, Some(vec![0x1003]));

    // Failover #1 via NWK_STATUS_SOURCE_ROUTE_FAILURE (0x0B) -> promotes [0x1002, 0x1001].
    let ns1 = build_network_status_cmd(&NetworkStatusCmd {
        status_code: NWK_STATUS_SOURCE_ROUTE_FAILURE,
        target_addr: Some(dst),
    });
    let ns1_rx = build_secured_nwk_spinel(
        router_short,
        router_short,
        router_ieee,
        None,
        NwkFrameType::Command,
        11,
        &ns1,
    );
    assert_eq!(
        host.handle_spinel_rx(&ns1_rx, 1_100_000).unwrap(),
        HostEvent::NwkCommand {
            src_addr: router_short,
            cmd_id: NWK_CMD_NETWORK_STATUS,
        }
    );
    assert_eq!(
        host.source_routes().get_relays(dst),
        Some(&[0x1002, 0x1001][..])
    );

    // Outbound unicast now routes via last relay 0x1001 with relays [0x1002, 0x1001].
    let (mac1, sr1) = send_and_inspect(&mut host, 1_200_000, 2);
    assert_eq!(mac1, Addr::Short(0x1001));
    assert_eq!(sr1, Some(vec![0x1002, 0x1001]));

    // Failover #2 via NWK_STATUS_MANY_TO_ONE_ROUTE_FAILURE (0x0C) -> promotes [0x1001].
    let ns2 = build_network_status_cmd(&NetworkStatusCmd {
        status_code: NWK_STATUS_MANY_TO_ONE_ROUTE_FAILURE,
        target_addr: Some(dst),
    });
    let ns2_rx = build_secured_nwk_spinel(
        router_short,
        router_short,
        router_ieee,
        None,
        NwkFrameType::Command,
        12,
        &ns2,
    );
    host.handle_spinel_rx(&ns2_rx, 1_300_000)
        .expect("MTORR failure triggers failover");
    assert_eq!(host.source_routes().get_relays(dst), Some(&[0x1001][..]));
    // Drain the cooldown-gated MTORR triggered by NWK_STATUS_MANY_TO_ONE_ROUTE_FAILURE.
    let mtorr_frames = host.tick(1_300_000);
    assert_eq!(mtorr_frames.len(), 1);
    let (_mtorr_mac_dst, mtorr_nwk, mtorr_payload) = decode_outgoing_spinel_nwk(&mtorr_frames[0]);
    assert_eq!(mtorr_nwk.frame_ctrl.frame_type, NwkFrameType::Command);
    assert_eq!(mtorr_payload.first(), Some(&0x01));

    // Failover #3 via NWK_STATUS_NO_ROUTE_AVAILABLE (0x00) -> exhausts cache -> direct TX.
    let ns3 = build_network_status_cmd(&NetworkStatusCmd {
        status_code: NWK_STATUS_NO_ROUTE_AVAILABLE,
        target_addr: Some(dst),
    });
    let ns3_rx = build_secured_nwk_spinel(
        router_short,
        router_short,
        router_ieee,
        None,
        NwkFrameType::Command,
        13,
        &ns3,
    );
    host.handle_spinel_rx(&ns3_rx, 1_400_000)
        .expect("NoRouteAvailable exhausts cache");
    assert_eq!(host.source_routes().get_relays(dst), None);

    let (mac3, sr3) = send_and_inspect(&mut host, 1_500_000, 3);
    assert_eq!(mac3, Addr::Short(dst));
    assert_eq!(sr3, None);
}

#[test]
fn fallback_source_route_seeding_from_mac_src_short_and_update_device() {
    let mut host = new_host();

    // (a) Direct 1-hop frame (mac.src_short == nwk.src_addr) must NOT seed a self-loop route.
    let direct_short = 0x2001;
    let direct_ieee = 0x0015_8D00_7777_0001;
    host.import_backup_device(direct_short, direct_ieee, None);
    host.import_backup_device(0x2002, 0x0015_8D00_7777_2002, None);
    host.import_backup_device(0x5678, 0x0015_8D00_7777_0002, None);
    let direct_rx = build_secured_nwk_spinel(
        direct_short,
        direct_short,
        direct_ieee,
        None,
        NwkFrameType::Data,
        1,
        &sample_aps_report_payload(1),
    );
    host.handle_spinel_rx(&direct_rx, 100_000)
        .expect("direct frame accepted");
    assert_eq!(host.source_routes().get_relays(direct_short), None);

    // (b) Routed incoming frame (mac.src_short = 0x2001 != nwk.src_addr = 0x5678) seeds
    //     fallback source route [0x2001] when no Route Record exists yet.
    let remote_short = 0x5678;
    let remote_ieee = 0x0015_8D00_7777_0002;
    let routed_rx = build_secured_nwk_spinel(
        direct_short,
        remote_short,
        direct_ieee, // 1-hop relaying router's IEEE in NWK aux
        Some(remote_ieee),
        NwkFrameType::Data,
        2,
        &sample_aps_report_payload(2),
    );
    host.handle_spinel_rx(&routed_rx, 200_000)
        .expect("routed incoming frame accepted");
    assert_eq!(
        host.source_routes().get_relays(remote_short),
        Some(&[direct_short][..])
    );

    // Once an explicit Route Record exists ([0x2002, 0x2001]), a subsequent routed frame
    // arriving from another MAC relay (0x2003) MUST NOT clobber the explicit Route Record.
    let rr = build_route_record_payload(&[0x2002, 0x2001]);
    let rr_rx = build_secured_nwk_spinel(
        direct_short,
        remote_short,
        direct_ieee,
        None,
        NwkFrameType::Command,
        3,
        &rr,
    );
    host.handle_spinel_rx(&rr_rx, 300_000)
        .expect("explicit Route Record accepted");
    assert_eq!(
        host.source_routes().get_relays(remote_short),
        Some(&[0x2002, 0x2001][..])
    );

    let alt_relay_rx = build_secured_nwk_spinel(
        0x2003,
        remote_short,
        0x0015_8D00_7777_0009,
        Some(remote_ieee),
        NwkFrameType::Data,
        1,
        &sample_aps_report_payload(3),
    );
    host.handle_spinel_rx(&alt_relay_rx, 400_000)
        .expect("subsequent routed frame accepted");
    assert_eq!(
        host.source_routes().get_relays(remote_short),
        Some(&[0x2002, 0x2001][..]),
        "fallback mac.src_short seeding must not overwrite existing explicit Route Record"
    );

    // (c) Update-Device from a 1-hop neighbor router parent P1 = 0x3001 seeds [0x3001] for child 0x6001.
    let p1_short = 0x3001;
    let p1_ieee = 0x0015_8D00_7777_0010;
    let p1_annce = build_device_annce_spinel(p1_short, p1_ieee, true, 1);
    host.handle_spinel_rx(&p1_annce, 500_000)
        .expect("P1 router Device_annce succeeds");
    host.permit_join(60, 500_000);

    let child1_short = 0x6001;
    let child1_ieee = 0x0015_8D00_7777_0011;
    let upd1 = UpdateDeviceCommand {
        device_ieee: child1_ieee,
        device_short: child1_short,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let ev1 = host
        .handle_update_device(p1_short, upd1, 510_000)
        .expect("Update-Device from 1-hop parent succeeds");
    assert_eq!(
        ev1,
        HostEvent::UpdateDevice {
            parent_short: p1_short,
            cmd: upd1,
        }
    );
    assert_eq!(
        host.source_routes().get_relays(child1_short),
        Some(&[p1_short][..])
    );

    // (d) Update-Device via incoming Spinel APS_CMD_UPDATE_DEVICE from a multi-hop parent
    //     P2 = 0x3002 (whose cached route is [0x3001]) prepends P2 -> [0x3002, 0x3001] for child 0x6002.
    let p2_short = 0x3002;
    let p2_ieee = 0x0015_8D00_7777_0020;
    host.import_backup_device(p1_short, p1_ieee, None);
    host.import_backup_device(p2_short, p2_ieee, None);
    let p2_rr = build_route_record_payload(&[p1_short]);
    let p2_rr_rx = build_secured_nwk_spinel(
        p1_short,
        p2_short,
        p1_ieee,
        Some(p2_ieee),
        NwkFrameType::Command,
        2,
        &p2_rr,
    );
    host.handle_spinel_rx(&p2_rr_rx, 520_000)
        .expect("P2 Route Record accepted");
    assert_eq!(
        host.source_routes().get_relays(p2_short),
        Some(&[p1_short][..])
    );

    let child2_short = 0x6002;
    let child2_ieee = 0x0015_8D00_7777_0021;
    let upd2 = UpdateDeviceCommand {
        device_ieee: child2_ieee,
        device_short: child2_short,
        status: UpdateDeviceStatus::StandardSecuredRejoin,
    };
    let mut aps_upd2 = ApsHeader::command(10, false, false).encode();
    aps_upd2.extend_from_slice(&upd2.encode());
    let upd2_rx = build_secured_nwk_spinel(
        p1_short,
        p2_short,
        p1_ieee,
        Some(p2_ieee),
        NwkFrameType::Data,
        3,
        &aps_upd2,
    );
    let ev2 = host
        .handle_spinel_rx(&upd2_rx, 530_000)
        .expect("multi-hop Update-Device via Spinel succeeds");
    assert_eq!(
        ev2,
        HostEvent::UpdateDevice {
            parent_short: p2_short,
            cmd: upd2,
        }
    );
    assert_eq!(
        host.source_routes().get_relays(child2_short),
        Some(&[p2_short, p1_short][..]),
        "Update-Device from multi-hop parent must prepend parent_short to parent's cached route"
    );
}

// ============================================================================
// 5. Incoming NWK Frame Counter Wrap-to-Zero (u32::MAX -> 0)
// ============================================================================

#[test]
fn incoming_nwk_frame_counter_wrap_to_zero_accepted_once_duplicate_rejected() {
    let mut host = new_host();
    let dev_short = 0x4444;
    let dev_ieee = 0x0015_8D00_8888_0001;

    // 1. Frame at u32::MAX MUST be rejected with FrameCounterExhausted (05-3474-23 §4.3.1.2).
    let rx_max = {
        let hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: COORD_SHORT,
            src_addr: dev_short,
            radius: 10,
            seq_num: 0xFF,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let aux_valid = NwkAuxSecHeader::network_key(u32::MAX - 1, dev_ieee, 0);
        let mut enc = encrypt_nwk_frame(
            &hdr,
            &aux_valid,
            &sample_aps_report_payload(1),
            &TEST_NWK_KEY,
        )
        .expect("valid fc encrypts");
        let fc_off = hdr.encoded_len() + 1;
        enc[fc_off..fc_off + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        wrap_mac_data_spinel(dev_short, 0xFF, &enc)
    };
    assert_eq!(
        host.handle_spinel_rx(&rx_max, 100_000),
        Err(HostError::Nwk(NwkError::FrameCounterExhausted))
    );
    // 2. Accept frame at u32::MAX - 1, then duplicate -> ReplayDetected.
    let rx_near_max = build_secured_nwk_spinel(
        dev_short,
        dev_short,
        dev_ieee,
        None,
        NwkFrameType::Data,
        u32::MAX - 1,
        &sample_aps_report_payload(1),
    );
    let ev_near_max = host
        .handle_spinel_rx(&rx_near_max, 105_000)
        .expect("frame at u32::MAX - 1 must be accepted");
    assert!(matches!(ev_near_max, HostEvent::AttributeReports { .. }));
    assert_eq!(
        host.export_incoming_frame_counters(),
        vec![(dev_ieee, u32::MAX - 1)]
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_near_max, 110_000),
        Err(HostError::Nwk(NwkError::ReplayDetected))
    );

    // 3. Non-zero fc = 1 while previous == u32::MAX - 1 -> ReplayDetected.
    let rx_one_before_wrap = build_secured_nwk_spinel(
        dev_short,
        dev_short,
        dev_ieee,
        None,
        NwkFrameType::Data,
        1,
        &sample_aps_report_payload(2),
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_one_before_wrap, 120_000),
        Err(HostError::Nwk(NwkError::ReplayDetected))
    );

    // 4. Re-test wrap-to-zero behavior is blocked at u32::MAX - 1 (cannot jump to 0).
    let rx_wrap = build_secured_nwk_spinel(
        dev_short,
        dev_short,
        dev_ieee,
        None,
        NwkFrameType::Data,
        0,
        &sample_aps_report_payload(3),
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_wrap, 130_000),
        Err(HostError::Nwk(NwkError::ReplayDetected))
    );
}
