//! Targeted regression tests for Round 27 consolidated audit fixes in `zigbee-host`
//! (`FF1-1`, `FF2-1`, `FF2-3`, `FF3-1`, `FF3-2`, `FF5-1`, `FF11-1`, `FF11-2`, `FF11-3`).

#![forbid(unsafe_code)]

use ieee802154_core::aes_ccm::{ccm_star_encrypt, SecurityLevel};
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    build_zcl_on_off, ApsDeliveryMode, ApsFrameType, DeviceAnnce, OnOffCmd, RequestKeyCommand,
    UpdateDeviceCommand, UpdateDeviceStatus, CLUSTER_COLOR_CONTROL, CLUSTER_ON_OFF, PROFILE_HA,
    ZDO_DEVICE_ANNCE, ZDO_NODE_DESC_REQ, ZDO_NODE_DESC_RSP,
};
use zigbee_host::nwk::{
    build_end_device_timeout_req_cmd, build_route_request_cmd, build_zigbee_nonce,
    decrypt_nwk_frame, EndDeviceTimeoutReqCmd, NwkDiscoverRoute, NwkFrameType, RouteRequestCmd,
    SourceRouteSubframe, NWK_BROADCAST_ROUTERS, NWK_CMD_END_DEVICE_TIMEOUT_RSP,
    NWK_CMD_ROUTE_RECORD, NWK_CMD_ROUTE_REPLY,
};
use zigbee_host::security::ZIGBEE_ALLIANCE_09_KEY;
use zigbee_host::storm_shaper::{ScheduledTx, StormShaper, StormShaperConfig};
use zigbee_host::{
    encrypt_nwk_frame, ApsHeader, HostEvent, NwkAuxSecHeader, NwkFrameControl, NwkHeader,
    ZigbeeHost, ZigbeeHostConfig,
};

const PAN_ID: u16 = 0x1A62;
const CHANNEL: u8 = 15;
const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_1122_3344;
const NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];
const MAC_CMD_ASSOC_REQ: u8 = 0x01;
const MAC_CMD_ASSOC_RSP: u8 = 0x02;
const MAC_CMD_DATA_REQ: u8 = 0x04;

fn make_host() -> ZigbeeHost {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.max_end_device_children = 32;
    let mut host = ZigbeeHost::new(cfg);
    host.set_tclk_rng_seed([0x27; 32]);
    host
}

fn wrap_psdu_spinel(psdu: &[u8]) -> Vec<u8> {
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: psdu,
    };
    let mut out = vec![0u8; psdu.len() + 16];
    let n = encode_spinel_frame(&sp, &mut out).unwrap();
    out.truncate(n);
    out
}

fn build_mac_assoc_req(src_ieee: u64, capability: u8, seq: u8) -> Vec<u8> {
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::MacCommand,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: false,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(seq),
            dst_pan_id: Some(PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: Some(0xFFFF),
            src_addr: Addr::Extended(src_ieee),
            aux_security: None,
            header_ies: &[],
            payload: &[MAC_CMD_ASSOC_REQ, capability],
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_spinel(&psdu[..len])
}

fn build_mac_data_req(src_addr: Addr, seq: u8) -> Vec<u8> {
    let src_addr_mode = match src_addr {
        Addr::Short(_) => AddrMode::Short,
        Addr::Extended(_) => AddrMode::Extended,
        Addr::None => AddrMode::None,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(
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
                src_addr_mode,
            },
            seq_num: Some(seq),
            dst_pan_id: Some(PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr,
            aux_security: None,
            header_ies: &[],
            payload: &[MAC_CMD_DATA_REQ],
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_spinel(&psdu[..len])
}

#[allow(clippy::too_many_arguments)]
fn build_secured_nwk_rx(
    mac_src: Addr,
    nwk_src: u16,
    nwk_dst: u16,
    aux_ieee: u64,
    nwk_src_ieee: Option<u64>,
    frame_type: NwkFrameType,
    nwk_seq: u8,
    nwk_fc: u32,
    radius: u8,
    source_route: Option<SourceRouteSubframe>,
    payload: &[u8],
) -> Vec<u8> {
    let fcf = NwkFrameControl {
        frame_type,
        protocol_version: 2,
        discover_route: NwkDiscoverRoute::Suppress,
        multicast: false,
        security: true,
        source_route: source_route.is_some(),
        dst_ieee: false,
        src_ieee: nwk_src_ieee.is_some(),
        end_device_initiator: false,
    };
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: nwk_dst,
        src_addr: nwk_src,
        radius,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: nwk_src_ieee,
        multicast_ctrl: None,
        source_route,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, aux_ieee, 0);
    let enc = encrypt_nwk_frame(&hdr, &aux, payload, &NWK_KEY).unwrap();
    let src_addr_mode = match mac_src {
        Addr::Short(_) => AddrMode::Short,
        Addr::Extended(_) => AddrMode::Extended,
        Addr::None => AddrMode::None,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(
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
                src_addr_mode,
            },
            seq_num: Some(nwk_seq),
            dst_pan_id: Some(PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr: mac_src,
            aux_security: None,
            header_ies: &[],
            payload: &enc,
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_spinel(&psdu[..len])
}

fn extract_stream_raw_psdus(frames: &[Vec<u8>]) -> Vec<Vec<u8>> {
    frames
        .iter()
        .filter_map(|f| {
            let sp = decode_spinel_frame(f).ok()?;
            (sp.prop == Some(SpinelProp::StreamRaw)).then(|| sp.payload.to_vec())
        })
        .collect()
}

fn seed_source_route_via_route_record(
    host: &mut ZigbeeHost,
    relay_short: u16,
    relay_ieee: u64,
    leaf_short: u16,
    leaf_ieee: u64,
    nwk_fc: u32,
    now_us: u64,
) {
    let mut rr = vec![NWK_CMD_ROUTE_RECORD, 1];
    rr.extend_from_slice(&relay_short.to_le_bytes());
    let rx = build_secured_nwk_rx(
        Addr::Short(relay_short),
        leaf_short,
        COORD_SHORT,
        relay_ieee,
        Some(leaf_ieee),
        NwkFrameType::Command,
        nwk_fc as u8,
        nwk_fc,
        5,
        None,
        &rr,
    );
    host.handle_spinel_rx(&rx, now_us).unwrap();
}

fn seed_direct_neighbor_via_device_annce(
    host: &mut ZigbeeHost,
    short: u16,
    ieee: u64,
    capability: u8,
    nwk_fc: u32,
    now_us: u64,
) {
    let annce = DeviceAnnce {
        tsn: nwk_fc as u8,
        nwk_addr: short,
        ieee_addr: ieee,
        capability,
    };
    let mut aps = ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, nwk_fc as u8, false)
        .encode();
    aps.extend_from_slice(&annce.encode());
    let rx = build_secured_nwk_rx(
        Addr::Short(short),
        short,
        0xFFFD,
        ieee,
        Some(ieee),
        NwkFrameType::Data,
        nwk_fc as u8,
        nwk_fc,
        5,
        None,
        &aps,
    );
    host.handle_spinel_rx(&rx, now_us).unwrap();
}

/// FF1-1: Factory-reset previously-multi-hop verified-TCLK SED re-associating directly to the
/// Coordinator must NOT have its queued `Transport-Key(NWK)` flushed with `FPB = 0` when it
/// polls out `Association Response`.
#[test]
fn ff1_1_factory_reset_multihop_verified_tclk_sed_keeps_transport_key_on_assoc_rsp_poll() {
    let mut host = make_host();
    let relay_short = 0x2001u16;
    let relay_ieee = 0x0015_8D00_2701_0001u64;
    let sed_short = 0x2002u16;
    let sed_ieee = 0x0015_8D00_2701_0002u64;
    let tclk = [0x42u8; 16];

    host.import_backup_device(relay_short, relay_ieee, Some([0x11; 16]));
    host.import_backup_device(sed_short, sed_ieee, Some(tclk));
    seed_source_route_via_route_record(
        &mut host,
        relay_short,
        relay_ieee,
        sed_short,
        sed_ieee,
        1,
        1_000,
    );
    assert_eq!(
        host.source_routes().get_relays(sed_short),
        Some(&[relay_short][..])
    );
    // Previously multi-hop -> NOT a direct sleepy neighbor yet.
    assert!(!host.is_sleepy_direct_neighbor(sed_short));

    host.permit_join(60, 10_000);
    // Direct MAC Association Request with rx_on_when_idle = 0 (capability = 0x80: allocate addr only).
    let assoc_req = build_mac_assoc_req(sed_ieee, 0x80, 1);
    let ev = host.handle_spinel_rx(&assoc_req, 10_000).unwrap();
    let assigned_short = match ev {
        HostEvent::AssociationResponded {
            device_ieee,
            assigned_short,
            status: 0,
        } if device_ieee == sed_ieee => assigned_short,
        other => panic!("expected AssociationResponded, got {other:?}"),
    };
    // Stage Transport-Key(NWK) behind Association Response in indirect_tx_queue (just like NCP does).
    let tk_frame = host
        .build_transport_key_spinel(assigned_short, sed_ieee, 1, &ZIGBEE_ALLIANCE_09_KEY)
        .unwrap();
    host.enqueue_indirect_or_immediate_for_ieee(sed_ieee, assigned_short, tk_frame, 10_000);
    let _ = host.tick(10_000);

    // Poll #1: pops Association Response. Because pending_join_timeouts marks it as direct sleepy,
    // FPB MUST be 1 and Transport-Key(NWK) MUST remain queued for Poll #2.
    let poll1 = build_mac_data_req(Addr::Extended(sed_ieee), 2);
    host.handle_spinel_rx(&poll1, 11_000).unwrap();
    let tx1 = extract_stream_raw_psdus(&host.tick(11_000));
    assert_eq!(tx1.len(), 1, "poll 1 should deliver only Association Response");
    let mac1 = parse_frame(&tx1[0]).unwrap();
    assert_eq!(mac1.payload.first(), Some(&MAC_CMD_ASSOC_RSP));
    assert!(
        mac1.prefix.fcf.frame_pending,
        "Association Response must set FPB=1 when Transport-Key(NWK) is still queued"
    );

    // Poll #2: pops Transport-Key(NWK).
    let poll2 = build_mac_data_req(Addr::Extended(sed_ieee), 3);
    host.handle_spinel_rx(&poll2, 12_000).unwrap();
    let tx2 = extract_stream_raw_psdus(&host.tick(12_000));
    assert_eq!(tx2.len(), 1, "poll 2 must deliver queued Transport-Key(NWK)");
    let mac2 = parse_frame(&tx2[0]).unwrap();
    assert_eq!(mac2.prefix.fcf.frame_type, FrameType::Data);
}

/// FF2-1: Previously multi-hop verified-TCLK sleepy ED re-associating directly to Coordinator
/// must receive both APS ACK and `ZDO Node_Desc_rsp(0x0000)` as direct 1-hop indirect frames
/// (ignoring stale `source_routes[src_addr]` without mutating `source_routes`).
#[test]
fn ff2_1_multihop_verified_tclk_sleepy_ed_direct_reassoc_gets_direct_indirect_node_desc_rsp_and_ack(
) {
    let mut host = make_host();
    let relay_short = 0x2010u16;
    let relay_ieee = 0x0015_8D00_2702_0001u64;
    let sed_short = 0x2011u16;
    let sed_ieee = 0x0015_8D00_2702_0002u64;

    host.import_backup_device(relay_short, relay_ieee, Some([0x11; 16]));
    host.import_backup_device(sed_short, sed_ieee, Some([0x22; 16]));
    seed_source_route_via_route_record(
        &mut host,
        relay_short,
        relay_ieee,
        sed_short,
        sed_ieee,
        1,
        1_000,
    );
    assert_eq!(
        host.source_routes().get_relays(sed_short),
        Some(&[relay_short][..])
    );

    host.permit_join(60, 10_000);
    let assoc_req = build_mac_assoc_req(sed_ieee, 0x80, 1);
    let ev = host.handle_spinel_rx(&assoc_req, 10_000).unwrap();
    let assigned_short = match ev {
        HostEvent::AssociationResponded { assigned_short, .. } => assigned_short,
        other => panic!("expected AssociationResponded, got {other:?}"),
    };
    assert_eq!(assigned_short, sed_short);
    let _ = host.tick(10_000);

    // Poll out Association Response and Transport-Key(NWK).
    host.handle_spinel_rx(&build_mac_data_req(Addr::Extended(sed_ieee), 2), 11_000)
        .unwrap();
    let _ = host.tick(11_000);
    host.handle_spinel_rx(&build_mac_data_req(Addr::Extended(sed_ieee), 3), 12_000)
        .unwrap();
    let _ = host.tick(12_000);

    // Stale source route is still present (unmutated).
    assert_eq!(
        host.source_routes().get_relays(sed_short),
        Some(&[relay_short][..])
    );

    // Direct 1-hop ZDO Node_Desc_req(0x0000) with APS ACK requested.
    let mut aps_bytes =
        ApsHeader::zdo(ApsDeliveryMode::Unicast, ZDO_NODE_DESC_REQ, 0x10, true).encode();
    aps_bytes.extend_from_slice(&[0x01, 0x00, 0x00]); // tsn=1, nwk_addr=0x0000
    let req_rx = build_secured_nwk_rx(
        Addr::Short(sed_short),
        sed_short,
        COORD_SHORT,
        sed_ieee,
        Some(sed_ieee),
        NwkFrameType::Data,
        4,
        10,
        5,
        None,
        &aps_bytes,
    );
    let ev = host.handle_spinel_rx(&req_rx, 13_000).unwrap();
    assert!(matches!(
        ev,
        HostEvent::ZdoRequestReplied {
            src_addr,
            cluster_id: ZDO_NODE_DESC_REQ,
            tsn: 1
        } if src_addr == sed_short
    ));

    // Must NOT have been sent immediately over the air to relay_short; must wait for indirect poll.
    let immediate = extract_stream_raw_psdus(&host.tick(13_000));
    assert!(
        immediate.is_empty(),
        "sleepy direct pending-join Node_Desc_rsp + APS ACK must be queued indirectly, not immediate"
    );
    // Stale source route must remain unmutated.
    assert_eq!(
        host.source_routes().get_relays(sed_short),
        Some(&[relay_short][..])
    );

    // Poll #3 & #4 deliver APS ACK and Node_Desc_rsp(0x0000), both direct 1-hop to sed_short.
    let mut polled_aps_ack = false;
    let mut polled_node_desc_rsp = false;
    for seq in 5..=6u8 {
        host.handle_spinel_rx(
            &build_mac_data_req(Addr::Short(sed_short), seq),
            14_000 + u64::from(seq) * 1_000,
        )
        .unwrap();
        let psdus = extract_stream_raw_psdus(&host.tick(14_000 + u64::from(seq) * 1_000));
        assert_eq!(psdus.len(), 1);
        let mac = parse_frame(&psdus[0]).unwrap();
        assert_eq!(
            mac.prefix.dst_addr,
            Addr::Short(sed_short),
            "frame must be direct 1-hop to sed_short, not relay_short"
        );
        let dec = decrypt_nwk_frame(mac.payload, &NWK_KEY, None).unwrap();
        assert!(
            dec.header.source_route.is_none(),
            "direct 1-hop reply must NOT carry stale source route"
        );
        let (aps, _) = ApsHeader::parse(&dec.payload).unwrap();
        if aps.frame_type == ApsFrameType::Ack {
            polled_aps_ack = true;
        } else if aps.cluster_id == Some(ZDO_NODE_DESC_RSP) {
            polled_node_desc_rsp = true;
        }
    }
    assert!(polled_aps_ack, "expected indirect direct-hop APS ACK");
    assert!(
        polled_node_desc_rsp,
        "expected indirect direct-hop Node_Desc_rsp"
    );
}

/// FF2-3: APS `Request-Key` without `nwk.src_ieee` or `aps_aux.source_ieee` during a non-TCLK
/// short-address collision must resolve to the active `pending_join_timeouts` joiner IEEE, not
/// the shadowed non-TCLK holder in `short_to_ieee`.
#[test]
fn ff2_3_aps_request_key_without_src_ieee_uses_pending_join_during_non_tclk_short_collision() {
    let mut host = make_host();
    let router_short = 0x2020u16;
    let router_ieee = 0x0015_8D00_2703_0001u64;
    let colliding_short = 0x2021u16;
    let old_holder_ieee = 0x0015_8D00_2703_0002u64;
    let new_joiner_ieee = 0x0015_8D00_2703_0003u64;

    // Router + pre-existing non-TCLK device holding colliding_short.
    host.import_backup_device(router_short, router_ieee, Some([0x33; 16]));
    host.import_backup_device(colliding_short, old_holder_ieee, None);

    host.permit_join(60, 10_000);
    // Router reports new_joiner_ieee joining at colliding_short via Update-Device.
    let upd = UpdateDeviceCommand {
        device_ieee: new_joiner_ieee,
        device_short: colliding_short,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    host.handle_update_device(router_short, upd, 10_000).unwrap();
    let _ = host.tick(10_000);

    // Joiner sends APS-secured Request-Key(TCLK) with BOTH nwk.src_ieee = None AND compact APS aux
    // (extended_nonce = false -> aps_aux_source_ieee = None), relayed by router.
    let req_key = RequestKeyCommand {
        key_type: 0x04,
        partner_ieee: None,
    };
    let aps_hdr = ApsHeader::command(2, true, false).encode();
    let sec_ctrl: u8 = 0x00; // DataKey (0) << 3, extended_nonce = 0, sec_level = 0
    let aps_fc: u32 = 1;
    let mut aps_aux = Vec::with_capacity(5);
    aps_aux.push(sec_ctrl);
    aps_aux.extend_from_slice(&aps_fc.to_le_bytes());
    let mut aad = Vec::with_capacity(aps_hdr.len() + aps_aux.len());
    aad.extend_from_slice(&aps_hdr);
    aad.extend_from_slice(&aps_aux);
    let mut aps_req = aad.clone();
    aad[aps_hdr.len()] = sec_ctrl | 0x05;
    let nonce = build_zigbee_nonce(new_joiner_ieee, aps_fc, sec_ctrl | 0x05);
    let mut payload_ct = req_key.encode();
    let mut mic = [0u8; 4];
    ccm_star_encrypt(
        &ZIGBEE_ALLIANCE_09_KEY,
        &nonce,
        &aad,
        &mut payload_ct,
        SecurityLevel::EncMic32,
        &mut mic,
    )
    .unwrap();
    aps_req.extend_from_slice(&payload_ct);
    aps_req.extend_from_slice(&mic);
    let req_rx = build_secured_nwk_rx(
        Addr::Short(router_short),
        colliding_short,
        COORD_SHORT,
        router_ieee,
        None, // no nwk.src_ieee!
        NwkFrameType::Data,
        2,
        11,
        5,
        None,
        &aps_req,
    );
    let ev = host.handle_spinel_rx(&req_rx, 11_000).unwrap();
    assert!(
        matches!(
            ev,
            HostEvent::TclkRequested { device_ieee, .. } if device_ieee == new_joiner_ieee
        ),
        "Request-Key without nwk.src_ieee or aps_aux.source_ieee must resolve to pending joiner {new_joiner_ieee:#018X}, got {ev:?}"
    );
    let psdus = extract_stream_raw_psdus(&host.tick(11_000));
    assert!(!psdus.is_empty(), "expected Transport-Key(TCLK) response");
}

/// FF3-1: Fallback source-route seeding requires `short_to_ieee[mac_src] == auth_src_ieee`
/// AND `(is_permit_join_open || short_to_ieee.contains_key(&src_addr))`.
#[test]
fn ff3_1_fallback_source_route_requires_bound_mac_src_and_known_src_when_pj_closed() {
    let mut host = make_host();
    let relay_short = 0x2030u16;
    let relay_ieee = 0x0015_8D00_2704_0001u64;
    let unknown_remote = 0x3031u16;
    let unknown_remote_ieee = 0x0015_8D00_2704_0002u64;
    let known_remote = 0x3032u16;
    let known_remote_ieee = 0x0015_8D00_2704_0003u64;

    host.import_backup_device(known_remote, known_remote_ieee, None);

    let mut zdo = ApsHeader::zdo(ApsDeliveryMode::Unicast, ZDO_NODE_DESC_REQ, 1, false).encode();
    zdo.extend_from_slice(&[1, 0x00, 0x00]);

    // 1. Unbound mac_src relaying for known_remote with PJ closed -> MUST NOT seed.
    let rx1 = build_secured_nwk_rx(
        Addr::Short(relay_short),
        known_remote,
        COORD_SHORT,
        relay_ieee,
        Some(known_remote_ieee),
        NwkFrameType::Data,
        1,
        1,
        5,
        None,
        &zdo,
    );
    host.handle_spinel_rx(&rx1, 1_000).unwrap();
    assert_eq!(host.source_routes().get_relays(known_remote), None);

    // 2. Bind relay_short -> relay_ieee, but relay for unknown_remote with PJ closed -> MUST NOT seed.
    host.import_backup_device(relay_short, relay_ieee, None);
    let rx2 = build_secured_nwk_rx(
        Addr::Short(relay_short),
        unknown_remote,
        COORD_SHORT,
        relay_ieee,
        Some(unknown_remote_ieee),
        NwkFrameType::Data,
        2,
        2,
        5,
        None,
        &zdo,
    );
    host.handle_spinel_rx(&rx2, 2_000).unwrap();
    assert_eq!(host.source_routes().get_relays(unknown_remote), None);

    // 3. Bound relay_short relaying for known_remote with PJ closed -> DOES seed.
    let rx3 = build_secured_nwk_rx(
        Addr::Short(relay_short),
        known_remote,
        COORD_SHORT,
        relay_ieee,
        Some(known_remote_ieee),
        NwkFrameType::Data,
        3,
        3,
        5,
        None,
        &zdo,
    );
    host.handle_spinel_rx(&rx3, 3_000).unwrap();
    assert_eq!(
        host.source_routes().get_relays(known_remote),
        Some(&[relay_short][..])
    );

    // 4. With PJ open, bound relay_short relaying for unknown_remote -> DOES seed.
    host.permit_join(60, 4_000);
    let rx4 = build_secured_nwk_rx(
        Addr::Short(relay_short),
        unknown_remote,
        COORD_SHORT,
        relay_ieee,
        Some(unknown_remote_ieee),
        NwkFrameType::Data,
        4,
        4,
        5,
        None,
        &zdo,
    );
    host.handle_spinel_rx(&rx4, 4_000).unwrap();
    assert_eq!(
        host.source_routes().get_relays(unknown_remote),
        Some(&[relay_short][..])
    );
}

/// FF3-2: Mismatched `mac_src` (`short_to_ieee[mac_src] != auth_src_ieee`) must NOT touch
/// 1-hop neighbor activity/LQI or evict a direct child via `handle_direct_child_roamed`.
#[test]
fn ff3_2_mismatched_mac_src_does_not_touch_neighbor_lqi_or_evict_direct_child() {
    let mut host = make_host();
    let router_short = 0x2040u16;
    let router_ieee = 0x0015_8D00_2705_0001u64;
    let child_short = 0x2041u16;
    let child_ieee = 0x0015_8D00_2705_0002u64;
    let attacker_ieee = 0x0015_8D00_2705_0003u64;

    host.import_backup_device(router_short, router_ieee, None);
    seed_direct_neighbor_via_device_annce(&mut host, router_short, router_ieee, 0x0E, 1, 1_000);
    host.import_backup_device(child_short, child_ieee, None);
    host.mark_backup_end_device(child_short, false);
    seed_direct_neighbor_via_device_annce(&mut host, child_short, child_ieee, 0x00, 1, 1_000);
    let _ = host.tick(1_000);

    let mut zdo = ApsHeader::zdo(ApsDeliveryMode::Unicast, ZDO_NODE_DESC_REQ, 1, false).encode();
    zdo.extend_from_slice(&[1, 0x00, 0x00]);

    // Case A: attacker spoofs mac_src == nwk_src == router_short with aux_ieee = attacker_ieee.
    let spoof_lqi = build_secured_nwk_rx(
        Addr::Short(router_short),
        router_short,
        COORD_SHORT,
        attacker_ieee,
        None,
        NwkFrameType::Data,
        1,
        10,
        5,
        None,
        &zdo,
    );
    host.handle_spinel_rx(&spoof_lqi, 50_000).unwrap();
    assert_eq!(
        host.neighbors().get(router_short).unwrap().last_seen_us,
        1_000,
        "mismatched mac_src must NOT touch neighbor activity"
    );

    // Case B: attacker spoofs mac_src = router_short, nwk_src = child_short with aux_ieee = attacker_ieee.
    let spoof_roam = build_secured_nwk_rx(
        Addr::Short(router_short),
        child_short,
        COORD_SHORT,
        attacker_ieee,
        None,
        NwkFrameType::Data,
        2,
        11,
        5,
        None,
        &zdo,
    );
    host.handle_spinel_rx(&spoof_roam, 60_000).unwrap();
    assert!(
        host.neighbors().get(child_short).is_some(),
        "mismatched mac_src must NOT evict direct EndDevice child"
    );
    assert!(
        host.is_sleepy_direct_neighbor(child_short),
        "direct EndDevice child membership must be preserved"
    );
}

/// FF5-1: ZCL Global (non-cluster-specific) `ColorControl` frames must NOT block `OnOff`
/// cancellation in `cancel_actuator_unicasts_multi_in`, whereas cluster-specific `ColorControl`
/// frames still must block it.
#[test]
fn ff5_1_zcl_global_color_control_does_not_block_on_off_cancellation() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let group_id = 0x1001u16;
    let dev = 0x2050u16;
    shaper.register_group(group_id, [dev]);

    // 1. Enqueue OnOff(On) unicast, followed by ZCL Global ReadAttributes (fcf=0x00) on ColorControl.
    assert!(shaper.enqueue_unicast(
        dev,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        build_zcl_on_off(1, OnOffCmd::On).to_vec(),
    ));
    let global_read_color = vec![0x00, 0x02, 0x00, 0x07, 0x00]; // FCF=0x00 (Global), TSN=2, ReadAttr(0x0007)
    assert!(shaper.enqueue_unicast(
        dev,
        1,
        1,
        CLUSTER_COLOR_CONTROL,
        PROFILE_HA,
        global_read_color.clone(),
    ));

    // Enqueue groupcast Off -> should cancel the OnOff(On) unicast despite the Global ColorControl frame.
    shaper.enqueue_light_on_off(dev, false, 1_000);
    let mut scheduled = Vec::new();
    for step in 0..10u64 {
        scheduled.extend(shaper.tick(1_000 + step * 500_000));
    }
    let has_stale_on = scheduled.iter().any(|tx| match tx {
        ScheduledTx::Unicast(u) => {
            u.cluster_id == CLUSTER_ON_OFF && u.payload.get(2) == Some(&0x01)
        }
        _ => false,
    });
    assert!(
        !has_stale_on,
        "ZCL Global ColorControl frame must NOT block OnOff cancellation"
    );
    let has_global_read = scheduled.iter().any(|tx| match tx {
        ScheduledTx::Unicast(u) => u.cluster_id == CLUSTER_COLOR_CONTROL && u.payload == global_read_color,
        _ => false,
    });
    assert!(has_global_read, "Global ReadAttributes frame must still be delivered");

    // 2. Contrast: cluster-specific ColorControl (fcf=0x01) MUST still block OnOff cancellation.
    let mut shaper2 = StormShaper::new(StormShaperConfig::default());
    shaper2.register_group(group_id, [dev]);
    assert!(shaper2.enqueue_unicast(
        dev,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        build_zcl_on_off(1, OnOffCmd::On).to_vec(),
    ));
    let cs_color = vec![0x01, 0x02, 0x0A, 0x90, 0x01, 0x00, 0x00]; // FCF=0x01 (cluster-specific)
    assert!(shaper2.enqueue_unicast(dev, 1, 1, CLUSTER_COLOR_CONTROL, PROFILE_HA, cs_color));
    shaper2.enqueue_light_on_off(dev, false, 1_000);
    let mut scheduled2 = Vec::new();
    for step in 0..10u64 {
        scheduled2.extend(shaper2.tick(1_000 + step * 500_000));
    }
    let preserved_on = scheduled2.iter().any(|tx| match tx {
        ScheduledTx::Unicast(u) => {
            u.cluster_id == CLUSTER_ON_OFF && u.payload.get(2) == Some(&0x01)
        }
        _ => false,
    });
    assert!(
        preserved_on,
        "cluster-specific ColorControl frame must still block OnOff cancellation"
    );
}

/// FF11-1: NWK `Route Request` -> `Route Reply` is capped at 16/s globally and respects
/// `MAX_IMMEDIATE_TX - 8` headroom for awake targets.
#[test]
fn ff11_1_route_reply_throttled_by_rate_limit_and_immediate_tx_headroom() {
    let mut host = make_host();
    let router_short = 0x2060u16;
    let router_ieee = 0x0015_8D00_2706_0001u64;
    host.import_backup_device(router_short, router_ieee, None);
    seed_direct_neighbor_via_device_annce(&mut host, router_short, router_ieee, 0x0E, 1, 1_000);
    let _ = host.tick(1_000);

    let mut reply_count = 0usize;
    for i in 0..24u8 {
        let req = RouteRequestCmd {
            options: 0,
            route_req_id: i.wrapping_add(1),
            dst_addr: COORD_SHORT,
            path_cost: 1,
            dst_ieee: None,
        };
        let cmd_bytes = build_route_request_cmd(&req);
        let rx = build_secured_nwk_rx(
            Addr::Short(router_short),
            router_short,
            NWK_BROADCAST_ROUTERS,
            router_ieee,
            Some(router_ieee),
            NwkFrameType::Command,
            i.wrapping_add(2),
            u32::from(i) + 2,
            5,
            None,
            &cmd_bytes,
        );
        host.handle_spinel_rx(&rx, 10_000 + u64::from(i) * 1_000)
            .unwrap();
        for psdu in extract_stream_raw_psdus(&host.tick(10_000 + u64::from(i) * 1_000)) {
            let mac = parse_frame(&psdu).unwrap();
            let dec = decrypt_nwk_frame(mac.payload, &NWK_KEY, None).unwrap();
            if dec.header.frame_ctrl.frame_type == NwkFrameType::Command
                && dec.payload.first() == Some(&NWK_CMD_ROUTE_REPLY)
            {
                reply_count += 1;
            }
        }
    }
    assert_eq!(
        reply_count, 16,
        "Route Reply must be capped at ROUTE_REPLY_MAX_PER_SEC = 16 per 1 s window"
    );

    // After 1 s window rolls over, replies resume.
    let req = RouteRequestCmd {
        options: 0,
        route_req_id: 99,
        dst_addr: COORD_SHORT,
        path_cost: 1,
        dst_ieee: None,
    };
    let rx_after = build_secured_nwk_rx(
        Addr::Short(router_short),
        router_short,
        NWK_BROADCAST_ROUTERS,
        router_ieee,
        Some(router_ieee),
        NwkFrameType::Command,
        99,
        100,
        5,
        None,
        &build_route_request_cmd(&req),
    );
    host.handle_spinel_rx(&rx_after, 2_000_000).unwrap();
    let psdus_after = extract_stream_raw_psdus(&host.tick(2_000_000));
    assert!(
        psdus_after.iter().any(|psdu| {
            let mac = parse_frame(psdu).unwrap();
            let dec = decrypt_nwk_frame(mac.payload, &NWK_KEY, None).unwrap();
            dec.header.frame_ctrl.frame_type == NwkFrameType::Command
                && dec.payload.first() == Some(&NWK_CMD_ROUTE_REPLY)
        }),
        "Route Reply should resume after 1 s window rolls over"
    );
}

/// FF11-2: Unicast NWK forwarding drops frames when `immediate_tx.len() >= MAX_IMMEDIATE_TX - 8`
/// for awake next-hops instead of evicting critical immediate TX frames.
#[test]
fn ff11_2_unicast_nwk_forwarding_drops_when_immediate_tx_near_full() {
    let mut host = make_host();
    let src_short = 0x2070u16;
    let src_ieee = 0x0015_8D00_2707_0001u64;
    let dst_short = 0x2071u16;
    let dst_ieee = 0x0015_8D00_2707_0002u64;

    host.import_backup_device(src_short, src_ieee, None);
    host.import_backup_device(dst_short, dst_ieee, None);
    seed_direct_neighbor_via_device_annce(&mut host, dst_short, dst_ieee, 0x0E, 1, 1_000);
    let _ = host.tick(200_000);

    // Fill immediate_tx to MAX_IMMEDIATE_TX - 8 (64 - 8 = 56) using ZDO Node_Desc_req replies
    // across two 1 s ZDO rate-limit windows (32 + 24 = 56) without draining immediate_tx.
    for i in 0..56u8 {
        let ts = if i < 32 { 300_000 } else { 1_400_000 };
        let mut zdo =
            ApsHeader::zdo(ApsDeliveryMode::Unicast, ZDO_NODE_DESC_REQ, i.wrapping_add(1), false)
                .encode();
        zdo.extend_from_slice(&[i.wrapping_add(1), 0x00, 0x00]);
        let rx = build_secured_nwk_rx(
            Addr::Short(src_short),
            src_short,
            COORD_SHORT,
            src_ieee,
            Some(src_ieee),
            NwkFrameType::Data,
            i.wrapping_add(1),
            u32::from(i) + 1,
            5,
            None,
            &zdo,
        );
        host.handle_spinel_rx(&rx, ts).unwrap();
    }

    // Now send a unicast NWK frame addressed to dst_short to be forwarded.
    let fwd_payload = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 0x55, false).encode();
    let fwd_rx = build_secured_nwk_rx(
        Addr::Short(src_short),
        src_short,
        dst_short,
        src_ieee,
        Some(src_ieee),
        NwkFrameType::Data,
        80,
        80,
        5,
        None,
        &fwd_payload,
    );
    let ev = host.handle_spinel_rx(&fwd_rx, 1_400_000).unwrap();
    assert_eq!(ev, HostEvent::IgnoredMacFrame(FrameType::Data));

    let psdus = extract_stream_raw_psdus(&host.tick(1_400_000));
    assert_eq!(psdus.len(), 56, "forwarded frame must be dropped without pushing or evicting");
    for psdu in &psdus {
        let mac = parse_frame(psdu).unwrap();
        assert_ne!(
            mac.prefix.dst_addr,
            Addr::Short(dst_short),
            "forwarded frame to dst_short must not be emitted when immediate_tx is at headroom cap"
        );
    }
}

/// FF11-3: Non-child `NWK End_Device_Timeout_Req` with `requested_timeout > 14` must be silently
/// dropped, and awake child replies must respect `MAX_IMMEDIATE_TX - 8` headroom.
#[test]
fn ff11_3_non_child_end_device_timeout_req_dropped_even_when_timeout_gt_14_and_headroom_guarded() {
    let mut host = make_host();
    let non_child_short = 0x2080u16;
    let non_child_ieee = 0x0015_8D00_2708_0001u64;
    host.import_backup_device(non_child_short, non_child_ieee, None);

    let bad_req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 15, // > 14
        end_device_config: 0,
    });
    let rx = build_secured_nwk_rx(
        Addr::Short(non_child_short),
        non_child_short,
        COORD_SHORT,
        non_child_ieee,
        Some(non_child_ieee),
        NwkFrameType::Command,
        1,
        1,
        1,
        None,
        &bad_req,
    );
    host.handle_spinel_rx(&rx, 10_000).unwrap();
    let psdus = extract_stream_raw_psdus(&host.tick(10_000));
    assert!(
        psdus.is_empty(),
        "non-child End_Device_Timeout_Req with requested_timeout > 14 must be silently dropped"
    );

    // Established awake child when immediate_tx is at MAX_IMMEDIATE_TX - 8 -> reply suppressed.
    let child_short = 0x2081u16;
    let child_ieee = 0x0015_8D00_2708_0002u64;
    host.import_backup_device(child_short, child_ieee, None);
    host.mark_backup_end_device(child_short, true);

    for i in 0..56u8 {
        let ts = if i < 32 { 20_000 } else { 1_200_000 };
        let mut zdo =
            ApsHeader::zdo(ApsDeliveryMode::Unicast, ZDO_NODE_DESC_REQ, i.wrapping_add(1), false)
                .encode();
        zdo.extend_from_slice(&[i.wrapping_add(1), 0x00, 0x00]);
        let fill_rx = build_secured_nwk_rx(
            Addr::Short(non_child_short),
            non_child_short,
            COORD_SHORT,
            non_child_ieee,
            Some(non_child_ieee),
            NwkFrameType::Data,
            i.wrapping_add(2),
            u32::from(i) + 2,
            5,
            None,
            &zdo,
        );
        host.handle_spinel_rx(&fill_rx, ts).unwrap();
    }

    let ok_req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 8,
        end_device_config: 0,
    });
    let child_rx = build_secured_nwk_rx(
        Addr::Short(child_short),
        child_short,
        COORD_SHORT,
        child_ieee,
        Some(child_ieee),
        NwkFrameType::Command,
        1,
        1,
        1,
        None,
        &ok_req,
    );
    host.handle_spinel_rx(&child_rx, 1_200_000).unwrap();
    let psdus2 = extract_stream_raw_psdus(&host.tick(1_200_000));
    assert_eq!(psdus2.len(), 56);
    assert!(
        !psdus2.iter().any(|psdu| {
            let mac = parse_frame(psdu).unwrap();
            let dec = decrypt_nwk_frame(mac.payload, &NWK_KEY, None).unwrap();
            dec.header.frame_ctrl.frame_type == NwkFrameType::Command
                && dec.payload.first() == Some(&NWK_CMD_END_DEVICE_TIMEOUT_RSP)
        }),
        "awake End_Device_Timeout_Rsp must be suppressed when immediate_tx is at headroom cap"
    );
}
