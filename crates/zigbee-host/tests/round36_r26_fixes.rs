//! Targeted regression tests for Round 26 consolidated audit fixes in `zigbee-host`
//! (`EE5-1`, `EE5-2`, `EE11-1`, `EE11-2`, `EE11-3`, `EE11-4`).

#![forbid(unsafe_code)]

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    build_zcl_on_off, OnOffCmd, CLUSTER_COLOR_CONTROL, CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF,
    PROFILE_HA, ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
};
use zigbee_host::nwk::{
    build_link_status_cmd, build_route_reply_cmd, decrypt_nwk_frame, LinkStatusEntry,
    NwkDiscoverRoute, NwkFrameType, RouteReplyCmd, SourceRouteSubframe, NWK_BROADCAST_ALL,
    NWK_BROADCAST_ROUTERS, NWK_CMD_NETWORK_STATUS, NWK_CMD_ROUTE_RECORD,
};
use zigbee_host::storm_shaper::{CoalescedZclCmd, ScheduledTx, StormShaper, StormShaperConfig};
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

fn make_host() -> ZigbeeHost {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.max_end_device_children = 32;
    let mut host = ZigbeeHost::new(cfg);
    host.set_tclk_rng_seed([0x26; 32]);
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

fn decode_tx_nwk(spinel_raw: &[u8]) -> Option<(Addr, NwkHeader, Vec<u8>)> {
    let sp = decode_spinel_frame(spinel_raw).ok()?;
    if sp.prop != Some(SpinelProp::StreamRaw) {
        return None;
    }
    let mac = parse_frame(sp.payload).ok()?;
    let dec = decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE)).ok()?;
    Some((mac.prefix.dst_addr, dec.header, dec.payload))
}

#[test]
fn ee5_1_onoff_not_reordered_after_level_or_color_control() {
    let mut cfg = StormShaperConfig::default();
    cfg.unicast_pacing_us = 10_000;
    cfg.aps_ack_timeout_us = 500_000;
    let mut shaper = StormShaper::new(cfg);

    let short = 0x2201u16;
    // Queue OnOff::On (DDR=1) followed by LevelControl::MoveToLevel (0x00, DDR=1, coalesceable).
    let mut on_zcl = build_zcl_on_off(1, OnOffCmd::On);
    on_zcl[0] |= 0x10;
    let lvl_zcl = vec![0x11, 2, 0x00, 128, 10, 0]; // MoveToLevel (cmd 0x00, DDR=1)
    assert!(shaper.enqueue_unicast(short, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, on_zcl));
    assert!(shaper.enqueue_unicast(short, 1, 1, CLUSTER_LEVEL_CONTROL, PROFILE_HA, lvl_zcl));

    // A second OnOff::On (DDR=1) must NOT cancel and reorder the earlier OnOff::On behind MoveToLevel!
    let mut on_zcl2 = build_zcl_on_off(3, OnOffCmd::On);
    on_zcl2[0] |= 0x10;
    assert!(shaper.enqueue_unicast(short, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, on_zcl2));

    let mut emitted = Vec::new();
    let mut t = 1_000u64;
    for _ in 0..20 {
        let mut out = Vec::new();
        shaper.tick_into(t, &mut out);
        for tx in out {
            if let ScheduledTx::Unicast(u) = tx {
                emitted.push((u.cluster_id, u.payload[2]));
                shaper.on_aps_ack(u.dst_addr, u.aps_counter);
            }
        }
        t += 20_000;
    }
    let first_on_pos = emitted
        .iter()
        .position(|&(c, cmd)| c == CLUSTER_ON_OFF && cmd == 0x01)
        .expect("OnOff::On emitted");
    let lvl_pos = emitted
        .iter()
        .position(|&(c, cmd)| c == CLUSTER_LEVEL_CONTROL && cmd == 0x00)
        .expect("MoveToLevel emitted");
    assert!(
        first_on_pos < lvl_pos,
        "EE5-1: OnOff::On must execute BEFORE dependent LevelControl::MoveToLevel, got {emitted:?}"
    );

    // Same check with ColorControl (coalesceable MoveToColorTemp = 0x0A, DDR=1).
    let mut shaper2 = StormShaper::new(cfg);
    let mut on_c1 = build_zcl_on_off(1, OnOffCmd::On);
    on_c1[0] |= 0x10;
    let mut on_c2 = build_zcl_on_off(3, OnOffCmd::On);
    on_c2[0] |= 0x10;
    assert!(shaper2.enqueue_unicast(short, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, on_c1));
    assert!(shaper2.enqueue_unicast(
        short,
        1,
        1,
        CLUSTER_COLOR_CONTROL,
        PROFILE_HA,
        vec![0x11, 2, 0x0A, 0xFA, 0x00, 0x00, 0x00],
    ));
    assert!(shaper2.enqueue_unicast(short, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, on_c2));
    let mut emitted2 = Vec::new();
    let mut t2 = 1_000u64;
    for _ in 0..20 {
        let mut out = Vec::new();
        shaper2.tick_into(t2, &mut out);
        for tx in out {
            if let ScheduledTx::Unicast(u) = tx {
                emitted2.push((u.cluster_id, u.payload[2]));
                shaper2.on_aps_ack(u.dst_addr, u.aps_counter);
            }
        }
        t2 += 20_000;
    }
    let first_on2 = emitted2
        .iter()
        .position(|&(c, cmd)| c == CLUSTER_ON_OFF && cmd == 0x01)
        .expect("OnOff::On emitted");
    let color_pos = emitted2
        .iter()
        .position(|&(c, cmd)| c == CLUSTER_COLOR_CONTROL && cmd == 0x0A)
        .expect("ColorControl emitted");
    assert!(
        first_on2 < color_pos,
        "EE5-1: OnOff::On must execute BEFORE dependent ColorControl, got {emitted2:?}"
    );
}

#[test]
fn ee5_2_move_to_level_with_on_off_single_pass_cancels_level_and_opposing_on_off() {
    let mut cfg = StormShaperConfig::default();
    cfg.unicast_pacing_us = 10_000;
    cfg.aps_ack_timeout_us = 500_000;

    // Test both passthrough (not in group) and coalesced (in group) paths.
    for in_group in [false, true] {
        let mut shaper = StormShaper::new(cfg);
        let short = 0x2202u16;
        if in_group {
            shaper.register_group(0x0001, [short, 0x2203]);
        }
        let mut on_ddr = build_zcl_on_off(1, OnOffCmd::On);
        on_ddr[0] |= 0x10;
        assert!(shaper.enqueue_unicast(
            short,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            on_ddr,
        ));
        assert!(shaper.enqueue_unicast(
            short,
            1,
            1,
            CLUSTER_LEVEL_CONTROL,
            PROFILE_HA,
            vec![0x11, 2, 0x00, 200, 10, 0],
        ));

        let mut payload = [0u8; 8];
        payload[0] = 0; // level 0 => turns off
        payload[1] = 0;
        payload[2] = 0;
        let cmd = CoalescedZclCmd {
            cluster_id: CLUSTER_LEVEL_CONTROL,
            cmd_id: ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
            payload,
            payload_len: 3,
        };
        assert!(shaper.enqueue_light_zcl(short, 1, cmd, 1_000));

        let mut emitted = Vec::new();
        let mut t = 100_000u64;
        for _ in 0..20 {
            let mut out = Vec::new();
            shaper.tick_into(t, &mut out);
            for tx in out {
                if let ScheduledTx::Unicast(u) = tx {
                    emitted.push((u.cluster_id, u.payload[2]));
                    shaper.on_aps_ack(u.dst_addr, u.aps_counter);
                }
            }
            t += 20_000;
        }
        assert_eq!(
            emitted,
            vec![(CLUSTER_LEVEL_CONTROL, ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF)],
            "EE5-2 (in_group={in_group}): single-pass cancellation must remove both MoveToLevel and preceding OnOff::On"
        );
    }
}

#[test]
fn ee11_1_spoofed_mac_assoc_does_not_blackhole_verified_multihop_or_awake_device() {
    let mut host = make_host();
    let multihop_short = 0x3101u16;
    let multihop_ieee = 0x0015_8D00_3101_0001u64;
    let awake_short = 0x3102u16;
    let awake_ieee = 0x0015_8D00_3102_0002u64;
    let router_short = 0x2001u16;
    let router_ieee = 0x0015_8D00_2001_0001u64;

    host.import_backup_device(router_short, router_ieee, Some([0x11; 16]));
    host.import_backup_device(multihop_short, multihop_ieee, Some([0x22; 16]));
    host.seed_source_route(multihop_short, &[router_short], 1_000);

    host.import_backup_device(awake_short, awake_ieee, Some([0x33; 16]));
    assert!(host.mark_backup_end_device(awake_short, true)); // awake direct child (rx_on_when_idle=true)

    host.permit_join(60, 2_000);

    // Spoofed sleepy MAC Association Request (0x80) for verified-TCLK multi-hop device.
    let assoc1 = build_mac_assoc_req(multihop_ieee, 0x80, 1);
    host.handle_spinel_rx(&assoc1, 2_000).unwrap();
    assert!(
        !host.is_sleepy_reply_target(multihop_short, 2_000),
        "EE11-1: spoofed MAC Assoc must NOT mark multi-hop verified-TCLK device as pending_rejoin_sleepy"
    );
    // Outbound unicast to multihop_short must still use its cached source route (not skip it).
    host.enqueue_unicast(
        multihop_short,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        build_zcl_on_off(1, OnOffCmd::On),
    );
    let tx = host.tick(2_100);
    let (mac_dst, nwk_hdr, _) = tx
        .iter()
        .find_map(|f| decode_tx_nwk(f))
        .expect("outbound unicast emitted immediately");
    assert_eq!(mac_dst, Addr::Short(router_short));
    assert_eq!(
        nwk_hdr.source_route.as_ref().map(|sr| sr.relays.as_slice()),
        Some(&[router_short][..]),
        "EE11-1: verified-TCLK multi-hop device must retain source route despite pending_join_timeouts"
    );

    // Spoofed sleepy MAC Association Request (0x80) for awake direct neighbor.
    let assoc2 = build_mac_assoc_req(awake_ieee, 0x80, 2);
    host.handle_spinel_rx(&assoc2, 2_200).unwrap();
    assert!(
        !host.is_sleepy_reply_target(awake_short, 2_200),
        "EE11-1: spoofed MAC Assoc must NOT mark awake direct neighbor as pending_rejoin_sleepy"
    );
}

#[test]
fn ee11_2_link_status_requires_exact_auth_src_ieee_binding() {
    let mut host = make_host();
    let r1_short = 0x2201u16;
    let r1_ieee = 0x0015_8D00_2201_0001u64;
    let r2_short = 0x2202u16;
    let r2_ieee = 0x0015_8D00_2202_0002u64;
    host.import_backup_device(r1_short, r1_ieee, Some([0x11; 16]));

    let ls = build_link_status_cmd(
        &[LinkStatusEntry {
            neighbor_addr: COORD_SHORT,
            incoming_cost: 2,
            outgoing_cost: 1,
        }],
        true,
        true,
    );

    // 1. Unbound sender r2_short -> rejected.
    let rx_unbound = build_secured_nwk_rx(
        Addr::Short(r2_short),
        r2_short,
        NWK_BROADCAST_ROUTERS,
        r2_ieee,
        None,
        NwkFrameType::Command,
        1,
        1,
        1,
        None,
        &ls,
    );
    host.handle_spinel_rx(&rx_unbound, 1_000).unwrap();
    assert!(host.neighbors().get(r2_short).is_none());

    // 2. Mismatched auth_src_ieee (r1_ieee spoofing r2_short) -> rejected.
    let rx_mismatch = build_secured_nwk_rx(
        Addr::Short(r2_short),
        r2_short,
        NWK_BROADCAST_ROUTERS,
        r1_ieee,
        None,
        NwkFrameType::Command,
        2,
        1,
        1,
        None,
        &ls,
    );
    host.handle_spinel_rx(&rx_mismatch, 2_000).unwrap();
    assert!(host.neighbors().get(r2_short).is_none());

    // 3. Exact bound router r1_short + r1_ieee -> accepted.
    let rx_ok = build_secured_nwk_rx(
        Addr::Short(r1_short),
        r1_short,
        NWK_BROADCAST_ROUTERS,
        r1_ieee,
        None,
        NwkFrameType::Command,
        3,
        2,
        1,
        None,
        &ls,
    );
    host.handle_spinel_rx(&rx_ok, 3_000).unwrap();
    assert_eq!(host.neighbors().get(r1_short).unwrap().outgoing_cost, 2);
}

#[test]
fn ee11_3_route_record_and_route_reply_validate_mac_src_binding_and_closed_pj() {
    let mut host = make_host();
    let r_short = 0x2101u16;
    let r_ieee = 0x0015_8D00_2101_0001u64;
    let dev_short = 0x3101u16;
    let dev_ieee = 0x0015_8D00_3101_0001u64;
    let victim_short = 0x3102u16;
    let victim_ieee = 0x0015_8D00_3102_0002u64;

    host.import_backup_device(r_short, r_ieee, Some([0x11; 16]));
    host.import_backup_device(dev_short, dev_ieee, Some([0x22; 16]));
    host.import_backup_device(victim_short, victim_ieee, Some([0x33; 16]));

    // 1. Spoofed Route Record where last relay != mac_src -> ignored.
    let bad_rr = [NWK_CMD_ROUTE_RECORD, 1, 0x02, 0x31]; // claims last relay 0x3102, but mac_src=0x2101
    let rx_bad_rr = build_secured_nwk_rx(
        Addr::Short(r_short),
        dev_short,
        COORD_SHORT,
        r_ieee,
        None,
        NwkFrameType::Command,
        1,
        1,
        5,
        None,
        &bad_rr,
    );
    host.handle_spinel_rx(&rx_bad_rr, 1_000).unwrap();
    assert!(host.source_routes().get(dev_short).is_none());

    // 2. Closed permit_join: Route Record for unbound destination 0x4444 -> ignored.
    let unbound_rr = [NWK_CMD_ROUTE_RECORD, 1, 0x01, 0x21];
    let rx_unbound_rr = build_secured_nwk_rx(
        Addr::Short(r_short),
        0x4444,
        COORD_SHORT,
        r_ieee,
        None,
        NwkFrameType::Command,
        2,
        2,
        5,
        None,
        &unbound_rr,
    );
    host.handle_spinel_rx(&rx_unbound_rr, 2_000).unwrap();
    assert!(host.source_routes().get(0x4444).is_none());

    // 3. Closed permit_join: Route Reply for unbound responder 0x4445 -> ignored.
    let rrep_unbound = build_route_reply_cmd(&RouteReplyCmd {
        options: 0,
        route_req_id: 1,
        originator_addr: COORD_SHORT,
        responder_addr: 0x4445,
        path_cost: 2,
        originator_ieee: None,
        responder_ieee: None,
    });
    let rx_rrep_unbound = build_secured_nwk_rx(
        Addr::Short(r_short),
        0x4445,
        COORD_SHORT,
        r_ieee,
        None,
        NwkFrameType::Command,
        3,
        3,
        5,
        None,
        &rrep_unbound,
    );
    host.handle_spinel_rx(&rx_rrep_unbound, 3_000).unwrap();
    assert!(host.source_routes().get(0x4445).is_none());

    // 4. Valid Route Record & Route Reply for bound devices -> accepted.
    let ok_rr = [NWK_CMD_ROUTE_RECORD, 1, 0x01, 0x21];
    let rx_ok_rr = build_secured_nwk_rx(
        Addr::Short(r_short),
        dev_short,
        COORD_SHORT,
        r_ieee,
        None,
        NwkFrameType::Command,
        4,
        4,
        5,
        None,
        &ok_rr,
    );
    host.handle_spinel_rx(&rx_ok_rr, 4_000).unwrap();
    assert_eq!(host.source_routes().get_relays(dev_short), Some(&[r_short][..]));

    let rrep_ok = build_route_reply_cmd(&RouteReplyCmd {
        options: 0,
        route_req_id: 2,
        originator_addr: COORD_SHORT,
        responder_addr: victim_short,
        path_cost: 2,
        originator_ieee: None,
        responder_ieee: None,
    });
    let rx_rrep_ok = build_secured_nwk_rx(
        Addr::Short(r_short),
        victim_short,
        COORD_SHORT,
        r_ieee,
        None,
        NwkFrameType::Command,
        5,
        5,
        5,
        None,
        &rrep_ok,
    );
    host.handle_spinel_rx(&rx_rrep_ok, 5_000).unwrap();
    assert_eq!(
        host.source_routes().get_relays(victim_short),
        Some(&[r_short][..])
    );
}

#[test]
fn ee11_4_indirect_broadcast_cap_btt_auth_ieee_cap_and_immediate_tx_headroom() {
    let mut host = make_host();
    let sed_short = 0x4101u16;
    let sed_ieee = 0x0015_8D00_4101_0001u64;
    let r_short = 0x2101u16;
    let r_ieee = 0x0015_8D00_2101_0001u64;
    let r2_short = 0x2102u16;
    let r2_ieee = 0x0015_8D00_2102_0002u64;

    host.import_backup_device(sed_short, sed_ieee, Some([0x11; 16]));
    assert!(host.mark_backup_end_device(sed_short, false)); // sleepy child
    host.import_backup_device(r_short, r_ieee, Some([0x22; 16]));
    host.import_backup_device(r2_short, r2_ieee, Some([0x33; 16]));

    // 1. Fill sleepy child's indirect queue with 16 unicast entries, then send NWK_BROADCAST_ALL:
    //    broadcasts must NOT evict unicast entries!
    for i in 0..16u8 {
        host.enqueue_indirect_tx_at(sed_ieee, vec![0xAA, i], 1_000 + u64::from(i));
    }
    assert_eq!(host.indirect_tx_len(sed_ieee), 16);

    // Send 8 broadcasts from r_ieee rotating nwk_src to also test IncomingBtt per-auth_src_ieee cap (6)!
    let mut accepted_bcasts = 0usize;
    for i in 0..8u8 {
        let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, i + 1, false).encode();
        aps.extend_from_slice(&[0x01, i + 1, 0x01]);
        let rx_bcast = build_secured_nwk_rx(
            Addr::Short(r_short),
            0x7000 + u16::from(i), // rotate nwk_header.src_addr!
            NWK_BROADCAST_ALL,
            r_ieee,
            None,
            NwkFrameType::Data,
            i + 1,
            u32::from(i) + 1,
            5,
            None,
            &aps,
        );
        let ev = host
            .handle_spinel_rx(&rx_bcast, 10_000 + u64::from(i) * 100)
            .unwrap();
        if !matches!(ev, HostEvent::IgnoredMacFrame(_)) {
            accepted_bcasts += 1;
        }
    }
    assert_eq!(
        accepted_bcasts, 6,
        "EE11-4: IncomingBtt must enforce MAX_INCOMING_BTT_PER_SRC (6) per auth_src_ieee even when rotating src_addr"
    );
    // Unicast queue for sed_ieee must still be intact (16 unicasts, none evicted by broadcasts).
    assert_eq!(host.indirect_tx_len(sed_ieee), 16);
    let _ = host.tick(20_000);

    // 2. Spoofed 1-hop mac_src (r2_ieee claiming mac_src = r_short) must NOT elicit APS ACK.
    let mut ack_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 0x20, true).encode();
    ack_aps.extend_from_slice(&[0x01, 0x20, 0x01]);
    let rx_spoof_ack = build_secured_nwk_rx(
        Addr::Short(r_short),
        r_short,
        COORD_SHORT,
        r2_ieee, // mismatched with short_to_ieee[r_short] == r_ieee!
        None,
        NwkFrameType::Data,
        0x20,
        1,
        5,
        None,
        &ack_aps,
    );
    host.handle_spinel_rx(&rx_spoof_ack, 30_000).unwrap();
    let tx_spoof = host.tick(30_000);
    assert!(
        tx_spoof.iter().all(|f| decode_tx_nwk(f).is_none()),
        "EE11-4: spoofed 1-hop mac_src must suppress APS ACK"
    );

    // 3. forward_unicast_nwk_frame NWK_STATUS replies are rate-limited to 8/s.
    let mut status_count = 0usize;
    for i in 0..15u8 {
        let rx_unroutable = build_secured_nwk_rx(
            Addr::Short(r_short),
            r_short,
            0x6789, // unroutable destination
            r_ieee,
            None,
            NwkFrameType::Data,
            0x40 + i,
            20 + u32::from(i),
            5,
            None,
            &[0x00, 0x01, 0x02],
        );
        host.handle_spinel_rx(&rx_unroutable, 2_000_000 + u64::from(i) * 1_000)
            .unwrap();
    }
    let tx_statuses = host.tick(2_020_000);
    for f in &tx_statuses {
        if let Some((_, hdr, payload)) = decode_tx_nwk(f) {
            if hdr.frame_ctrl.frame_type == NwkFrameType::Command
                && payload.first() == Some(&NWK_CMD_NETWORK_STATUS)
            {
                status_count += 1;
            }
        }
    }
    assert_eq!(
        status_count, 8,
        "EE11-4: forward_unicast_nwk_frame NWK_STATUS replies must be rate-limited to 8/s"
    );
}
