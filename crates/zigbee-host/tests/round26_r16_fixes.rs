//! Targeted regression tests for Round 16 consolidated audit fixes
//! (`P4-1`, `P4-2`, `P6-1`, `P8-1`, `S11-1`).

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
    build_zcl_on_off, build_zcl_read_attributes, ApsDeliveryMode, ApsZclError, OnOffCmd,
    ParentAnnceRsp, RequestKeyCommand, UpdateDeviceCommand, UpdateDeviceStatus,
    CLUSTER_COLOR_CONTROL, CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF, PROFILE_HA,
    REQUEST_KEY_TYPE_TC_LINK_KEY, ZCL_ATTR_ON_OFF, ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
    ZDO_PARENT_ANNCE, ZDO_PARENT_ANNCE_RSP, ZIGBEE_ALLIANCE_09_KEY,
};
use zigbee_host::nwk::{
    build_zigbee_nonce, ZigbeeKeyType, NWK_BROADCAST_RX_ON_IDLE, NWK_CMD_ROUTE_RECORD,
};
use zigbee_host::storm_shaper::{
    BroadcastTx, CoalescedZclCmd, ScheduledTx, StormShaper, StormShaperConfig,
};
use zigbee_host::{
    decrypt_nwk_frame, encrypt_nwk_frame, ApsHeader, HostError, HostEvent, NwkAuxSecHeader,
    NwkFrameControl, NwkFrameType, NwkHeader, ZigbeeHost, ZigbeeHostConfig,
};

const PAN_ID: u16 = 0x1A62;
const CHANNEL: u8 = 15;
const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_1122_3344;
const NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];

fn make_host() -> ZigbeeHost {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.max_end_device_children = 16;
    cfg.tclk_rng_seed = Some([0x55u8; 32]);
    ZigbeeHost::new(cfg)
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

fn encrypt_aps_cmd(
    aps_counter: u8,
    aps_fc: u32,
    src_ieee: u64,
    key: &[u8; 16],
    plaintext: &[u8],
) -> Vec<u8> {
    let aps_hdr = ApsHeader::command(aps_counter, true, false).encode();
    let aux = NwkAuxSecHeader {
        key_type: ZigbeeKeyType::DataKey,
        extended_nonce: true,
        sec_ctrl_upper: 0,
        frame_counter: aps_fc,
        source_ieee: Some(src_ieee),
        key_seq_num: None,
    };
    let mut aad = Vec::with_capacity(aps_hdr.len() + aux.encoded_len());
    aad.extend_from_slice(&aps_hdr);
    aad.extend_from_slice(&aux.encode_crypto());
    let mut ct = plaintext.to_vec();
    let nonce = build_zigbee_nonce(src_ieee, aps_fc, aux.sec_ctrl_crypto());
    let mut mic = [0u8; 4];
    ccm_star_encrypt(
        key,
        &nonce,
        &aad,
        &mut ct,
        SecurityLevel::EncMic32,
        &mut mic,
    )
    .unwrap();
    let mut out = Vec::with_capacity(aps_hdr.len() + aux.encoded_len() + ct.len() + 4);
    out.extend_from_slice(&aps_hdr);
    out.extend_from_slice(&aux.encode_wire());
    out.extend_from_slice(&ct);
    out.extend_from_slice(&mic);
    out
}

#[allow(clippy::too_many_arguments)]
fn build_secured_nwk_psdu(
    mac_src: Addr,
    mac_dst: Addr,
    nwk_src: u16,
    nwk_dst: u16,
    nwk_src_ieee: Option<u64>,
    aux_src_ieee: u64,
    nwk_fc: u32,
    nwk_seq: u8,
    mac_seq: u8,
    frame_type: NwkFrameType,
    payload: &[u8],
) -> Vec<u8> {
    let mut fcf = match frame_type {
        NwkFrameType::Data => NwkFrameControl::data_secured(),
        NwkFrameType::Command => NwkFrameControl::command_secured(),
    };
    fcf.src_ieee = nwk_src_ieee.is_some();
    let nwk_hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: nwk_dst,
        src_addr: nwk_src,
        radius: 10,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: nwk_src_ieee,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, aux_src_ieee, 0);
    let nwk_bytes = encrypt_nwk_frame(&nwk_hdr, &aux, payload, &NWK_KEY).unwrap();
    let builder = FrameBuilder {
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
            src_addr_mode: match mac_src {
                Addr::Short(_) => AddrMode::Short,
                Addr::Extended(_) => AddrMode::Extended,
                Addr::None => AddrMode::None,
            },
        },
        seq_num: Some(mac_seq),
        dst_pan_id: Some(PAN_ID),
        dst_addr: mac_dst,
        src_pan_id: None,
        src_addr: mac_src,
        aux_security: None,
        header_ies: &[],
        payload: &nwk_bytes,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&builder, &mut psdu).unwrap();
    psdu[..len].to_vec()
}

fn make_groupcast_off_tx(group_id: u16, aps_counter: u8, tsn: u8) -> BroadcastTx {
    let mut aps = ApsHeader::groupcast_ha(group_id, 1, CLUSTER_ON_OFF, aps_counter).encode();
    aps.extend_from_slice(&build_zcl_on_off(tsn, OnOffCmd::Off));
    BroadcastTx {
        dst_addr: NWK_BROADCAST_RX_ON_IDLE,
        radius: 30,
        is_nwk_command: false,
        payload: aps,
    }
}

#[test]
fn r16_p4_1_explicit_groupcast_off_prunes_member_coalescer_and_unicasts() {
    let mut cfg = StormShaperConfig::default();
    cfg.coalesce_window_us = 100_000;
    cfg.unicast_pacing_us = 10_000;
    let mut shaper = StormShaper::new(cfg);
    shaper.register_group(0x0010, [0x1001, 0x1002]);

    // 1. Put a coalesceable OnOff::On in-flight for 0x1001, and a coalesceable Level queued for 0x1002.
    assert!(shaper.enqueue_unicast(
        0x1001,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        build_zcl_on_off(1, OnOffCmd::On)
    ));
    assert!(shaper.enqueue_unicast(
        0x1002,
        1,
        1,
        CLUSTER_LEVEL_CONTROL,
        PROFILE_HA,
        vec![
            0x11,
            2,
            ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
            0x80,
            0x05,
            0x00
        ]
    ));
    let t0 = shaper.tick(10_000);
    assert_eq!(t0.len(), 1); // 0x1001 OnOff::On is now in-flight; 0x1002 Level is still queued.
    assert_eq!(shaper.in_flight_count(), 1);

    // 2. Also buffer pending_on_off (for 0x1001) and pending_zcl (for 0x1002) in the coalescer.
    assert!(shaper.enqueue_light_on_off(0x1001, true, 15_000));
    // Re-enqueue a queued ColorControl for 0x1002 after enqueue_light_on_off so we test both pending_zcl and unicast_queue.
    assert!(shaper.enqueue_light_zcl(
        0x1002,
        1,
        CoalescedZclCmd {
            cluster_id: CLUSTER_COLOR_CONTROL,
            cmd_id: 0x0A,
            payload: [0xFA, 0x00, 0x05, 0x00, 0, 0, 0, 0],
            payload_len: 4,
        },
        15_000
    ));
    assert!(shaper.enqueue_unicast(
        0x1002,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        build_zcl_on_off(3, OnOffCmd::On)
    ));

    // 3. Explicit APS Groupcast Off for group 0x0010 via enqueue_broadcast_at MUST prune
    //    pending_on_off, pending_zcl, queued unicasts, and in-flight unicasts for members.
    assert!(shaper.enqueue_broadcast_at(make_groupcast_off_tx(0x0010, 10, 10), 20_000));
    assert_eq!(
        shaper.in_flight_count(),
        0,
        "P4-1: explicit Groupcast Off must cancel in-flight OnOff for group member"
    );

    // Tick at 20_000 -> emits the explicit Broadcast(Off), and NO unicasts remain.
    let out1 = shaper.tick(20_000);
    assert!(
        out1.iter()
            .any(|tx| matches!(tx, ScheduledTx::Broadcast(_))),
        "expected explicit Groupcast Off broadcast"
    );
    assert!(
        !out1.iter().any(|tx| matches!(tx, ScheduledTx::Unicast(_))),
        "P4-1: queued member unicasts must have been cancelled"
    );

    // Advance past coalesce window -> NO stale coalesced unicasts/groupcasts emitted!
    let out2 = shaper.tick(200_000);
    assert!(
        out2.is_empty(),
        "P4-1: pending_on_off and pending_zcl for group members must have been pruned, got {:?}",
        out2
    );
}

#[test]
fn r16_p4_2_light_coalescer_cancellation_respects_per_endpoint_barriers() {
    let mut cfg = StormShaperConfig::default();
    cfg.unicast_pacing_us = 10_000;
    cfg.coalesce_window_us = 100_000;
    let mut shaper = StormShaper::new(cfg);

    let act_on = build_zcl_on_off(1, OnOffCmd::On);
    let read_on_off = build_zcl_read_attributes(2, &[ZCL_ATTR_ON_OFF]);
    let toggle_on_off = vec![0x11, 3, 0x02]; // cluster-specific Toggle (non-coalesceable barrier)
    let act_level = vec![
        0x11,
        4,
        ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
        0x80,
        0x05,
        0x00,
    ];

    // Part A: Queue [act_on, read_on_off] for ungrouped light 0x2001.
    // Then call enqueue_light_on_off(Off). Because read_on_off is a non-coalesceable barrier
    // AFTER act_on, act_on MUST NOT be cancelled before read_on_off!
    assert!(shaper.enqueue_unicast(0x2001, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, act_on.clone()));
    assert!(shaper.enqueue_unicast(
        0x2001,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        read_on_off.clone()
    ));
    assert!(shaper.enqueue_light_on_off(0x2001, false, 5_000));

    // Drain 3 unicasts: order MUST be act_on -> read_on_off -> Off.
    let mut drained_cmds = Vec::new();
    for step in 0..3u64 {
        let out = shaper.tick(10_000 + step * 15_000);
        assert_eq!(out.len(), 1);
        if let ScheduledTx::Unicast(u) = &out[0] {
            drained_cmds.push((u.payload[0] & 0x03, u.payload[2]));
            shaper.on_aps_ack(u.dst_addr, u.aps_counter);
        } else {
            panic!("expected unicast");
        }
    }
    assert_eq!(
        drained_cmds,
        vec![(0x01, 0x01), (0x00, 0x00), (0x01, 0x00)],
        "P4-2: pre-barrier On must survive ReadAttributes barrier before new Off"
    );

    // Part B: Cross-cluster barrier: [act_level, toggle_on_off] -> enqueue_light_on_off(Off)
    // MUST preserve pre-barrier act_level (and when queue is full, has_slot must return false
    // instead of falsely claiming a slot from pre-barrier act_level).
    let mut small_cfg = StormShaperConfig::default();
    small_cfg.max_unicast_queue = 2;
    let mut small = StormShaper::new(small_cfg);
    assert!(small.enqueue_unicast(0x2002, 1, 1, CLUSTER_LEVEL_CONTROL, PROFILE_HA, act_level));
    assert!(small.enqueue_unicast(0x2002, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, toggle_on_off));
    assert!(
        !small.enqueue_light_on_off(0x2002, false, 10_000),
        "P4-2: full queue with only pre-barrier Level must reject without cancelling pre-barrier entry"
    );
    let out_b1 = small.tick(10_000);
    assert_eq!(out_b1.len(), 1);
    if let ScheduledTx::Unicast(u) = &out_b1[0] {
        assert_eq!(
            u.cluster_id, CLUSTER_LEVEL_CONTROL,
            "P4-2: pre-barrier Level must remain intact after full-queue rejection"
        );
    } else {
        panic!("expected Level unicast");
    }
}

#[test]
fn r16_p6_1_parent_annce_rsp_splits_under_12_hop_source_route() {
    let mut host = make_host();
    let router_short = 0x3001u16;
    let router_ieee = 0x0015_8D00_3001_0001u64;
    host.import_backup_device(router_short, router_ieee, None);

    // Register 7 active direct End Device children with keepalives received (via MAC Data Request).
    let mut child_ieees = [0u64; 7];
    for i in 0..7usize {
        let s = 0x4001u16 + i as u16;
        let ieee = 0x0015_8D00_4000_0001u64 + i as u64;
        child_ieees[i] = ieee;
        host.import_backup_device(s, ieee, None);
        assert!(host.mark_backup_end_device(s, false));
        let poll_builder = FrameBuilder {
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
            seq_num: Some((i + 1) as u8),
            dst_pan_id: Some(PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr: Addr::Short(s),
            aux_security: None,
            header_ies: &[],
            payload: &[0x04],
        };
        let mut poll_psdu = [0u8; MAX_PSDU_LEN];
        let poll_len = build_frame(&poll_builder, &mut poll_psdu).unwrap();
        let _ = host
            .handle_mac_psdu_rx_raw(&poll_psdu[..poll_len], None, 1_000 + i as u64)
            .unwrap();
    }

    // Seed a 12-hop source route to router_short via Route Record.
    let relays: [u16; 12] = [
        0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200A, 0x200B,
        0x200C,
    ];
    let mut rr_payload = Vec::with_capacity(2 + relays.len() * 2);
    rr_payload.push(NWK_CMD_ROUTE_RECORD);
    rr_payload.push(relays.len() as u8);
    for &r in &relays {
        rr_payload.extend_from_slice(&r.to_le_bytes());
    }
    let first_hop = relays[11];
    let first_hop_ieee = 0x0015_8D00_200C_0001u64;
    for &r in &relays[..11] {
        host.import_backup_device(r, 0x0015_8D00_0000_0000 | u64::from(r), None);
    }
    host.import_backup_device(first_hop, first_hop_ieee, None);
    let rr_psdu = build_secured_nwk_psdu(
        Addr::Short(first_hop),
        Addr::Short(COORD_SHORT),
        router_short,
        COORD_SHORT,
        Some(router_ieee),
        first_hop_ieee,
        1,
        1,
        1,
        NwkFrameType::Command,
        &rr_payload,
    );
    let _ = host
        .handle_spinel_rx(&wrap_psdu_spinel(&rr_psdu), 5_000)
        .unwrap();
    assert_eq!(
        host.source_routes()
            .get_relays(router_short)
            .map(|r| r.len()),
        Some(12)
    );

    // Send ZDO Parent_annce listing all 7 active children.
    let tsn = 0x42u8;
    let mut pa_payload = Vec::with_capacity(2 + 7 * 8);
    pa_payload.push(tsn);
    pa_payload.push(7);
    for &ieee in &child_ieees {
        pa_payload.extend_from_slice(&ieee.to_le_bytes());
    }
    let mut aps = ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_PARENT_ANNCE, 1, false).encode();
    aps.extend_from_slice(&pa_payload);
    let pa_psdu = build_secured_nwk_psdu(
        Addr::Short(first_hop),
        Addr::Short(0xFFFF),
        router_short,
        NWK_BROADCAST_RX_ON_IDLE,
        Some(router_ieee),
        first_hop_ieee,
        2,
        2,
        2,
        NwkFrameType::Data,
        &aps,
    );
    let ev = host
        .handle_spinel_rx(&wrap_psdu_spinel(&pa_psdu), 10_000)
        .unwrap();
    assert_eq!(
        ev,
        HostEvent::ZdoRequestReplied {
            src_addr: router_short,
            cluster_id: ZDO_PARENT_ANNCE,
            tsn,
        }
    );

    // Drain reply frames from host.tick() -> MUST emit 2 valid <=127 B Parent_annce_rsp frames (6 + 1).
    let mut rsp_chunks = Vec::new();
    for step in 0..4u64 {
        for sp_bytes in host.tick(10_000 + step * 100_000) {
            let sp = decode_spinel_frame(&sp_bytes).unwrap();
            if sp.prop != Some(SpinelProp::StreamRaw) {
                continue;
            }
            assert!(
                sp.payload.len() <= MAX_PSDU_LEN,
                "P6-1: Parent_annce_rsp PSDU must be <= 127 bytes, got {}",
                sp.payload.len()
            );
            let mac = parse_frame(sp.payload).unwrap();
            let dec = decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE)).unwrap();
            let (aps_hdr, aps_len) = ApsHeader::parse(&dec.payload).unwrap();
            if aps_hdr.cluster_id == Some(ZDO_PARENT_ANNCE_RSP) {
                let rsp = ParentAnnceRsp::parse(&dec.payload[aps_len..]).unwrap();
                rsp_chunks.push(rsp.children);
            }
        }
    }
    assert_eq!(
        rsp_chunks.len(),
        2,
        "P6-1: 7 children over 12-hop source route must split into 2 Parent_annce_rsp frames"
    );
    assert_eq!(rsp_chunks[0].len(), 6);
    assert_eq!(rsp_chunks[1].len(), 1);
    let mut all_returned: Vec<u64> = rsp_chunks.into_iter().flatten().collect();
    all_returned.sort_unstable();
    let mut expected = child_ieees.to_vec();
    expected.sort_unstable();
    assert_eq!(all_returned, expected);
}

#[test]
fn r16_p8_1_trust_center_rejoin_via_permit_join_arms_pending_join_timeout() {
    // Part A: Unknown device admitted via Update-Device(TrustCenterRejoin) while permit_join is
    // open can still complete Request-Key(TCLK) AFTER permit_join closes (within 15 s timeout).
    let mut host = make_host();
    let router_short = 0x1001u16;
    let router_ieee = 0x0015_8D00_1001_0001u64;
    let router_key = [0x99u8; 16];
    host.import_backup_device(router_short, router_ieee, Some(router_key));

    let dev_short = 0x5001u16;
    let dev_ieee = 0x0015_8D00_5001_0001u64;
    let t0 = 1_000_000u64;
    host.permit_join(5, t0);

    let upd = UpdateDeviceCommand {
        device_ieee: dev_ieee,
        device_short: dev_short,
        status: UpdateDeviceStatus::TrustCenterRejoin,
    };
    let upd_aps = encrypt_aps_cmd(1, 1, router_ieee, &router_key, &upd.encode());
    let upd_psdu = build_secured_nwk_psdu(
        Addr::Short(router_short),
        Addr::Short(COORD_SHORT),
        router_short,
        COORD_SHORT,
        Some(router_ieee),
        router_ieee,
        1,
        1,
        1,
        NwkFrameType::Data,
        &upd_aps,
    );
    let _ = host
        .handle_spinel_rx(&wrap_psdu_spinel(&upd_psdu), t0 + 1_000)
        .unwrap();
    let _ = host.tick(t0 + 1_000);

    // Close permit_join BEFORE Request-Key arrives (still within 15 s pending_join_timeouts window).
    host.permit_join(0, t0 + 2_000_000);
    assert!(!host.is_permit_join_open(t0 + 2_000_000));

    let req_key = RequestKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        partner_ieee: None,
    };
    let rk_aps = encrypt_aps_cmd(1, 1, dev_ieee, &ZIGBEE_ALLIANCE_09_KEY, &req_key.encode());
    let rk_psdu = build_secured_nwk_psdu(
        Addr::Short(router_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        Some(dev_ieee),
        router_ieee,
        2,
        2,
        2,
        NwkFrameType::Data,
        &rk_aps,
    );
    let ev = host
        .handle_spinel_rx(&wrap_psdu_spinel(&rk_psdu), t0 + 3_000_000)
        .unwrap();
    assert!(
        matches!(ev, HostEvent::TclkRequested { device_ieee, .. } if device_ieee == dev_ieee),
        "P8-1: Request-Key after permit_join closes must succeed via pending_join_timeouts, got {:?}",
        ev
    );

    // Part B: Unknown device admitted via Update-Device(TrustCenterRejoin) while permit_join is
    // open that FAILS to complete TCLK exchange is evicted by tick_tclk_timeouts when
    // tc_require_key_exchange == true.
    let mut host_b = make_host();
    host_b.set_tc_require_key_exchange(true);
    host_b.import_backup_device(router_short, router_ieee, Some(router_key));
    host_b.permit_join(60, t0);
    let _ = host_b
        .handle_spinel_rx(&wrap_psdu_spinel(&upd_psdu), t0 + 1_000)
        .unwrap();
    let _ = host_b.tick(t0 + 1_000);
    assert_eq!(host_b.short_to_ieee(dev_short), Some(dev_ieee));

    // Advance past 15 s TCLK join timeout -> tick() must emit a Remove-Device / evict the device.
    let evicted_frames = host_b.tick(t0 + 20_000_000);
    assert!(
        !evicted_frames.is_empty(),
        "P8-1: tick_tclk_timeouts must emit Remove-Device for unfinished TrustCenterRejoin"
    );
    assert_eq!(
        host_b.short_to_ieee(dev_short),
        None,
        "P8-1: unfinished TrustCenterRejoin device must be evicted after TCLK timeout"
    );
}

#[test]
fn r16_s11_1_pending_tc_rejoin_fc_reset_blocks_same_aps_fc_replay() {
    let mut host = make_host();
    let router_short = 0x1002u16;
    let router_ieee = 0x0015_8D00_1002_0001u64;
    // Router has NO unique TCLK (well-known key only) so Update-Device(TrustCenterRejoin) for a
    // verified-TCLK child arms `pending_tc_rejoin_fc_reset`.
    host.import_backup_device(router_short, router_ieee, None);

    let dev_short = 0x6001u16;
    let dev_ieee = 0x0015_8D00_6001_0001u64;
    let dev_tclk = [0xABu8; 16];
    host.import_backup_device(dev_short, dev_ieee, Some(dev_tclk));

    let t0 = 1_000_000u64;
    // Step 1: Legitimate Request-Key(TCLK) from dev (NWK FC=10, APS FC=5, aps_counter=7).
    // This establishes incoming_nwk_fc=10, incoming_aps_fc=5, and records (dev_short, 7) in aps_dup_table.
    let req_key = RequestKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        partner_ieee: None,
    };
    let rk_aps = encrypt_aps_cmd(7, 5, dev_ieee, &dev_tclk, &req_key.encode());
    let rk_psdu = build_secured_nwk_psdu(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        Some(dev_ieee),
        dev_ieee,
        10,
        1,
        1,
        NwkFrameType::Data,
        &rk_aps,
    );
    let ev1 = host
        .handle_spinel_rx(&wrap_psdu_spinel(&rk_psdu), t0)
        .unwrap();
    assert!(matches!(ev1, HostEvent::TclkRequested { device_ieee, .. } if device_ieee == dev_ieee));
    let _ = host.tick(t0);

    // Step 2: Well-known-key router sends Update-Device(TrustCenterRejoin) for dev, arming
    // `pending_tc_rejoin_fc_reset` (because dev has verified TCLK and router has no unique key).
    let upd = UpdateDeviceCommand {
        device_ieee: dev_ieee,
        device_short: dev_short,
        status: UpdateDeviceStatus::TrustCenterRejoin,
    };
    let upd_aps = encrypt_aps_cmd(1, 1, router_ieee, &ZIGBEE_ALLIANCE_09_KEY, &upd.encode());
    let upd_psdu = build_secured_nwk_psdu(
        Addr::Short(router_short),
        Addr::Short(COORD_SHORT),
        router_short,
        COORD_SHORT,
        Some(router_ieee),
        router_ieee,
        1,
        2,
        2,
        NwkFrameType::Data,
        &upd_aps,
    );
    let _ = host
        .handle_spinel_rx(&wrap_psdu_spinel(&upd_psdu), t0 + 100_000)
        .unwrap();
    let _ = host.tick(t0 + 100_000);

    // Step 3: Within the 8 s aps_dup_table window, replay the exact captured Request-Key(TCLK)
    // (same NWK FC=10, same APS FC=5, same aps_counter=7).
    // MUST be rejected with ReplayDetected (NOT treated as an equal-APS-FC retry!).
    let res = host.handle_mac_psdu_rx_raw(&rk_psdu, None, t0 + 200_000);
    assert_eq!(
        res,
        Err(HostError::ApsZcl(ApsZclError::ReplayDetected)),
        "S11-1: replayed Request-Key with pending_tc_rejoin_fc_reset armed must be rejected"
    );
    assert!(
        host.tick(t0 + 200_000).is_empty(),
        "S11-1: rejected replay must NOT transmit duplicate Transport-Key(TCLK)"
    );
}
