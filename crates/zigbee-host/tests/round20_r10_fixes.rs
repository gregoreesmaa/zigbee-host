//! Targeted regression tests for Round 10 consolidated audit fixes
//! (`J4-1`, `J4-2`, `J4-3`, `J5-1`, `J7-1`, `J7-2`, `J8-1`, `S11-1`, `S11-3`, `S12-1`, `S12-3`).

#![forbid(unsafe_code)]

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::ZDO_IEEE_ADDR_REQ;
use zigbee_host::nwk::{
    build_rejoin_request_cmd, RejoinRequestCmd, NWK_BROADCAST_RX_ON_IDLE, NWK_CMD_NETWORK_STATUS,
    NWK_STATUS_ADDRESS_CONFLICT,
};
use zigbee_host::{
    decrypt_nwk_frame, encrypt_nwk_frame, ApsDeliveryMode, ApsHeader, BroadcastTx,
    DeviceSnapshotEntry, HostEvent, NwkAuxSecHeader, NwkFrameControl, NwkFrameType, NwkHeader,
    ScheduledTx, StormShaper, StormShaperConfig, ZigbeeHost, ZigbeeHostConfig,
    CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF, MAC_ASSOC_STATUS_SUCCESS, PROFILE_HA,
    ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
};

const PAN_ID: u16 = 0x1A62;
const CHANNEL: u8 = 15;
const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_1122_3344;
const NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];
const MAC_CMD_ASSOC_REQ: u8 = 0x01;
const MAC_CMD_DATA_REQ: u8 = 0x04;

fn make_host() -> ZigbeeHost {
    ZigbeeHost::new(ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL))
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

fn make_groupcast_tx(group_id: u16, cluster_id: u16, zcl: &[u8]) -> BroadcastTx {
    let mut payload = vec![0u8; 16];
    let n = ApsHeader::groupcast_ha(group_id, 1, cluster_id, 1).encode_into(&mut payload);
    payload.truncate(n);
    payload.extend_from_slice(zcl);
    BroadcastTx {
        dst_addr: NWK_BROADCAST_RX_ON_IDLE,
        is_nwk_command: false,
        radius: 30,
        payload,
    }
}

#[allow(clippy::too_many_arguments)]
fn build_secured_nwk_rx(
    mac_src: Addr,
    mac_dst: Addr,
    nwk_src: u16,
    nwk_dst: u16,
    aux_ieee: u64,
    nwk_src_ieee: Option<u64>,
    frame_type: NwkFrameType,
    nwk_seq: u8,
    nwk_fc: u32,
    nwk_payload: &[u8],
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
    let aux = NwkAuxSecHeader::network_key(nwk_fc, aux_ieee, 0);
    let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, nwk_payload, &NWK_KEY).unwrap();

    let src_addr_mode = match mac_src {
        Addr::Short(_) => AddrMode::Short,
        Addr::Extended(_) => AddrMode::Extended,
        Addr::None => AddrMode::None,
    };
    let dst_addr_mode = match mac_dst {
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
                ack_request: mac_dst != Addr::Short(0xFFFF),
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode,
            },
            seq_num: Some(nwk_seq),
            dst_pan_id: Some(PAN_ID),
            dst_addr: mac_dst,
            src_pan_id: None,
            src_addr: mac_src,
            aux_security: None,
            header_ies: &[],
            payload: &enc_nwk,
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_spinel(&psdu[..len])
}

fn build_mac_data_request(src_addr: Addr, seq: u8) -> Vec<u8> {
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

fn snapshot_device(
    short_addr: u16,
    ieee_addr: u64,
    is_end_device: bool,
    rx_on_when_idle: bool,
) -> DeviceSnapshotEntry {
    DeviceSnapshotEntry {
        short_addr,
        ieee_addr,
        incoming_nwk_fc: 0,
        has_nwk_fc: false,
        incoming_aps_fc: 0,
        has_aps_fc: false,
        link_key: None,
        is_end_device,
        rx_on_when_idle,
        end_device_timeout_idx: None,
    }
}

// ===========================================================================
// J4-1: next_wakeup_us must skip groupcasts blocked by earlier group_state_mutation
// ===========================================================================

#[test]
fn j4_1_next_wakeup_skips_groupcast_blocked_by_toggle_mutation() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let mut now_us = 10_000_000u64;

    // Send 1 General broadcast at `now_us`, then advance by 300 ms (> Priority 200 ms spacing,
    // < General 1250 ms spacing) so Priority `On` would be immediately eligible under BTT
    // while General `Toggle` must wait for the remaining General spacing window.
    let filler = BroadcastTx {
        dst_addr: NWK_BROADCAST_RX_ON_IDLE,
        is_nwk_command: true,
        radius: 30,
        payload: vec![0x01, 0x08, 0x01, 0x00, 0x00, 0x00],
    };
    assert!(shaper.enqueue_broadcast_at(filler, now_us));
    let sent = shaper.tick(now_us);
    assert_eq!(sent.len(), 1);
    now_us += 300_000;

    // Enqueue `Toggle` (General, group_state_mutation for group 0x1001), followed by `On` (Priority)
    // for the same group 0x1001.
    let toggle = make_groupcast_tx(0x1001, CLUSTER_ON_OFF, &[0x11, 0x01, 0x02]);
    let on = make_groupcast_tx(0x1001, CLUSTER_ON_OFF, &[0x11, 0x02, 0x01]);
    assert!(shaper.enqueue_broadcast_at(toggle, now_us));
    assert!(shaper.enqueue_broadcast_at(on, now_us));

    // Tick at `now_us`: neither can be sent (`Toggle` is BTT-gated, `On` is blocked by `Toggle`).
    let sent = shaper.tick(now_us);
    assert!(sent.is_empty(), "neither Toggle nor blocked On should fire");

    // `next_wakeup_us` MUST return strictly > `now_us` (no 100% CPU busy-spin at `now_us`!).
    let wake = shaper
        .next_wakeup_us(now_us)
        .expect("wakeup expected for Toggle");
    assert!(
        wake > now_us,
        "next_wakeup_us must skip blocked Priority On and wait for Toggle; got wake={wake} vs now={now_us}"
    );
}

// ===========================================================================
// J4-2: enqueue_broadcast_inner must not coalesce across group_state_mutation barrier
// ===========================================================================

#[test]
fn j4_2_broadcast_coalescing_respects_group_mutation_barrier() {
    let mut cfg = StormShaperConfig::default();
    cfg.max_broadcast_queue = 3;
    let mut shaper = StormShaper::new(cfg);
    let now_us = 1_000_000u64;

    let on1 = make_groupcast_tx(0x2001, CLUSTER_ON_OFF, &[0x11, 0x01, 0x01]);
    let toggle = make_groupcast_tx(0x2001, CLUSTER_ON_OFF, &[0x11, 0x02, 0x02]);
    let on2 = make_groupcast_tx(0x2001, CLUSTER_ON_OFF, &[0x11, 0x03, 0x01]);
    let off3 = make_groupcast_tx(0x2001, CLUSTER_ON_OFF, &[0x11, 0x04, 0x00]);

    assert!(shaper.enqueue_broadcast_at(on1, now_us));
    assert!(shaper.enqueue_broadcast_at(toggle, now_us));
    // `on2` arrives AFTER `toggle`: must NOT coalesce into `on1` before `toggle`.
    assert!(shaper.enqueue_broadcast_at(on2, now_us));
    assert_eq!(shaper.queued_broadcast_count(), 3);

    // Queue is now full (`max_broadcast_queue = 3`) with `[on1, toggle, on2]`.
    // `off3` arrives after `toggle`: it CAN coalesce with `on2` (index >= barrier_start).
    assert!(shaper.enqueue_broadcast_at(off3, now_us));
    assert_eq!(shaper.queued_broadcast_count(), 3);

    // Full-queue rejection when there is NO matching entry after the barrier:
    let mut shaper2 = StormShaper::new(StormShaperConfig {
        max_broadcast_queue: 2,
        ..StormShaperConfig::default()
    });
    assert!(shaper2.enqueue_broadcast_at(
        make_groupcast_tx(0x2002, CLUSTER_ON_OFF, &[0x11, 0x01, 0x01]),
        now_us
    ));
    assert!(shaper2.enqueue_broadcast_at(
        make_groupcast_tx(0x2002, CLUSTER_ON_OFF, &[0x11, 0x02, 0x02]),
        now_us
    ));
    assert!(
        !shaper2.enqueue_broadcast_at(
            make_groupcast_tx(0x2002, CLUSTER_ON_OFF, &[0x11, 0x03, 0x00]),
            now_us
        ),
        "full queue must reject groupcast when only pre-barrier entries exist"
    );
}

// ===========================================================================
// J4-3: enqueue_unicast_with_options must respect same-cluster and cross-cluster barriers
// ===========================================================================

#[test]
fn j4_3_unicast_coalescing_respects_barriers() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let dst = 0x1234u16;

    // 1. Same-cluster non-coalesceable barrier: On -> Toggle -> On must keep 3 entries.
    assert!(shaper
        .enqueue_unicast_with_options(
            dst,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            true,
            30,
            vec![0x11, 0x01, 0x01],
        )
        .is_some());
    assert!(shaper
        .enqueue_unicast_with_options(
            dst,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            true,
            30,
            vec![0x11, 0x02, 0x02],
        )
        .is_some());
    assert!(shaper
        .enqueue_unicast_with_options(
            dst,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            true,
            30,
            vec![0x11, 0x03, 0x01],
        )
        .is_some());
    assert_eq!(
        shaper.queued_unicast_count(),
        3,
        "On after Toggle must not overwrite On before Toggle"
    );

    // 2. Cross-cluster state-mutating barrier: On -> MoveToLevelWithOnOff(0) -> On must keep 3 entries.
    let mut shaper2 = StormShaper::new(StormShaperConfig::default());
    assert!(shaper2
        .enqueue_unicast_with_options(
            dst,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            true,
            30,
            vec![0x11, 0x01, 0x01],
        )
        .is_some());
    assert!(shaper2
        .enqueue_unicast_with_options(
            dst,
            1,
            1,
            CLUSTER_LEVEL_CONTROL,
            PROFILE_HA,
            true,
            30,
            vec![
                0x11,
                0x02,
                ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
                0x00,
                0x00,
                0x00
            ],
        )
        .is_some());
    assert!(shaper2
        .enqueue_unicast_with_options(
            dst,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            true,
            30,
            vec![0x11, 0x03, 0x01],
        )
        .is_some());
    assert_eq!(
        shaper2.queued_unicast_count(),
        3,
        "On after MoveToLevelWithOnOff must not overwrite On before it"
    );

    // Draining confirms exact FIFO order: On(1), MoveToLevelWithOnOff, On(3).
    let mut order = Vec::new();
    let mut t = 1_000_000u64;
    for _ in 0..3 {
        for tx in shaper2.tick(t) {
            if let ScheduledTx::Unicast(u) = tx {
                order.push((u.cluster_id, u.payload[1], u.payload[2]));
            }
        }
        t += 500_000;
    }
    assert_eq!(
        order,
        vec![
            (CLUSTER_ON_OFF, 0x01, 0x01),
            (
                CLUSTER_LEVEL_CONTROL,
                0x02,
                ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF
            ),
            (CLUSTER_ON_OFF, 0x03, 0x01),
        ]
    );
}

// ===========================================================================
// J5-1 + S12-1: Zero-alloc export_direct_end_device_entry & sorted exports
// ===========================================================================

#[test]
fn j5_1_export_direct_end_device_entry_zero_alloc_and_sorted() {
    let mut host = make_host();
    let ed_hi = 0x0015_8D00_0000_0030u64;
    let rtr = 0x0015_8D00_0000_0020u64;
    let ed_lo = 0x0015_8D00_0000_0010u64;

    let mut snap = host.export_snapshot();
    snap.devices
        .push(snapshot_device(0x3003, ed_hi, true, false)); // sleepy ED
    snap.devices.push(snapshot_device(0x2002, rtr, false, true)); // router
    snap.devices
        .push(snapshot_device(0x1001, ed_lo, true, true)); // rx_on ED
    host.restore_snapshot(&snap);

    // Expected `export_device_entries()` order: [ed_lo (0), rtr (1), ed_hi (2)].
    assert_eq!(
        host.export_direct_end_device_entry(0),
        Some((0x1001, 0, true))
    );
    assert_eq!(
        host.export_direct_end_device_entry(1),
        Some((0x3003, 2, false))
    );
    assert_eq!(host.export_direct_end_device_entry(2), None);

    host.restore_incoming_aps_frame_counters(&[(ed_hi, 9), (ed_lo, 3)]);
    let aps_fcs = host.export_incoming_aps_frame_counters();
    assert_eq!(aps_fcs, vec![(ed_lo, 3), (ed_hi, 9)]);

    let exported = host.export_snapshot();
    let ieees: Vec<u64> = exported.devices.iter().map(|d| d.ieee_addr).collect();
    assert_eq!(ieees, vec![ed_lo, rtr, ed_hi]);
}

// ===========================================================================
// J7-1 + S11-3: MacSrcMatchExtEntries removal uses big-endian IEEE bytes
// ===========================================================================

#[test]
fn j7_1_address_conflict_src_match_ext_remove_uses_big_endian() {
    let mut host = make_host();
    let child_short = 0x4455u16;
    let child_ieee = 0x0102_0304_0506_0708u64;
    let reporter_short = 0x2222u16;
    let reporter_ieee = 0x0015_8D00_AAAA_BBBBu64;

    let mut snap = host.export_snapshot();
    snap.devices
        .push(snapshot_device(child_short, child_ieee, true, true)); // non-sleepy direct child
    snap.devices
        .push(snapshot_device(reporter_short, reporter_ieee, false, true));
    host.restore_snapshot(&snap);

    // Queue a stale indirect frame for child_ieee so the address-conflict branch clears it.
    host.enqueue_indirect_tx_at(child_ieee, vec![0x01, 0x02, 0x03, 0x04], 1_000);
    let _ = host.tick(1_000);

    let mut status_cmd = vec![NWK_CMD_NETWORK_STATUS, NWK_STATUS_ADDRESS_CONFLICT];
    status_cmd.extend_from_slice(&child_short.to_le_bytes());
    let rx = build_secured_nwk_rx(
        Addr::Short(reporter_short),
        Addr::Short(COORD_SHORT),
        reporter_short,
        COORD_SHORT,
        reporter_ieee,
        Some(reporter_ieee),
        NwkFrameType::Command,
        1,
        10,
        &status_cmd,
    );
    let _ = host.handle_spinel_rx(&rx, 2_000).unwrap();

    let tx_frames = host.tick(2_000);
    let mut saw_be_ext_remove = false;
    let mut saw_le_ext_remove = false;
    for raw in &tx_frames {
        if let Ok(sp) = decode_spinel_frame(raw) {
            if sp.cmd == SpinelCmd::PropValueRemove
                && sp.prop == Some(SpinelProp::MacSrcMatchExtEntries)
            {
                if sp.payload == child_ieee.to_be_bytes() {
                    saw_be_ext_remove = true;
                }
                if sp.payload == child_ieee.to_le_bytes() {
                    saw_le_ext_remove = true;
                }
            }
        }
    }
    assert!(
        saw_be_ext_remove,
        "MacSrcMatchExtEntries remove must use big-endian IEEE bytes"
    );
    assert!(
        !saw_le_ext_remove,
        "MacSrcMatchExtEntries remove must NOT use little-endian IEEE bytes"
    );
}

// ===========================================================================
// J7-2 + S12-3: Roamed child fallback route & sorted ZDO assoc_dev page
// ===========================================================================

#[test]
fn j7_2_s12_3_roamed_child_seeds_route_and_assoc_dev_page_is_sorted() {
    let mut host = make_host();
    let router_short = 0x2000u16;
    let router_ieee = 0x0015_8D00_2000_0001u64;
    let child_short = 0x3333u16;
    let child_ieee = 0x0015_8D00_3333_0001u64;

    let mut snap = host.export_snapshot();
    snap.devices
        .push(snapshot_device(router_short, router_ieee, false, true));
    snap.devices
        .push(snapshot_device(child_short, child_ieee, true, true));
    for &(s, ieee) in &[
        (0x5555u16, 0x0015_8D00_5555_0001u64),
        (0x1111u16, 0x0015_8D00_1111_0001u64),
        (0x4444u16, 0x0015_8D00_4444_0001u64),
    ] {
        snap.devices.push(snapshot_device(s, ieee, true, true));
    }
    host.restore_snapshot(&snap);

    // Send a ZDO IEEE_addr_req (extended, start_index=0) from `child_short` via `router_short`
    // (simulating `child_short` having roamed behind `router_short`).
    let mut aps = [0u8; 32];
    let hdr_len =
        ApsHeader::zdo(ApsDeliveryMode::Unicast, ZDO_IEEE_ADDR_REQ, 1, false).encode_into(&mut aps);
    // [tsn=1, nwk=0x0000, req_type=1 (ext), start=0]
    aps[hdr_len..hdr_len + 5].copy_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00]);

    let rx = build_secured_nwk_rx(
        Addr::Short(router_short),
        Addr::Short(COORD_SHORT),
        child_short,
        COORD_SHORT,
        router_ieee,
        Some(child_ieee),
        NwkFrameType::Data,
        2,
        20,
        &aps[..hdr_len + 5],
    );
    let _ = host.handle_spinel_rx(&rx, 5_000).unwrap();

    // 1. `child_short` was evicted as direct child and seeded with fallback source route `[router_short]`.
    assert_eq!(
        host.source_routes().get_relays(child_short),
        Some(&[router_short][..])
    );

    // 2. Remaining EndDevices `[0x1111, 0x4444, 0x5555]` appear sorted in the ZDO IEEE_addr_rsp.
    let tx_frames = host.tick(5_000);
    let mut found_sorted_assoc = false;
    for raw in &tx_frames {
        let Ok(sp) = decode_spinel_frame(raw) else {
            continue;
        };
        if sp.prop != Some(SpinelProp::StreamRaw) {
            continue;
        }
        let Ok(mac) = parse_frame(sp.payload) else {
            continue;
        };
        let Ok(dec) = decrypt_nwk_frame(mac.payload, &NWK_KEY, None) else {
            continue;
        };
        let Ok((rsp_aps, aps_hdr_len)) = ApsHeader::parse(&dec.payload) else {
            continue;
        };
        if rsp_aps.cluster_id == Some(0x8001) {
            let zdo = &dec.payload[aps_hdr_len..];
            // ZDO IEEE_addr_rsp: [tsn, status, ieee(8), nwk(2), num_assoc, start_idx, shorts...]
            assert_eq!(zdo[1], 0x00);
            let num_assoc = zdo[12] as usize;
            assert_eq!(num_assoc, 3);
            let shorts: Vec<u16> = zdo[14..14 + num_assoc * 2]
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            assert_eq!(shorts, vec![0x1111, 0x4444, 0x5555]);
            found_sorted_assoc = true;
        }
    }
    assert!(
        found_sorted_assoc,
        "expected ZDO IEEE_addr_rsp with sorted assoc list"
    );
}

// ===========================================================================
// J8-1: tick_tclk_timeouts buffers Leave in indirect_tx_queue for direct sleepy child
// ===========================================================================

#[test]
fn j8_1_tclk_timeout_buffers_leave_indirectly_for_sleepy_direct_child() {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.max_end_device_children = 4;
    let mut host = ZigbeeHost::new(cfg);
    host.permit_join(60, 1_000);
    let sed_ieee = 0x0015_8D00_CAFE_0001u64;

    // Associate a direct sleepy child (`capability = 0x80`: allocate_addr=1, rx_on_when_idle=0).
    let mut assoc_psdu = [0u8; MAX_PSDU_LEN];
    let assoc_len = build_frame(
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
            seq_num: Some(1),
            dst_pan_id: Some(PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: Some(0xFFFF),
            src_addr: Addr::Extended(sed_ieee),
            aux_security: None,
            header_ies: &[],
            payload: &[MAC_CMD_ASSOC_REQ, 0x80],
        },
        &mut assoc_psdu,
    )
    .unwrap();
    let ev = host
        .handle_spinel_rx(&wrap_psdu_spinel(&assoc_psdu[..assoc_len]), 10_000)
        .unwrap();
    let sed_short = match ev {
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
    assert!(host.is_sleepy_direct_neighbor(sed_short));
    let _ = host.tick(10_000);
    // Drain the association response + Transport-Key via 2 MAC Data Requests.
    for seq in 2..=3u8 {
        let poll = build_mac_data_request(Addr::Extended(sed_ieee), seq);
        let t = 20_000 + u64::from(seq) * 1_000;
        let _ = host.handle_spinel_rx(&poll, t).unwrap();
        let _ = host.tick(t);
    }
    assert_eq!(host.indirect_tx_len(sed_ieee), 0);

    // Advance past BDB TCLK join timeout (15s + margin) without TCLK verification.
    let timeout_us = 20_000_000u64;
    let imm = host.tick(timeout_us);

    // 1. Device state was purged, and the eviction `Leave` is buffered in `indirect_tx_queue`.
    assert!(host.ieee_to_short(sed_ieee).is_none());
    assert_eq!(
        host.indirect_tx_len(sed_ieee),
        1,
        "eviction Leave must be buffered in indirect_tx_queue for sleepy child"
    );

    // 2. Immediate TX must contain MacSrcMatchShortEntries + MacSrcMatchExtEntries inserts.
    let mut saw_short_ins = false;
    let mut saw_ext_ins = false;
    for raw in &imm {
        if let Ok(sp) = decode_spinel_frame(raw) {
            if sp.cmd == SpinelCmd::PropValueInsert {
                if sp.prop == Some(SpinelProp::MacSrcMatchShortEntries)
                    && sp.payload == sed_short.to_le_bytes()
                {
                    saw_short_ins = true;
                }
                if sp.prop == Some(SpinelProp::MacSrcMatchExtEntries)
                    && sp.payload == sed_ieee.to_be_bytes()
                {
                    saw_ext_ins = true;
                }
            }
        }
    }
    assert!(saw_short_ins, "expected MacSrcMatchShortEntries insert");
    assert!(saw_ext_ins, "expected MacSrcMatchExtEntries insert");

    // 3. When the SED polls using its short address, it receives the encrypted NWK Leave!
    let poll_short = build_mac_data_request(Addr::Short(sed_short), 4);
    let _ = host
        .handle_spinel_rx(&poll_short, timeout_us + 50_000)
        .unwrap();
    let drained = host.tick(timeout_us + 50_000);
    let mut delivered_leave = false;
    for raw in &drained {
        let Ok(sp) = decode_spinel_frame(raw) else {
            continue;
        };
        if sp.prop != Some(SpinelProp::StreamRaw) {
            continue;
        }
        let Ok(mac) = parse_frame(sp.payload) else {
            continue;
        };
        if let Ok(dec) = decrypt_nwk_frame(mac.payload, &NWK_KEY, None) {
            if dec.header.frame_ctrl.frame_type == NwkFrameType::Command
                && dec.payload.first() == Some(&0x04)
            {
                delivered_leave = true;
            }
        }
    }
    assert!(
        delivered_leave,
        "SED poll must receive the buffered NWK Leave"
    );
    assert_eq!(host.indirect_tx_len(sed_ieee), 0);
}

// ===========================================================================
// S11-1: Unauthenticated TC-rejoin spoofing rx_on=1 for sleepy child uses bounded indirect path
// ===========================================================================

#[test]
fn s11_1_unsecured_rejoin_spoofing_rx_on_for_sleepy_child_uses_bounded_indirect() {
    let mut host = make_host();
    let sed_short = 0x5151u16;
    let sed_ieee = 0x0015_8D00_5151_0001u64;
    let mut snap = host.export_snapshot();
    let mut dev = snapshot_device(sed_short, sed_ieee, true, false); // direct sleepy child
    dev.link_key = Some([0xAB; 16]);
    snap.devices.push(dev);
    host.restore_snapshot(&snap);
    // permit_join is CLOSED (default).

    // Build an unsecured NWK Rejoin Request claiming `rx_on_when_idle = 1` (bit 3 = 1 -> 0x88)
    // for the existing direct sleepy child `sed_ieee`.
    let rejoin_payload = build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x88 });
    let mut fcf = NwkFrameControl::command_secured();
    fcf.security = false;
    fcf.src_ieee = true;
    let nwk_hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: COORD_SHORT,
        src_addr: sed_short,
        radius: 1,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: Some(sed_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let mut nwk_bytes = nwk_hdr.encode();
    nwk_bytes.extend_from_slice(&rejoin_payload);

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
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(1),
            dst_pan_id: Some(PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr: Addr::Short(sed_short),
            aux_security: None,
            header_ies: &[],
            payload: &nwk_bytes,
        },
        &mut psdu,
    )
    .unwrap();

    let ev = host
        .handle_spinel_rx(&wrap_psdu_spinel(&psdu[..len]), 100_000)
        .unwrap();
    assert!(matches!(
        ev,
        HostEvent::RejoinResponded {
            device_ieee,
            status: MAC_ASSOC_STATUS_SUCCESS,
            ..
        } if device_ieee == sed_ieee
    ));

    // Both Rejoin Response and Transport-Key must be queued indirectly (not blasted immediately).
    assert_eq!(
        host.indirect_tx_len(sed_ieee),
        2,
        "both Rejoin Response and Transport-Key must use bounded indirect queue for sleepy target"
    );
    let imm = host.tick(100_000);
    let raw_stream_count = imm
        .iter()
        .filter_map(|f| decode_spinel_frame(f).ok())
        .filter(|sp| sp.prop == Some(SpinelProp::StreamRaw))
        .count();
    assert_eq!(
        raw_stream_count, 0,
        "no immediate StreamRaw should be sent to a direct sleepy child"
    );
}
