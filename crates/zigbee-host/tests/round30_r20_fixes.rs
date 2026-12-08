//! Targeted regression tests for Round 20 consolidated audit fixes
//! (`Y1-1`, `Y1-2`, `Y2-1`, `Y2-2`, `Y3-1`..`Y3-4`, `Y4-3`, `Y4-4`, `Y8-1`,
//!  `Y9-1`..`Y9-5`, `Y11-1`..`Y11-6`, `Y12-1`, `Y12-2`).

#![forbid(unsafe_code)]

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    build_zcl_on_off, derive_key_verify_hash, ApsDeliveryMode, DeviceAnnce, OnOffCmd,
    UpdateDeviceCommand, UpdateDeviceStatus, VerifyKeyCommand, CLUSTER_LEVEL_CONTROL,
    CLUSTER_ON_OFF, PROFILE_HA, REQUEST_KEY_TYPE_TC_LINK_KEY, ZDO_DEVICE_ANNCE, ZDO_NODE_DESC_REQ,
    ZDO_PARENT_ANNCE, ZDO_PARENT_ANNCE_RSP,
};
use zigbee_host::nwk::{
    build_link_status_cmd, build_rejoin_request_cmd, LinkStatusEntry, RejoinRequestCmd,
    NWK_BROADCAST_ALL, NWK_BROADCAST_RX_ON_IDLE, NWK_PASSIVE_ACK_TIMEOUT_US,
    NWK_STATUS_ADDRESS_CONFLICT,
};
use zigbee_host::storm_shaper::{StormShaper, StormShaperConfig};
use zigbee_host::{
    decrypt_nwk_frame, encrypt_nwk_frame, ApsHeader, ApsZclError, HostError, HostEvent,
    NwkAuxSecHeader, NwkFrameControl, NwkFrameType, NwkHeader, ZigbeeHost, ZigbeeHostConfig,
    MAC_ASSOC_STATUS_PAN_ACCESS_DENIED, MAC_ASSOC_STATUS_PAN_AT_CAPACITY, MAC_ASSOC_STATUS_SUCCESS,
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
const MAX_PENDING_TCLK: usize = 64;

fn make_host() -> ZigbeeHost {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.max_end_device_children = 8;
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

fn extract_stream_raw_tx(frames: &[Vec<u8>]) -> Vec<Vec<u8>> {
    frames
        .iter()
        .filter_map(|f| {
            let sp = decode_spinel_frame(f).ok()?;
            (sp.cmd == SpinelCmd::PropValueSet && sp.prop == Some(SpinelProp::StreamRaw))
                .then(|| sp.payload.to_vec())
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn build_secured_nwk_rx(
    mac_src: Addr,
    mac_dst: Addr,
    nwk_src: u16,
    nwk_dst: u16,
    aux_src_ieee: u64,
    nwk_src_ieee: Option<u64>,
    frame_type: NwkFrameType,
    radius: u8,
    nwk_seq: u8,
    nwk_fc: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut fcf = match frame_type {
        NwkFrameType::Data => NwkFrameControl::data_secured(),
        NwkFrameType::Command => NwkFrameControl::command_secured(),
    };
    fcf.src_ieee = nwk_src_ieee.is_some();
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: nwk_dst,
        src_addr: nwk_src,
        radius,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: nwk_src_ieee,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, aux_src_ieee, 0);
    let enc = encrypt_nwk_frame(&hdr, &aux, payload, &NWK_KEY).unwrap();
    let src_mode = match mac_src {
        Addr::Short(_) => AddrMode::Short,
        Addr::Extended(_) => AddrMode::Extended,
        Addr::None => AddrMode::None,
    };
    let dst_mode = match mac_dst {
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
                ack_request: false,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: dst_mode,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: src_mode,
            },
            seq_num: Some(nwk_seq),
            dst_pan_id: Some(PAN_ID),
            dst_addr: mac_dst,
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

fn build_unsecured_nwk_rejoin_rx(
    src_short: u16,
    device_ieee: u64,
    capability: u8,
    seq: u8,
) -> Vec<u8> {
    let mut fcf = NwkFrameControl::command_secured();
    fcf.security = false;
    fcf.src_ieee = true;
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: COORD_SHORT,
        src_addr: src_short,
        radius: 1,
        seq_num: seq,
        dst_ieee: None,
        src_ieee: Some(device_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let mut nwk = hdr.encode();
    nwk.extend_from_slice(&build_rejoin_request_cmd(&RejoinRequestCmd { capability }));
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(
        &FrameBuilder {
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
            seq_num: Some(seq),
            dst_pan_id: Some(PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr: Addr::Short(src_short),
            aux_security: None,
            header_ies: &[],
            payload: &nwk,
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_spinel(&psdu[..len])
}

fn build_mac_assoc_req_rx(device_ieee: u64, capability: u8, seq: u8) -> Vec<u8> {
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
            src_addr: Addr::Extended(device_ieee),
            aux_security: None,
            header_ies: &[],
            payload: &[MAC_CMD_ASSOC_REQ, capability],
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_spinel(&psdu[..len])
}

fn build_mac_data_req_rx(src: Addr, seq: u8) -> Vec<u8> {
    let src_mode = match src {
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
                src_addr_mode: src_mode,
            },
            seq_num: Some(seq),
            dst_pan_id: Some(PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr: src,
            aux_security: None,
            header_ies: &[],
            payload: &[MAC_CMD_DATA_REQ],
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_spinel(&psdu[..len])
}

fn seed_router_neighbor(
    host: &mut ZigbeeHost,
    short: u16,
    ieee: u64,
    include_coord_cost: bool,
    nwk_fc: u32,
    now_us: u64,
) {
    let entries: Vec<LinkStatusEntry> = if include_coord_cost {
        vec![LinkStatusEntry {
            neighbor_addr: COORD_SHORT,
            incoming_cost: 1,
            outgoing_cost: 1,
        }]
    } else {
        vec![]
    };
    let ls = build_link_status_cmd(&entries, true, true);
    let rx = build_secured_nwk_rx(
        Addr::Short(short),
        Addr::Short(0xFFFF),
        short,
        NWK_BROADCAST_RX_ON_IDLE,
        ieee,
        None,
        NwkFrameType::Command,
        1,
        (nwk_fc & 0xFF) as u8,
        nwk_fc,
        &ls,
    );
    host.handle_spinel_rx(&rx, now_us).unwrap();
}

/// Y1-1 / Y1-2: RouteFailover must NOT drop a single source route to direct 1-hop when
/// the destination neighbor has `outgoing_cost == 0` (asymmetric/unverified link).
#[test]
fn r20_y1_2_route_failover_preserves_source_route_when_outgoing_cost_zero() {
    let mut host = make_host();
    let dst = 0x2222u16;
    let dst_ieee = 0x0015_8D00_0020_2222u64;
    let relay = 0x1111u16;
    host.import_backup_device(dst, dst_ieee, None);
    // Link Status without coordinator entry seeds neighbor with outgoing_cost == 0.
    seed_router_neighbor(&mut host, dst, dst_ieee, false, 1, 1_000);
    assert_eq!(host.neighbors().get(dst).unwrap().outgoing_cost, 0);
    host.seed_source_route(dst, &[relay], 1_000);
    assert_eq!(host.source_routes().get_relays(dst), Some(&[relay][..]));

    // Enqueue a unicast with ACK requested and let it retry until RouteFailover fires.
    assert!(host.enqueue_unicast(dst, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, vec![0x11, 1, 0x01]));
    let mut t = 10_000u64;
    for _ in 0..8 {
        let _ = host.tick(t);
        t += 2_000_000;
    }
    assert_eq!(
        host.source_routes().get_relays(dst),
        Some(&[relay][..]),
        "Y1-2: RouteFailover with outgoing_cost==0 must keep primary source route when no backup exists"
    );
}

/// Y2-1 & Y2-2: Incoming relayed broadcast excludes `nwk_header.src_addr` from passive-ack
/// expected relayers; `rotate_network_key` clears pending `delayed_broadcast_relays`.
#[test]
fn r20_y2_1_y2_2_broadcast_excludes_originator_and_rotate_clears_delayed_relays() {
    let mut host = make_host();
    let orig = 0x1111u16;
    let orig_ieee = 0x0015_8D00_0020_1111u64;
    let relayer = 0x2222u16;
    let relayer_ieee = 0x0015_8D00_0020_2222u64;
    host.import_backup_device(orig, orig_ieee, None);
    host.import_backup_device(relayer, relayer_ieee, None);
    seed_router_neighbor(&mut host, orig, orig_ieee, true, 1, 1_000);
    seed_router_neighbor(&mut host, relayer, relayer_ieee, true, 1, 1_000);

    // Relayer 0x2222 relays a broadcast originated by 0x1111. Both 0x2222 (mac_src) and
    // 0x1111 (nwk_src) must be excluded from expected_relayers -> zero passive-ack retries.
    let aps = ApsHeader::zdo(ApsDeliveryMode::Broadcast, 0x0036, 1, false).encode();
    let rx = build_secured_nwk_rx(
        Addr::Short(relayer),
        Addr::Short(0xFFFF),
        orig,
        NWK_BROADCAST_RX_ON_IDLE,
        relayer_ieee,
        None,
        NwkFrameType::Data,
        5,
        10,
        2,
        &aps,
    );
    host.handle_spinel_rx(&rx, 10_000).unwrap();
    // Flush the jittered relay once (within 64ms).
    let relay_tx = extract_stream_raw_tx(&host.tick(100_000));
    assert_eq!(relay_tx.len(), 1, "initial delayed broadcast relay emitted");
    // Advance past passive-ack timeout: must NOT emit passive-ack retry waiting for `orig`.
    let retry_tx = extract_stream_raw_tx(&host.tick(100_000 + NWK_PASSIVE_ACK_TIMEOUT_US + 50_000));
    assert!(
        retry_tx.is_empty(),
        "Y2-1: originator nwk_src must be excluded from passive-ack expected relayers"
    );

    // Y2-2: Queue a second delayed broadcast relay, then rotate network key BEFORE jitter fires.
    let rx2 = build_secured_nwk_rx(
        Addr::Short(relayer),
        Addr::Short(0xFFFF),
        orig,
        NWK_BROADCAST_RX_ON_IDLE,
        relayer_ieee,
        None,
        NwkFrameType::Data,
        5,
        11,
        3,
        &aps,
    );
    host.handle_spinel_rx(&rx2, 2_000_000).unwrap();
    let new_key = [0xA5u8; 16];
    let _switch = host.rotate_network_key(new_key, 1).unwrap();
    let after_rotate_tx = extract_stream_raw_tx(&host.tick(2_100_000));
    assert!(
        after_rotate_tx.is_empty(),
        "Y2-2: rotate_network_key must clear queued delayed_broadcast_relays"
    );
}

/// Y3-1 & Y3-2: Sleepy child with 2+ non-denied queued frames still gets closed-PJ TC rejoin
/// response; pruning expired indirect entries to empty emits `MacSrcMatch` remove.
#[test]
fn r20_y3_1_y3_2_sed_closed_pj_rejoin_and_pruned_src_match_remove() {
    let mut host = make_host();
    let sed_short = 0x3333u16;
    let sed_ieee = 0x0015_8D00_0020_3333u64;
    let tclk = [0x42u8; 16];
    host.import_backup_device(sed_short, sed_ieee, Some(tclk));
    assert!(host.mark_backup_end_device(sed_short, false));
    let _ = host.tick(1_000);

    // Queue 2 non-denied indirect frames for the sleepy child.
    host.enqueue_indirect_tx_at(sed_ieee, vec![0x61, 0x88, 1, 2, 3, 4, 5], 10_000);
    host.enqueue_indirect_tx_at(sed_ieee, vec![0x61, 0x88, 2, 2, 3, 4, 5], 10_000);
    let _ = host.tick(10_000);
    assert_eq!(host.indirect_tx_len(sed_ieee), 2);

    // Closed-PJ unsecured TC rejoin from known sleepy child -> must enqueue Rejoin Response + Transport-Key.
    let rejoin_rx = build_unsecured_nwk_rejoin_rx(sed_short, sed_ieee, 0x80, 1);
    let ev = host.handle_spinel_rx(&rejoin_rx, 20_000).unwrap();
    assert_eq!(
        ev,
        HostEvent::RejoinResponded {
            device_ieee: sed_ieee,
            assigned_short: sed_short,
            status: MAC_ASSOC_STATUS_SUCCESS,
            secured: false,
        }
    );
    assert_eq!(
        host.indirect_tx_len(sed_ieee),
        4,
        "Y3-1: closed-PJ TC rejoin must enqueue Rejoin Response + Transport-Key alongside 2 non-denied frames"
    );

    // Y3-2: SED has an expired indirect frame; closed-PJ denied rejoin prunes it to
    // empty and refuses to enqueue -> must emit MacSrcMatch remove.
    let ghost_short = 0x3344u16;
    let ghost_ieee = 0x0015_8D00_0020_3344u64;
    host.import_backup_device(ghost_short, ghost_ieee, None);
    host.set_allow_rejoins_with_well_known_key(false);
    host.enqueue_indirect_tx_at(ghost_ieee, vec![0x61, 0x88, 9, 2, 3, 4, 5], 10_000);
    let _ = host.tick(10_000);
    // Advance past MAC_TRANSACTION_PERSISTENCE_TIME_US (8s) without ticking expiry first.
    let deny_rx = build_unsecured_nwk_rejoin_rx(ghost_short, ghost_ieee, 0x80, 2);
    host.handle_spinel_rx(&deny_rx, 20_000_000).unwrap();
    let frames = host.tick(20_000_000);
    let removed_ext = frames.iter().any(|f| {
        decode_spinel_frame(f).is_ok_and(|sp| {
            sp.cmd == SpinelCmd::PropValueRemove
                && sp.prop == Some(SpinelProp::MacSrcMatchExtEntries)
        })
    });
    assert!(
        removed_ext,
        "Y3-2: pruning expired indirect queue to empty without re-enqueue must emit MacSrcMatch remove"
    );
}

/// Y12-1: Multi-hop Device_annce with new short cleans up direct-child membership.
#[test]
fn r20_y12_1_multihop_device_annce_new_short_clears_direct_child() {
    let mut host = make_host();
    host.permit_join(60, 1_000);

    let child_short = 0x4455u16;
    let child_new_short = 0x4456u16;
    let child_ieee = 0x0015_8D00_0020_4455u64;
    let router_short = 0x4400u16;
    let router_ieee = 0x0015_8D00_0020_4400u64;
    host.import_backup_device(child_short, child_ieee, None);
    host.import_backup_device(router_short, router_ieee, None);
    assert!(host.mark_backup_end_device(child_short, false));
    assert!(host.is_sleepy_direct_neighbor(child_short));

    let annce = DeviceAnnce {
        tsn: 1,
        nwk_addr: child_new_short,
        ieee_addr: child_ieee,
        capability: 0x80, // RFD sleepy
    };
    let mut annce_aps =
        ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
    annce_aps.extend_from_slice(&annce.encode());
    // Relayed by router_short (multi-hop: mac_src = router_short != child_new_short) while PJ is open.
    let annce_rx = build_secured_nwk_rx(
        Addr::Short(router_short),
        Addr::Short(0xFFFF),
        child_new_short,
        NWK_BROADCAST_ALL,
        router_ieee,
        Some(child_ieee),
        NwkFrameType::Data,
        5,
        2,
        1,
        &annce_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&annce_rx, 20_000).unwrap(),
        HostEvent::DeviceAnnounced(annce)
    );
    let snap = host.export_snapshot();
    assert!(
        !snap
            .devices
            .iter()
            .any(|d| d.ieee_addr == child_ieee && d.is_end_device),
        "Y12-1: multi-hop Device_annce with new short must remove direct end_device_children entry"
    );
}

/// Y8-1: Oversized PSDU (> MAX_PSDU_LEN) is rejected on enqueue without panicking on poll.
#[test]
fn r20_y8_1_oversized_indirect_tx_rejected_without_panic() {
    let mut host = make_host();
    let sed_short = 0x5555u16;
    let sed_ieee = 0x0015_8D00_0020_5555u64;
    host.import_backup_device(sed_short, sed_ieee, None);
    host.enqueue_indirect_tx_at(sed_ieee, vec![0xAAu8; MAX_PSDU_LEN + 5], 10_000);
    assert_eq!(
        host.indirect_tx_len(sed_ieee),
        0,
        "Y8-1: oversized PSDU must be rejected at enqueue time"
    );
    let poll_rx = build_mac_data_req_rx(Addr::Extended(sed_ieee), 1);
    let ev = host.handle_spinel_rx(&poll_rx, 20_000).unwrap();
    assert_eq!(
        ev,
        HostEvent::IndirectPoll {
            device_ieee: sed_ieee,
            frame_sent: false
        }
    );
}

/// Y9-1, Y9-2, Y9-3: FC-only DeviceRecord not treated as known; DeviceLeft spoofed short
/// rejected; secured rejoin as RFD for known router rejected even with spoofed src_addr.
#[test]
fn r20_y9_1_y9_2_y9_3_security_guards() {
    let mut host = make_host();

    // Y9-1: Unknown device sends Device_annce while Permit-Join is closed -> seeds FC-only record
    // (no short, no link_key). Subsequent secured NWK Rejoin while PJ closed MUST be denied.
    let stranger_short = 0x6111u16;
    let stranger_ieee = 0x0015_8D00_0020_6111u64;
    let annce = DeviceAnnce {
        tsn: 1,
        nwk_addr: stranger_short,
        ieee_addr: stranger_ieee,
        capability: 0x8E,
    };
    let mut annce_aps =
        ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
    annce_aps.extend_from_slice(&annce.encode());
    let annce_rx = build_secured_nwk_rx(
        Addr::Short(stranger_short),
        Addr::Short(0xFFFF),
        stranger_short,
        NWK_BROADCAST_ALL,
        stranger_ieee,
        Some(stranger_ieee),
        NwkFrameType::Data,
        1,
        1,
        1,
        &annce_aps,
    );
    let _ = host.handle_spinel_rx(&annce_rx, 10_000).unwrap();
    assert_eq!(host.short_to_ieee(stranger_short), None);

    let rejoin_req = build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x8E });
    let rejoin_rx = build_secured_nwk_rx(
        Addr::Short(stranger_short),
        Addr::Short(COORD_SHORT),
        stranger_short,
        COORD_SHORT,
        stranger_ieee,
        Some(stranger_ieee),
        NwkFrameType::Command,
        1,
        2,
        2,
        &rejoin_req,
    );
    let ev = host.handle_spinel_rx(&rejoin_rx, 20_000).unwrap();
    assert_eq!(
        ev,
        HostEvent::RejoinResponded {
            device_ieee: stranger_ieee,
            assigned_short: 0xFFFF,
            status: MAC_ASSOC_STATUS_PAN_ACCESS_DENIED,
            secured: true,
        },
        "Y9-1: FC-only DeviceRecord must not be treated as a known joined device"
    );

    // Y9-2: Update-Device(DeviceLeft) with wrong device_short for a verified-TCLK device is rejected.
    let victim_short = 0x6222u16;
    let victim_ieee = 0x0015_8D00_0020_6222u64;
    let victim_key = [0x33u8; 16];
    host.import_backup_device(victim_short, victim_ieee, Some(victim_key));
    let ev_left = host
        .handle_update_device(
            0x6999,
            UpdateDeviceCommand {
                device_ieee: victim_ieee,
                device_short: 0x6223, // spoofed wrong short
                status: UpdateDeviceStatus::DeviceLeft,
            },
            30_000,
        )
        .unwrap();
    assert_eq!(ev_left, HostEvent::IgnoredMacFrame(FrameType::Data));
    assert_eq!(
        host.device_link_key(victim_ieee),
        victim_key,
        "Y9-2: spoofed short in Update-Device(DeviceLeft) must not purge verified-TCLK victim"
    );

    // Y9-3: Known router sending secured NWK Rejoin with is_ffd=false and spoofed src_addr is denied.
    let rtr_short = 0x6333u16;
    let rtr_ieee = 0x0015_8D00_0020_6333u64;
    host.import_backup_device(rtr_short, rtr_ieee, None);
    seed_router_neighbor(&mut host, rtr_short, rtr_ieee, true, 1, 30_000);
    let rfd_rejoin = build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x80 });
    let rfd_rejoin_rx = build_secured_nwk_rx(
        Addr::Short(0x6334), // spoofed src_addr != rtr_short
        Addr::Short(COORD_SHORT),
        0x6334,
        COORD_SHORT,
        rtr_ieee,
        Some(rtr_ieee),
        NwkFrameType::Command,
        1,
        3,
        2,
        &rfd_rejoin,
    );
    let ev_rtr = host.handle_spinel_rx(&rfd_rejoin_rx, 40_000).unwrap();
    assert_eq!(
        ev_rtr,
        HostEvent::RejoinResponded {
            device_ieee: rtr_ieee,
            assigned_short: 0xFFFF,
            status: MAC_ASSOC_STATUS_PAN_ACCESS_DENIED,
            secured: true,
        },
        "Y9-3: known router cannot downgrade to RFD via spoofed src_addr in secured rejoin"
    );
}

/// Y11-1, Y11-2, Y11-3: Pending join capacity refuses 65th join; unsecured rejoin arms join
/// timeout; 1-hop Device_annce cannot hijack short address when PJ closed or device has TCLK.
#[test]
fn r20_y11_1_y11_2_y11_3_pending_join_cap_and_1hop_annce_guard() {
    let mut host = make_host();
    host.permit_join(120, 1_000);

    // Y11-1: Fill pending_join_timeouts to MAX_PENDING_TCLK (64) via Update-Device(StandardUnsecuredJoin).
    for i in 0..MAX_PENDING_TCLK {
        let ieee = 0x0015_8D00_0070_0001u64 + i as u64;
        let short = 0x7001u16 + i as u16;
        let ev = host
            .handle_update_device(
                0x1111,
                UpdateDeviceCommand {
                    device_ieee: ieee,
                    device_short: short,
                    status: UpdateDeviceStatus::StandardUnsecuredJoin,
                },
                10_000 + i as u64,
            )
            .unwrap();
        assert!(matches!(ev, HostEvent::UpdateDevice { .. }));
    }
    // 65th Update-Device(StandardUnsecuredJoin) must be ignored (no eviction of earlier joins).
    let extra_ieee = 0x0015_8D00_0070_9999u64;
    let ev65 = host
        .handle_update_device(
            0x1111,
            UpdateDeviceCommand {
                device_ieee: extra_ieee,
                device_short: 0x7999,
                status: UpdateDeviceStatus::StandardUnsecuredJoin,
            },
            20_000,
        )
        .unwrap();
    assert_eq!(
        ev65,
        HostEvent::IgnoredMacFrame(FrameType::Data),
        "Y11-1: 65th unsecured join must be refused when pending_join_timeouts is at capacity"
    );

    // 65th unsecured NWK rejoin must return PAN_AT_CAPACITY.
    let rejoin65 = build_unsecured_nwk_rejoin_rx(0x7998, extra_ieee, 0x8E, 1);
    let ev_r65 = host.handle_spinel_rx(&rejoin65, 30_000).unwrap();
    assert_eq!(
        ev_r65,
        HostEvent::RejoinResponded {
            device_ieee: extra_ieee,
            assigned_short: 0xFFFF,
            status: MAC_ASSOC_STATUS_PAN_AT_CAPACITY,
            secured: false,
        }
    );

    // Y11-2: On a fresh host with PJ open, unknown unsecured NWK rejoin arms pending_join_timeout
    // and gets evicted after 15 s if TCLK is never completed.
    let mut host2 = make_host();
    host2.permit_join(60, 1_000);
    let new_ieee = 0x0015_8D00_0071_0001u64;
    let rejoin_new = build_unsecured_nwk_rejoin_rx(0x7101, new_ieee, 0x8E, 1);
    let ev_new = host2.handle_spinel_rx(&rejoin_new, 10_000).unwrap();
    assert_eq!(
        ev_new,
        HostEvent::RejoinResponded {
            device_ieee: new_ieee,
            assigned_short: 0x7101,
            status: MAC_ASSOC_STATUS_SUCCESS,
            secured: false,
        }
    );
    let _ = host2.tick(10_000);
    // Advance past 15s BDB_TC_NODE_JOIN_TIMEOUT_US -> must emit NWK Leave for new_ieee.
    let leave_frames = extract_stream_raw_tx(&host2.tick(16_000_000));
    assert!(
        !leave_frames.is_empty(),
        "Y11-2: unsecured NWK rejoin for unknown device must arm 15s pending_join_timeout"
    );

    // Y11-3: 1-hop Device_annce with new short for verified-TCLK device is rejected even with PJ open.
    let tclk_short = 0x7200u16;
    let tclk_ieee = 0x0015_8D00_0072_0001u64;
    host2.import_backup_device(tclk_short, tclk_ieee, Some([0x55u8; 16]));
    let hijack_annce = DeviceAnnce {
        tsn: 1,
        nwk_addr: 0x7201,
        ieee_addr: tclk_ieee,
        capability: 0x8E,
    };
    let mut hijack_aps =
        ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
    hijack_aps.extend_from_slice(&hijack_annce.encode());
    let hijack_rx = build_secured_nwk_rx(
        Addr::Short(0x7201),
        Addr::Short(0xFFFF),
        0x7201,
        NWK_BROADCAST_ALL,
        tclk_ieee,
        Some(tclk_ieee),
        NwkFrameType::Data,
        1,
        2,
        1,
        &hijack_aps,
    );
    assert_eq!(
        host2.handle_spinel_rx(&hijack_rx, 20_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data),
        "Y11-3: 1-hop Device_annce must not rebind short address of verified-TCLK device"
    );
    assert_eq!(host2.ieee_to_short(tclk_ieee), Some(tclk_short));
}

/// Y11-4, Y11-5, Y11-6, Y9-5: Address conflict cooldown, ZDO reply budget, Parent_annce dedup,
/// and expired pending TCLK rejection.
#[test]
fn r20_y11_4_y11_5_y11_6_y9_5_dos_and_tclk_hardening() {
    let mut host = make_host();

    // Y11-4: Rapid NWK_STATUS_ADDRESS_CONFLICT only renumbers child once per 30 s.
    let child_short = 0x8100u16;
    let child_ieee = 0x0015_8D00_0081_0001u64;
    let rtr_short = 0x8001u16;
    let rtr_ieee = 0x0015_8D00_0080_0001u64;
    host.import_backup_device(child_short, child_ieee, None);
    host.import_backup_device(rtr_short, rtr_ieee, None);
    assert!(host.mark_backup_end_device(child_short, false));

    let conflict_cmd = [
        0x03u8, // NWK_CMD_NETWORK_STATUS
        NWK_STATUS_ADDRESS_CONFLICT,
        (child_short & 0xFF) as u8,
        (child_short >> 8) as u8,
    ];
    let rx1 = build_secured_nwk_rx(
        Addr::Short(rtr_short),
        Addr::Short(0xFFFF),
        rtr_short,
        NWK_BROADCAST_RX_ON_IDLE,
        rtr_ieee,
        None,
        NwkFrameType::Command,
        1,
        1,
        1,
        &conflict_cmd,
    );
    host.handle_spinel_rx(&rx1, 100_000).unwrap();
    let new_short_1 = host.ieee_to_short(child_ieee).unwrap();
    assert_ne!(new_short_1, child_short);

    // Second conflict 1s later targeting new_short_1 must be ignored by 30s cooldown.
    let conflict_cmd2 = [
        0x03u8, // NWK_CMD_NETWORK_STATUS
        NWK_STATUS_ADDRESS_CONFLICT,
        (new_short_1 & 0xFF) as u8,
        (new_short_1 >> 8) as u8,
    ];
    let rx2 = build_secured_nwk_rx(
        Addr::Short(rtr_short),
        Addr::Short(0xFFFF),
        rtr_short,
        NWK_BROADCAST_RX_ON_IDLE,
        rtr_ieee,
        None,
        NwkFrameType::Command,
        1,
        2,
        2,
        &conflict_cmd2,
    );
    host.handle_spinel_rx(&rx2, 1_100_000).unwrap();
    assert_eq!(
        host.ieee_to_short(child_ieee),
        Some(new_short_1),
        "Y11-4: 30s cooldown must prevent rapid address-conflict renumbering churn"
    );

    // Y11-5: OTA ZDO reply budget caps at 32 replies per 1 s window.
    let mut replied = 0usize;
    for i in 0..40u8 {
        let mut aps =
            ApsHeader::zdo(ApsDeliveryMode::Unicast, ZDO_NODE_DESC_REQ, i + 1, false).encode();
        aps.extend_from_slice(&[i + 1, 0x00, 0x00]); // TSN + NWKAddrOfInterest = 0x0000
        let zdo_rx = build_secured_nwk_rx(
            Addr::Short(rtr_short),
            Addr::Short(COORD_SHORT),
            rtr_short,
            COORD_SHORT,
            rtr_ieee,
            None,
            NwkFrameType::Data,
            1,
            10 + i,
            10 + u32::from(i),
            &aps,
        );
        if matches!(
            host.handle_spinel_rx(&zdo_rx, 5_000_000).unwrap(),
            HostEvent::ZdoRequestReplied { .. }
        ) {
            replied += 1;
        }
        // Drain immediate_tx so we specifically test the 32/s budget rather than queue headroom.
        let _ = host.tick(5_000_000);
    }
    assert_eq!(
        replied, 32,
        "Y11-5: OTA ZDO replies must cap at 32 per 1 s window"
    );

    // Y11-6a: Parent_annce deduplicates repeated child IEEEs.
    let active_child_ieee = 0x0015_8D00_0082_0001u64;
    let mut host_pa = make_host();
    host_pa.permit_join(60, 1_000);
    host_pa.import_backup_device(rtr_short, rtr_ieee, None);
    let assoc_rx = build_mac_assoc_req_rx(active_child_ieee, 0x88, 1);
    let _ = host_pa.handle_spinel_rx(&assoc_rx, 10_000).unwrap();
    let _ = host_pa.tick(10_000);

    // Send Parent_annce repeating active_child_ieee 4 times in the same payload.
    let mut pa_aps =
        ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_PARENT_ANNCE, 1, false).encode();
    pa_aps.push(0x42); // TSN
    pa_aps.push(4); // number_of_children = 4 (all duplicates)
    for _ in 0..4 {
        pa_aps.extend_from_slice(&active_child_ieee.to_le_bytes());
    }
    let pa_rx = build_secured_nwk_rx(
        Addr::Short(rtr_short),
        Addr::Short(0xFFFF),
        rtr_short,
        NWK_BROADCAST_RX_ON_IDLE,
        rtr_ieee,
        None,
        NwkFrameType::Data,
        1,
        1,
        1,
        &pa_aps,
    );
    let _ = host_pa.handle_spinel_rx(&pa_rx, 20_000).unwrap();
    let pa_tx = extract_stream_raw_tx(&host_pa.tick(20_000));
    let rsp_frame = pa_tx
        .iter()
        .find_map(|psdu| {
            let mac = parse_frame(psdu).ok()?;
            let dec = decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE)).ok()?;
            let (aps, aps_len) = ApsHeader::parse(&dec.payload).ok()?;
            (aps.cluster_id == Some(ZDO_PARENT_ANNCE_RSP)).then(|| dec.payload[aps_len..].to_vec())
        })
        .expect("expected Parent_annce_rsp");
    // [TSN(1), Status(1), NumChildren(1), IEEE(8)] => NumChildren must be 1 (deduplicated!).
    assert_eq!(
        rsp_frame[2], 1,
        "Y11-6: Parent_annce must deduplicate repeated child IEEEs"
    );

    // Y9-5: Verify-Key with expired pending TCLK rejected even before tick_tclk_timeouts runs.
    let mut host_vk = make_host();
    let dev_short = 0x8300u16;
    let dev_ieee = 0x0015_8D00_0083_0001u64;
    host_vk.import_backup_device(dev_short, dev_ieee, None);
    let pending_key = [0x66u8; 16];
    host_vk.register_pending_tclk(dev_ieee, pending_key);
    // Stamp expiry at 1_000 + 15_000_000 via tick(1_000).
    let _ = host_vk.tick(1_000);
    let vk = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: dev_ieee,
        initiator_hash: derive_key_verify_hash(&pending_key),
    };
    let mut vk_aps = ApsHeader::command(1, false, true).encode();
    vk_aps.extend_from_slice(&vk.encode());
    let vk_rx = build_secured_nwk_rx(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        1,
        1,
        1,
        &vk_aps,
    );
    // Advance past 15s BDB_TC_NODE_JOIN_TIMEOUT_US WITHOUT calling tick().
    let err = host_vk.handle_spinel_rx(&vk_rx, 20_000_000);
    assert_eq!(
        err,
        Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled)),
        "Y9-5: expired pending TCLK must not authorize unencrypted Verify-Key"
    );
}

/// Y4-3, Y12-2: StormShaper unified multi-cluster backward-scan cancellation and
/// in-flight timeout clamping on `defer_in_flight_retry`.
#[test]
fn r20_y4_3_y12_2_storm_shaper_fixes() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let dev = 0x2001u16;

    // Y4-3: Enqueue interleaved OnOff(On) then MoveToLevelWithOnOff(128) for `dev`,
    // then enqueue_light_on_off(dev, false). Both older unicasts must be cancelled in
    // a single unified backward scan, leaving only the new Off unicast!
    assert!(shaper.enqueue_unicast(
        dev,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        build_zcl_on_off(1, OnOffCmd::On)
    ));
    assert!(shaper.enqueue_unicast(
        dev,
        1,
        1,
        CLUSTER_LEVEL_CONTROL,
        PROFILE_HA,
        vec![0x11, 2, 0x04, 128, 0, 0]
    ));
    assert!(shaper.enqueue_light_on_off(dev, false, 10_000));
    let tx1 = shaper.tick(10_000);
    assert_eq!(tx1.len(), 1);
    let tx2 = shaper.tick(100_000);
    assert!(
        tx2.is_empty(),
        "Y4-3: Off must cancel interleaved OnOff + LevelControl unicasts in one backward scan"
    );

    // Y12-2: Verify defer_in_flight_retry clamps already-expired sibling timeout to pacing floor.
    let mut shaper2 = StormShaper::new(StormShaperConfig::default());
    let _c1 = shaper2
        .enqueue_unicast_with_options(
            0x3001,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            true,
            30,
            vec![0x01, 1, 0x01],
        )
        .unwrap();
    let c2 = shaper2
        .enqueue_unicast_with_options(
            0x3002,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            true,
            30,
            vec![0x01, 2, 0x01],
        )
        .unwrap();
    // Transmit both so both are in-flight.
    let _ = shaper2.tick(100_000);
    let _ = shaper2.tick(150_000);
    // Advance well past ack_timeout_us (1.6s) and defer c2 at t=3_000_000.
    shaper2.defer_in_flight_retry(0x3002, c2, 3_000_000);
    let wakeup = shaper2.next_wakeup_us(3_000_000).unwrap();
    assert!(
        wakeup >= 150_000 + shaper2.config().unicast_pacing_us,
        "Y12-2: next_wakeup_us must be clamped to at least last_unicast_tx_us + unicast_pacing_us"
    );
}
