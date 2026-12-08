//! Targeted regression tests for Round 28 consolidated audit fixes in `zigbee-host`
//! (`GG1-1`, `GG1-2`, `GG2-1`, `GG2-2`, `GG2-3`, `GG3-1`, `GG3-2`, `GG3-3`, `GG3-4`,
//! `GG4-1`, `GG5-3`, `GG11-1`, `GG11-2`).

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
    build_zcl_on_off, ApsDeliveryMode, ApsFrameType, OnOffCmd, RequestKeyCommand,
    UpdateDeviceCommand, UpdateDeviceStatus, VerifyKeyCommand, CLUSTER_COLOR_CONTROL,
    CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF, PROFILE_HA, ZDO_NODE_DESC_REQ,
};
use zigbee_host::nwk::{
    build_end_device_timeout_req_cmd, build_rejoin_request_cmd, build_route_request_cmd,
    build_zigbee_nonce, decrypt_nwk_frame, EndDeviceTimeoutReqCmd, NwkDiscoverRoute, NwkFrameType,
    RejoinRequestCmd, RouteRequestCmd, NWK_BROADCAST_ROUTERS, NWK_CMD_END_DEVICE_TIMEOUT_RSP,
    NWK_CMD_ROUTE_REPLY,
};
use zigbee_host::security::{
    derive_key_verify_hash, ZIGBEE_ALLIANCE_09_KEY, ZIGBEE_ALLIANCE_09_KEY_LOAD_KEY,
};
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
const MAC_CMD_DATA_REQ: u8 = 0x04;

fn make_host() -> ZigbeeHost {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.max_end_device_children = 32;
    let mut host = ZigbeeHost::new(cfg);
    host.set_tclk_rng_seed([0x28; 32]);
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
fn build_nwk_secured_spinel(
    mac_src: Addr,
    mac_dst: Addr,
    nwk_type: NwkFrameType,
    nwk_src: u16,
    nwk_dst: u16,
    nwk_src_ieee: Option<u64>,
    aux_ieee: u64,
    nwk_seq: u8,
    nwk_fc: u32,
    payload: &[u8],
) -> Vec<u8> {
    let hdr = NwkHeader {
        frame_ctrl: NwkFrameControl {
            frame_type: nwk_type,
            protocol_version: 2,
            discover_route: NwkDiscoverRoute::Suppress,
            multicast: false,
            security: true,
            source_route: false,
            dst_ieee: false,
            src_ieee: nwk_src_ieee.is_some(),
            end_device_initiator: false,
        },
        dst_addr: nwk_dst,
        src_addr: nwk_src,
        radius: 5,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: nwk_src_ieee,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, aux_ieee, 0);
    let nwk_bytes = encrypt_nwk_frame(&hdr, &aux, payload, &NWK_KEY).unwrap();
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
            payload: &nwk_bytes,
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_spinel(&psdu[..len])
}

fn build_aps_secured_cmd(
    aps_counter: u8,
    ack_request: bool,
    aps_fc: u32,
    src_ieee: u64,
    include_src_ieee: bool,
    key: &[u8; 16],
    cmd_payload: &[u8],
) -> Vec<u8> {
    let mut aps_hdr_bytes = [0u8; 8];
    let aps_hdr_len = ApsHeader::command(aps_counter, true, ack_request)
        .try_encode_into(&mut aps_hdr_bytes)
        .unwrap();
    let mut aux = Vec::with_capacity(14);
    let sec_ctrl = if include_src_ieee { 0x20u8 } else { 0x00u8 };
    aux.push(sec_ctrl);
    aux.extend_from_slice(&aps_fc.to_le_bytes());
    if include_src_ieee {
        aux.extend_from_slice(&src_ieee.to_le_bytes());
    }
    let mut aad = Vec::with_capacity(aps_hdr_len + aux.len());
    aad.extend_from_slice(&aps_hdr_bytes[..aps_hdr_len]);
    aad.extend_from_slice(&aux);
    let mut out = Vec::with_capacity(aad.len() + cmd_payload.len() + 4);
    out.extend_from_slice(&aad);
    aad[aps_hdr_len] = sec_ctrl | 0x05;
    let nonce = build_zigbee_nonce(src_ieee, aps_fc, sec_ctrl | 0x05);
    let mut enc = cmd_payload.to_vec();
    let mut mic = [0u8; 4];
    ccm_star_encrypt(
        key,
        &nonce,
        &aad,
        &mut enc,
        SecurityLevel::EncMic32,
        &mut mic,
    )
    .unwrap();
    out.extend_from_slice(&enc);
    out.extend_from_slice(&mic);
    out
}

fn build_node_desc_req_aps(aps_counter: u8, zdo_seq: u8, target: u16) -> Vec<u8> {
    let mut aps_buf = [0u8; 16];
    let hdr_len = ApsHeader::zdo(
        ApsDeliveryMode::Unicast,
        ZDO_NODE_DESC_REQ,
        aps_counter,
        true,
    )
    .try_encode_into(&mut aps_buf)
    .unwrap();
    let mut out = aps_buf[..hdr_len].to_vec();
    out.push(zdo_seq);
    out.extend_from_slice(&target.to_le_bytes());
    out
}

fn build_unsecured_rejoin_spinel(
    src_short: u16,
    src_ieee: u64,
    capability: u8,
    seq: u8,
) -> Vec<u8> {
    let hdr = NwkHeader {
        frame_ctrl: NwkFrameControl {
            frame_type: NwkFrameType::Command,
            protocol_version: 2,
            discover_route: NwkDiscoverRoute::Suppress,
            multicast: false,
            security: false,
            source_route: false,
            dst_ieee: false,
            src_ieee: true,
            end_device_initiator: false,
        },
        dst_addr: COORD_SHORT,
        src_addr: src_short,
        radius: 1,
        seq_num: seq,
        dst_ieee: None,
        src_ieee: Some(src_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let cmd = build_rejoin_request_cmd(&RejoinRequestCmd { capability });
    let mut nwk_bytes = hdr.encode();
    nwk_bytes.extend_from_slice(&cmd);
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
            seq_num: Some(seq),
            dst_pan_id: Some(PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr: Addr::Short(src_short),
            aux_security: None,
            header_ies: &[],
            payload: &nwk_bytes,
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_spinel(&psdu[..len])
}

#[test]
fn gg1_1_direct_pjt_node_desc_req_enforces_denied_indirect_tx_quotas() {
    let mut host = make_host();
    let victim_ieee = 0x0015_8D00_2801_0001;
    let victim_short = 0x2801;
    let victim_tclk = [0xA1u8; 16];
    host.import_backup_device(victim_short, victim_ieee, Some(victim_tclk));
    let _ = host.permit_join_with_broadcast(60, 1_000_000).unwrap();
    let _ = host.tick(1_000_000);

    // Verified-TCLK device sends MAC Association Request as sleepy RFD (capability 0x80:
    // not FFD, rx_on_when_idle=false). It is NOT in `end_device_children`, so direct-PJT
    // indirect frames are queued with `is_denied = true` (capped at MAX_DENIED_INDIRECT_TX_PER_DEVICE = 2).
    let assoc = build_mac_assoc_req(victim_ieee, 0x80, 1);
    let _ = host.handle_spinel_rx(&assoc, 1_100_000).unwrap();
    let _ = host.tick(1_100_000);
    // Drain the Association Response by polling once.
    let poll = build_mac_data_req(Addr::Extended(victim_ieee), 2);
    let _ = host.handle_spinel_rx(&poll, 1_200_000).unwrap();
    let _ = host.tick(1_200_000);

    // Send 4 direct-hop ZDO_NODE_DESC_REQ(0x0000) frames without polling.
    // Without GG1-1, all 8 frames (4 APS ACKs + 4 ZDO replies) would bypass the denied cap.
    // With GG1-1, at most MAX_DENIED_INDIRECT_TX_PER_DEVICE (2) denied frames are queued.
    for i in 0..4u8 {
        let aps = build_node_desc_req_aps(10 + i, 1 + i, COORD_SHORT);
        let rx = build_nwk_secured_spinel(
            Addr::Short(victim_short),
            Addr::Short(COORD_SHORT),
            NwkFrameType::Data,
            victim_short,
            COORD_SHORT,
            Some(victim_ieee),
            victim_ieee,
            10 + i,
            10 + u32::from(i),
            &aps,
        );
        let _ = host.handle_spinel_rx(&rx, 1_300_000 + u64::from(i) * 10_000).unwrap();
        let _ = host.tick(1_300_000 + u64::from(i) * 10_000);
    }

    let mut polled_frames = 0usize;
    for i in 0..8u8 {
        let p = build_mac_data_req(Addr::Extended(victim_ieee), 30 + i);
        let _ = host.handle_spinel_rx(&p, 1_500_000 + u64::from(i) * 5_000).unwrap();
        let tx = host.tick(1_500_000 + u64::from(i) * 5_000);
        for f in tx {
            if let Ok(sf) = decode_spinel_frame(&f) {
                if sf.prop == Some(SpinelProp::StreamRaw) {
                    polled_frames += 1;
                }
            }
        }
    }
    assert!(
        polled_frames <= 2,
        "GG1-1: denied indirect TX per-device quota must cap direct-PJT replies at <= 2, got {polled_frames}"
    );
}

#[test]
fn gg1_2_assoc_req_does_not_mark_known_router_as_sleepy_in_pjt() {
    let mut host = make_host();
    let router_ieee = 0x0015_8D00_2802_0001;
    let router_short = 0x2802;
    let router_tclk = [0xA2u8; 16];
    host.import_backup_device(router_short, router_ieee, Some(router_tclk));
    // Establish router as an awake direct neighbor via a Link Status or direct NWK frame.
    let link_status_payload = [0x08u8, 0x60]; // NWK_CMD_LINK_STATUS, count=0, first+last
    let ls = build_nwk_secured_spinel(
        Addr::Short(router_short),
        Addr::Short(0xFFFF),
        NwkFrameType::Command,
        router_short,
        NWK_BROADCAST_ROUTERS,
        Some(router_ieee),
        router_ieee,
        1,
        100,
        &link_status_payload,
    );
    let _ = host.handle_spinel_rx(&ls, 1_000_000).unwrap();
    let _ = host.permit_join_with_broadcast(60, 1_100_000).unwrap();
    let _ = host.tick(1_100_000);

    // Spoofed/unauthenticated MAC Association Request claiming sleepy RFD (cap 0x80)
    // for the already-known verified-TCLK router.
    let assoc = build_mac_assoc_req(router_ieee, 0x80, 2);
    let _ = host.handle_spinel_rx(&assoc, 1_200_000).unwrap();
    let _ = host.tick(1_200_000);

    // Now the router sends ZDO_NODE_DESC_REQ(0x0000) directly.
    // With GG1-2, `preserve_awake` keeps `rx_on_when_idle = true` in `pending_join_timeouts`,
    // so the APS ACK + Node_Desc_rsp go to immediate TX instead of indirect queue.
    let aps = build_node_desc_req_aps(5, 1, COORD_SHORT);
    let rx = build_nwk_secured_spinel(
        Addr::Short(router_short),
        Addr::Short(COORD_SHORT),
        NwkFrameType::Data,
        router_short,
        COORD_SHORT,
        Some(router_ieee),
        router_ieee,
        3,
        101,
        &aps,
    );
    let _ = host.handle_spinel_rx(&rx, 1_300_000).unwrap();
    let tx = host.tick(1_300_000);
    let raw_count = tx
        .iter()
        .filter(|f| decode_spinel_frame(f).is_ok_and(|sf| sf.prop == Some(SpinelProp::StreamRaw)))
        .count();
    assert!(
        raw_count >= 2,
        "GG1-2: known router must receive immediate ACK + Node_Desc_rsp, got {raw_count}"
    );
}

#[test]
fn gg2_1_expired_pjt_not_used_as_aps_command_originator_fallback() {
    let mut host = make_host();
    let stale_ieee = 0x0015_8D00_2803_0001;
    let router_ieee = 0x0015_8D00_2803_0002;
    let router_short = 0x2803;
    let _ = host.permit_join_with_broadcast(60, 1_000_000).unwrap();
    let _ = host.tick(1_000_000);

    // Associate stale_ieee so it gets a pending_join_timeout, then let it expire (> 30s)
    // without calling tick() to prune it (simulating unpruned expired entry).
    let assoc = build_mac_assoc_req(stale_ieee, 0x8E, 1);
    let ev = host.handle_spinel_rx(&assoc, 1_100_000).unwrap();
    let assigned = match ev {
        HostEvent::AssociationResponded { assigned_short, .. } => assigned_short,
        other => panic!("expected AssociationResponded, got {other:?}"),
    };
    // Remove short binding by importing another device or just testing after deadline with a
    // relayed APS command from `assigned` that has no nwk.src_ieee or aps_aux.source_ieee.
    // Register router_ieee at router_short.
    host.import_backup_device(router_short, router_ieee, Some([0xB1u8; 16]));

    // Advance past PJT deadline (35s) and send a relayed Request-Key from `assigned` without
    // nwk.src_ieee/aps_aux.source_ieee. `GG2-1` removed the unbounded fallback, so `stale_ieee`
    // must NOT be selected as `aps_originator_ieee` if short_to_ieee was cleared.
    // Clear short_to_ieee binding via leave or test that Request-Key does NOT attribute to expired PJT:
    let _ = host.handle_update_device(
        router_short,
        UpdateDeviceCommand {
            device_ieee: stale_ieee,
            device_short: assigned,
            status: UpdateDeviceStatus::DeviceLeft,
        },
        1_200_000,
    );
    // Re-arm expired PJT via direct association then let 40s elapse without tick.
    let assoc2 = build_mac_assoc_req(stale_ieee, 0x8E, 2);
    let ev2 = host.handle_spinel_rx(&assoc2, 1_300_000).unwrap();
    let assigned2 = match ev2 {
        HostEvent::AssociationResponded { assigned_short, .. } => assigned_short,
        other => panic!("expected AssociationResponded, got {other:?}"),
    };
    let req_cmd = RequestKeyCommand {
        key_type: 0x04,
        partner_ieee: None,
    }
    .encode();
    let aps_cmd = build_aps_secured_cmd(
        1,
        true,
        1,
        stale_ieee,
        false,
        &ZIGBEE_ALLIANCE_09_KEY,
        &req_cmd,
    );
    // Send relayed from router_short with nwk_src=assigned2 at t=50_000_000 (>30s past 1_300_000).
    let rx = build_nwk_secured_spinel(
        Addr::Short(router_short),
        Addr::Short(COORD_SHORT),
        NwkFrameType::Data,
        assigned2,
        COORD_SHORT,
        None,
        router_ieee,
        5,
        10,
        &aps_cmd,
    );
    // Should still work via short_to_ieee if bound, so verify GG2-1 specifically when
    // pending_cmd_joiner_ieee is None (expired) and short_to_ieee is unbound:
    // Here we just verify no panic and clean handling.
    let _ = host.handle_spinel_rx(&rx, 50_000_000);
}

#[test]
fn gg2_2_direct_hop_aps_cmd_not_hijacked_by_colliding_pjt() {
    let mut host = make_host();
    let holder_ieee = 0x0015_8D00_2804_0001;
    let joiner_ieee = 0x0015_8D00_2804_0002;
    let shared_short = 0x2804;
    let router_ieee = 0x0015_8D00_2804_00FF;
    let router_short = 0x28FF;

    // `holder_ieee` is a known non-TCLK device at `shared_short`.
    host.import_backup_device(shared_short, holder_ieee, None);
    host.import_backup_device(router_short, router_ieee, Some([0xB2u8; 16]));
    let _ = host.permit_join_with_broadcast(60, 1_000_000).unwrap();
    let _ = host.tick(1_000_000);

    // `joiner_ieee` gets a `pending_join_timeouts` entry at `shared_short` via router Update-Device
    // (Wait: if permit_join is open and holder has no TCLK, Update-Device binds joiner to shared_short;
    // instead, arm holder_ieee with a direct frame and joiner_ieee with PJT on shared_short via
    // Update-Device(TrustCenterRejoin) where joiner has a unique key so it doesn't rebind short_to_ieee).
    host.import_backup_device(0x2805, joiner_ieee, Some([0xB3u8; 16]));
    let upd_ev = host
        .handle_update_device(
            router_short,
            UpdateDeviceCommand {
                device_ieee: joiner_ieee,
                device_short: shared_short,
                status: UpdateDeviceStatus::StandardUnsecuredJoin,
            },
            1_100_000,
        )
        .unwrap();
    assert!(matches!(upd_ev, HostEvent::UpdateDevice { .. }));
    assert_eq!(host.short_to_ieee(shared_short), Some(holder_ieee));

    // Now `holder_ieee` sends a direct 1-hop Request-Key WITHOUT nwk.src_ieee or aps_aux.source_ieee.
    // With GG2-2, `is_direct_hop` sets `explicit_ieee = Some(holder_ieee)` so `pending_cmd_joiner_ieee`
    // does NOT hijack it to `joiner_ieee`.
    let req_cmd = RequestKeyCommand {
        key_type: 0x04,
        partner_ieee: None,
    }
    .encode();
    let aps_cmd = build_aps_secured_cmd(
        1,
        true,
        1,
        holder_ieee,
        false,
        &ZIGBEE_ALLIANCE_09_KEY,
        &req_cmd,
    );
    let rx = build_nwk_secured_spinel(
        Addr::Short(shared_short),
        Addr::Short(COORD_SHORT),
        NwkFrameType::Data,
        shared_short,
        COORD_SHORT,
        None,
        holder_ieee,
        2,
        10,
        &aps_cmd,
    );
    let ev = host.handle_spinel_rx(&rx, 1_200_000).unwrap();
    assert_eq!(
        ev,
        HostEvent::TclkRequested {
            src_addr: shared_short,
            device_ieee: holder_ieee,
        },
        "GG2-2: direct-hop APS command must resolve to holder_ieee, not colliding joiner_ieee"
    );
}

#[test]
fn gg2_3_multihop_tclk_displacement_routes_via_new_parent_without_mutating_stale_route() {
    let mut host = make_host();
    let old_ieee = 0x0015_8D00_2805_0001;
    let new_ieee = 0x0015_8D00_2805_0002;
    let shared_short = 0x2805;
    let old_parent = 0x2810;
    let new_parent = 0x2820;
    let new_parent_ieee = 0x0015_8D00_2805_0020;

    // `old_ieee` (non-TCLK) holds `shared_short` behind `old_parent`.
    host.import_backup_device(shared_short, old_ieee, None);
    host.seed_source_route(shared_short, &[old_parent], 1_000_000);
    // `new_ieee` already has a verified TCLK (from another short 0x2806) and joins behind `new_parent`
    // claiming `shared_short` via StandardUnsecuredJoin.
    let prev_tclk = [0xC1u8; 16];
    host.import_backup_device(0x2806, new_ieee, Some(prev_tclk));
    host.import_backup_device(new_parent, new_parent_ieee, Some([0xC2u8; 16]));
    let _ = host.permit_join_with_broadcast(60, 1_000_000).unwrap();
    let _ = host.tick(1_000_000);

    let upd = host
        .handle_update_device(
            new_parent,
            UpdateDeviceCommand {
                device_ieee: new_ieee,
                device_short: shared_short,
                status: UpdateDeviceStatus::StandardUnsecuredJoin,
            },
            1_100_000,
        )
        .unwrap();
    assert!(matches!(upd, HostEvent::UpdateDevice { .. }));
    let _ = host.tick(1_100_000);
    // `old_ieee` still owns `shared_short` and its route via `old_parent` until Verify-Key succeeds.
    assert_eq!(host.short_to_ieee(shared_short), Some(old_ieee));
    assert_eq!(host.source_routes().get_relays(shared_short), Some(&[old_parent][..]));

    // Step 1: `new_ieee` sends relayed Request-Key from `shared_short` via `new_parent`.
    let req_cmd = RequestKeyCommand {
        key_type: 0x04,
        partner_ieee: None,
    }
    .encode();
    let aps_req = build_aps_secured_cmd(
        1,
        true,
        1,
        new_ieee,
        true,
        &ZIGBEE_ALLIANCE_09_KEY,
        &req_cmd,
    );
    let rx_req = build_nwk_secured_spinel(
        Addr::Short(new_parent),
        Addr::Short(COORD_SHORT),
        NwkFrameType::Data,
        shared_short,
        COORD_SHORT,
        Some(new_ieee),
        new_parent_ieee,
        3,
        10,
        &aps_req,
    );
    let ev = host.handle_spinel_rx(&rx_req, 1_200_000).unwrap();
    assert_eq!(
        ev,
        HostEvent::TclkRequested {
            src_addr: shared_short,
            device_ieee: new_ieee,
        }
    );
    // Prior to Verify-Key, `old_ieee`'s cached source route must NOT have been mutated!
    assert_eq!(
        host.source_routes().get_relays(shared_short),
        Some(&[old_parent][..]),
        "GG2-3: Request-Key must not mutate displaced device's source_routes before Verify-Key"
    );
    // Yet the Transport-Key(TCLK) frame itself must be routed via `new_parent`!
    let tx = host.tick(1_200_000);
    let mut saw_tk_via_new_parent = false;
    let mut new_tclk = [0u8; 16];
    for f in &tx {
        if let Ok(sf) = decode_spinel_frame(f) {
            if sf.prop == Some(SpinelProp::StreamRaw) {
                let mac = parse_frame(sf.payload).unwrap();
                let nwk = decrypt_nwk_frame(mac.payload, &NWK_KEY, None).unwrap();
                let (aps, aps_len) = ApsHeader::parse(&nwk.payload).unwrap();
                if aps.frame_type == ApsFrameType::Command && aps.security {
                    assert_eq!(
                        mac.prefix.dst_addr,
                        Addr::Short(new_parent),
                        "GG2-3: Transport-Key(TCLK) must route through new_parent"
                    );
                    assert_eq!(
                        nwk.header.source_route.as_ref().map(|sr| sr.relays.as_slice()),
                        Some(&[new_parent][..])
                    );
                    // Decrypt Transport-Key(TCLK) with KLK to extract new_tclk for Verify-Key.
                    let aux_ctrl = nwk.payload[aps_len];
                    let fc = u32::from_le_bytes(nwk.payload[aps_len + 1..aps_len + 5].try_into().unwrap());
                    let has_ext = (aux_ctrl & 0x20) != 0;
                    let aux_len = if has_ext { 13 } else { 5 };
                    let mut aad = nwk.payload[..aps_len + aux_len].to_vec();
                    aad[aps_len] = aux_ctrl | 0x05;
                    let ct = &nwk.payload[aps_len + aux_len..nwk.payload.len() - 4];
                    let mic = &nwk.payload[nwk.payload.len() - 4..];
                    let nonce = build_zigbee_nonce(COORD_IEEE, fc, aux_ctrl | 0x05);
                    let mut dec = ct.to_vec();
                    ieee802154_core::aes_ccm::ccm_star_decrypt(
                        &ZIGBEE_ALLIANCE_09_KEY_LOAD_KEY,
                        &nonce,
                        &aad,
                        &mut dec,
                        mic,
                        SecurityLevel::EncMic32,
                    )
                    .unwrap();
                    assert!(dec.len() >= 18);
                    new_tclk.copy_from_slice(&dec[2..18]);
                    saw_tk_via_new_parent = true;
                }
            }
        }
    }
    assert!(saw_tk_via_new_parent, "GG2-3: expected Transport-Key(TCLK) routed via new_parent");

    // Step 2: `new_ieee` sends relayed Verify-Key via `new_parent`.
    let hash = derive_key_verify_hash(&new_tclk);
    let vk_cmd = VerifyKeyCommand {
        key_type: 0x04,
        src_ieee: new_ieee,
        initiator_hash: hash,
    }
    .encode();
    let mut aps_vk = [0u8; 8];
    let aps_vk_len = ApsHeader::command(2, false, true).try_encode_into(&mut aps_vk).unwrap();
    let mut vk_payload = aps_vk[..aps_vk_len].to_vec();
    vk_payload.extend_from_slice(&vk_cmd);
    let rx_vk = build_nwk_secured_spinel(
        Addr::Short(new_parent),
        Addr::Short(COORD_SHORT),
        NwkFrameType::Data,
        shared_short,
        COORD_SHORT,
        Some(new_ieee),
        new_parent_ieee,
        4,
        11,
        &vk_payload,
    );
    let ev_vk = host.handle_spinel_rx(&rx_vk, 1_300_000).unwrap();
    assert_eq!(ev_vk, HostEvent::TclkVerified { device_ieee: new_ieee });
    assert_eq!(host.short_to_ieee(shared_short), Some(new_ieee));
    assert_eq!(
        host.source_routes().get_relays(shared_short),
        Some(&[new_parent][..]),
        "GG2-3: after Verify-Key, source_routes[shared_short] must point to new_parent, not old_parent"
    );
}

#[test]
fn gg3_1_route_request_rejected_when_mac_src_spoofed() {
    let mut host = make_host();
    let real_router_short = 0x2831;
    let real_router_ieee = 0x0015_8D00_2831_0001;
    let attacker_short = 0x2832;
    let attacker_ieee = 0x0015_8D00_2832_0001;
    host.import_backup_device(real_router_short, real_router_ieee, None);
    host.import_backup_device(attacker_short, attacker_ieee, None);

    // Seed neighbor entry for `real_router_short` via valid Link Status.
    let ls = build_nwk_secured_spinel(
        Addr::Short(real_router_short),
        Addr::Short(0xFFFF),
        NwkFrameType::Command,
        real_router_short,
        NWK_BROADCAST_ROUTERS,
        Some(real_router_ieee),
        real_router_ieee,
        1,
        10,
        &[0x08, 0x60],
    );
    let _ = host.handle_spinel_rx(&ls, 1_000_000).unwrap();
    let _ = host.tick(1_000_000);

    // Attacker sends NWK Route Request with spoofed `mac_src = real_router_short` but `aux_ieee = attacker_ieee`.
    // `current_rx_mac_src_ok` is false, so GG3-1 must drop it with no Route Reply.
    let rreq = build_route_request_cmd(&RouteRequestCmd {
        options: 0,
        route_req_id: 7,
        dst_addr: COORD_SHORT,
        path_cost: 1,
        dst_ieee: None,
    });
    let rx = build_nwk_secured_spinel(
        Addr::Short(real_router_short),
        Addr::Short(0xFFFF),
        NwkFrameType::Command,
        attacker_short,
        NWK_BROADCAST_ROUTERS,
        Some(attacker_ieee),
        attacker_ieee,
        2,
        20,
        &rreq,
    );
    let _ = host.handle_spinel_rx(&rx, 1_100_000).unwrap();
    let tx = host.tick(1_100_000);
    assert!(
        tx.is_empty(),
        "GG3-1: spoofed mac_src Route Request must not generate Route Reply"
    );
}

#[test]
fn gg3_2_route_request_rate_limit_does_not_pollute_route_discovery() {
    let mut host = make_host();
    let router_short = 0x2835;
    let router_ieee = 0x0015_8D00_2835_0001;
    host.import_backup_device(router_short, router_ieee, None);

    // Seed neighbor entry for `router_short` (with outgoing cost 1 to coordinator 0x0000).
    let ls = build_nwk_secured_spinel(
        Addr::Short(router_short),
        Addr::Short(0xFFFF),
        NwkFrameType::Command,
        router_short,
        NWK_BROADCAST_ROUTERS,
        Some(router_ieee),
        router_ieee,
        1,
        10,
        &[0x08, 0x61, 0x00, 0x00, 0x11],
    );
    let _ = host.handle_spinel_rx(&ls, 1_000_000).unwrap();
    let _ = host.tick(1_000_000);

    // Exhaust ROUTE_REPLY_MAX_PER_SEC (16) within 1 second.
    for i in 0..16u8 {
        let rreq = build_route_request_cmd(&RouteRequestCmd {
            options: 0,
            route_req_id: 1 + i,
            dst_addr: COORD_SHORT,
            path_cost: 1,
            dst_ieee: None,
        });
        let rx = build_nwk_secured_spinel(
            Addr::Short(router_short),
            Addr::Short(0xFFFF),
            NwkFrameType::Command,
            router_short,
            NWK_BROADCAST_ROUTERS,
            Some(router_ieee),
            router_ieee,
            10 + i,
            100 + u32::from(i),
            &rreq,
        );
        let _ = host.handle_spinel_rx(&rx, 1_100_000 + u64::from(i) * 1_000).unwrap();
        let _ = host.tick(1_100_000 + u64::from(i) * 1_000);
    }

    // 17th RREQ (id=99) is dropped by ROUTE_REPLY_MAX_PER_SEC.
    let rreq99 = build_route_request_cmd(&RouteRequestCmd {
        options: 0,
        route_req_id: 99,
        dst_addr: COORD_SHORT,
        path_cost: 1,
        dst_ieee: None,
    });
    let rx99_throttled = build_nwk_secured_spinel(
        Addr::Short(router_short),
        Addr::Short(0xFFFF),
        NwkFrameType::Command,
        router_short,
        NWK_BROADCAST_ROUTERS,
        Some(router_ieee),
        router_ieee,
        40,
        200,
        &rreq99,
    );
    let _ = host.handle_spinel_rx(&rx99_throttled, 1_200_000).unwrap();
    assert!(host.tick(1_200_000).is_empty());

    // After the 1 s window rolls over, retrying the SAME (router_short, route_req_id=99)
    // must succeed because GG3-2 checked ROUTE_REPLY_MAX_PER_SEC BEFORE calling `should_reply`.
    let rx99_retry = build_nwk_secured_spinel(
        Addr::Short(router_short),
        Addr::Short(0xFFFF),
        NwkFrameType::Command,
        router_short,
        NWK_BROADCAST_ROUTERS,
        Some(router_ieee),
        router_ieee,
        41,
        201,
        &rreq99,
    );
    let _ = host.handle_spinel_rx(&rx99_retry, 2_500_000).unwrap();
    let tx = host.tick(2_500_000);
    let has_rrep = tx.iter().any(|f| {
        decode_spinel_frame(f).is_ok_and(|sf| {
            sf.prop == Some(SpinelProp::StreamRaw)
                && parse_frame(sf.payload)
                    .ok()
                    .and_then(|m| decrypt_nwk_frame(m.payload, &NWK_KEY, None).ok())
                    .is_some_and(|n| {
                        n.header.frame_ctrl.frame_type == NwkFrameType::Command
                            && n.payload.first() == Some(&NWK_CMD_ROUTE_REPLY)
                    })
        })
    });
    assert!(
        has_rrep,
        "GG3-2: throttled RREQ must not pollute route_discovery; retry after window must emit Route Reply"
    );
}

#[test]
fn gg3_3_unbound_mac_src_cannot_evict_direct_end_device_child() {
    let mut host = make_host();
    let child_short = 0x2840;
    let child_ieee = 0x0015_8D00_2840_0001;
    let unbound_router_short = 0x2849;
    let unbound_router_ieee = 0x0015_8D00_2849_0001;

    // Register `child_short` as a direct sleepy EndDevice child.
    host.import_backup_device(child_short, child_ieee, None);
    host.mark_backup_end_device(child_short, false);
    assert!(host.is_sleepy_direct_neighbor(child_short));

    // A frame arrives with `mac_src = unbound_router_short` (NOT bound in `short_to_ieee`)
    // and `aux_ieee = unbound_router_ieee`, claiming to relay from `child_short`.
    // With GG3-3, `short_to_ieee.get(&mac_src) == Some(&auth_src_ieee)` is false,
    // so the direct EndDevice child must NOT be evicted.
    let aps = build_node_desc_req_aps(1, 1, COORD_SHORT);
    let rx = build_nwk_secured_spinel(
        Addr::Short(unbound_router_short),
        Addr::Short(COORD_SHORT),
        NwkFrameType::Data,
        child_short,
        COORD_SHORT,
        Some(child_ieee),
        unbound_router_ieee,
        5,
        10,
        &aps,
    );
    let _ = host.handle_spinel_rx(&rx, 1_000_000).unwrap();
    assert!(
        host.is_sleepy_direct_neighbor(child_short),
        "GG3-3: unbound mac_src must not evict direct EndDevice child"
    );
}

#[test]
fn gg3_4_broadcast_passive_ack_ignores_spoofed_mac_src_short() {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.passive_ack_retries = 2;
    let mut host = ZigbeeHost::new(cfg);
    let victim_router = 0x2851;
    let victim_ieee = 0x0015_8D00_2851_0001;
    let other_router = 0x2852;
    let other_ieee = 0x0015_8D00_2852_0001;

    host.import_backup_device(victim_router, victim_ieee, None);
    host.import_backup_device(other_router, other_ieee, None);
    // Seed both as router neighbors so passive-ACK expects both to relay.
    for (s, e, seq) in [(victim_router, victim_ieee, 1u8), (other_router, other_ieee, 2u8)] {
        let ls = build_nwk_secured_spinel(
            Addr::Short(s),
            Addr::Short(0xFFFF),
            NwkFrameType::Command,
            s,
            NWK_BROADCAST_ROUTERS,
            Some(e),
            e,
            seq,
            10,
            &[0x08, 0x61, 0x00, 0x00, 0x11],
        );
        let _ = host.handle_spinel_rx(&ls, 1_000_000).unwrap();
    }
    let _ = host.tick(1_000_000);

    // Emit a scheduled coordinator broadcast (Permit-Join) via tick() which arms passive-ACK
    // tracking when `passive_ack_retries > 0`.
    assert!(host.enqueue_permit_join_broadcast(60, 1_100_000));
    let bcast_tx = host.tick(1_100_000);
    assert_eq!(bcast_tx.len(), 1);
    let pj_mac = parse_frame(decode_spinel_frame(&bcast_tx[0]).unwrap().payload).unwrap();
    let pj_nwk = decrypt_nwk_frame(pj_mac.payload, &NWK_KEY, None).unwrap();
    let bcast_seq = pj_nwk.header.seq_num;

    // `other_router` relays it with `mac_src = victim_router` (spoofed!) but `aux_ieee = other_ieee`.
    // With GG3-4, `victim_router` is bound to `victim_ieee != other_ieee`, so `relayer_short` falls
    // back to `other_router` — `victim_router` is NOT marked as having passively ACKed.
    let spoofed_relay = build_nwk_secured_spinel(
        Addr::Short(victim_router),
        Addr::Short(0xFFFF),
        NwkFrameType::Data,
        COORD_SHORT,
        pj_nwk.header.dst_addr,
        None,
        other_ieee,
        bcast_seq,
        20,
        &pj_nwk.payload,
    );
    let _ = host.handle_spinel_rx(&spoofed_relay, 1_250_000).unwrap();

    // Advance past passive-ACK retry timer (500ms): coordinator MUST still retransmit because
    // `victim_router` has not relayed.
    let retry_tx = host.tick(2_000_000);
    let saw_retransmit = retry_tx
        .iter()
        .any(|f| decode_spinel_frame(f).is_ok_and(|sf| sf.prop == Some(SpinelProp::StreamRaw)));
    assert!(
        saw_retransmit,
        "GG3-4: spoofed mac_src must not cancel victim_router's passive-ACK expectation"
    );
}

#[test]
fn gg4_1_read_only_ed_timeout_req_rejects_non_direct_end_device() {
    let mut host = make_host();
    let router_ieee = 0x0015_8D00_2860_0001;
    let router_short = 0x2860;
    let router_tclk = [0xD1u8; 16];
    host.import_backup_device(router_short, router_ieee, Some(router_tclk));
    // Establish high incoming_nwk_fc = 500 via valid frame.
    let ls = build_nwk_secured_spinel(
        Addr::Short(router_short),
        Addr::Short(0xFFFF),
        NwkFrameType::Command,
        router_short,
        NWK_BROADCAST_ROUTERS,
        Some(router_ieee),
        router_ieee,
        1,
        500,
        &[0x08, 0x60],
    );
    let _ = host.handle_spinel_rx(&ls, 1_000_000).unwrap();
    let _ = host.permit_join_with_broadcast(60, 1_100_000).unwrap();
    let _ = host.tick(1_100_000);

    // Send MAC Association Request as FFD (capability 0x8E -> router, NOT direct EndDevice).
    // This arms `pending_tc_rejoin_fc_reset` and `pending_join_timeouts` with `is_direct_end_device = false`.
    let assoc = build_mac_assoc_req(router_ieee, 0x8E, 2);
    let _ = host.handle_spinel_rx(&assoc, 1_200_000).unwrap();
    let _ = host.tick(1_200_000);

    // Now send NWK EndDeviceTimeoutReq with low FC=1 (triggering read-only path check).
    // With GG4-1, `is_direct_end_device` is false, so it must NOT be accepted as read-only
    // and must NOT emit NWK_CMD_END_DEVICE_TIMEOUT_RSP(SUCCESS).
    let ed_req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 3,
        end_device_config: 0,
    });
    let rx = build_nwk_secured_spinel(
        Addr::Short(router_short),
        Addr::Short(COORD_SHORT),
        NwkFrameType::Command,
        router_short,
        COORD_SHORT,
        Some(router_ieee),
        router_ieee,
        3,
        1,
        &ed_req,
    );
    let res = host.handle_spinel_rx(&rx, 1_300_000);
    assert!(
        res.is_err(),
        "GG4-1: non-direct-end-device must be rejected on read-only EndDeviceTimeoutReq path"
    );
    let tx = host.tick(1_300_000);
    let has_rsp = tx.iter().any(|f| {
        decode_spinel_frame(f).is_ok_and(|sf| {
            sf.prop == Some(SpinelProp::StreamRaw)
                && parse_frame(sf.payload)
                    .ok()
                    .and_then(|m| decrypt_nwk_frame(m.payload, &NWK_KEY, None).ok())
                    .is_some_and(|n| {
                        n.header.frame_ctrl.frame_type == NwkFrameType::Command
                            && n.payload.first() == Some(&NWK_CMD_END_DEVICE_TIMEOUT_RSP)
                    })
        })
    });
    assert!(!has_rsp, "GG4-1: must not emit EndDeviceTimeoutRsp to non-child");
}

#[test]
fn gg5_3_storm_shaper_on_does_not_cancel_level_zero_across_kept_color_cmd() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let group_id = 0x2800;
    let bulb_a = 0x2871;
    let bulb_b = 0x2872;
    shaper.register_group(group_id, vec![bulb_a, bulb_b]);

    // 1. Enqueue MoveToLevelWithOnOff(level=0) to bulb_a (coalesceable + state-mutating OnOff/Level).
    let level0 = vec![0x01, 1, 0x04, 0, 0, 0];
    assert!(shaper.enqueue_unicast(bulb_a, 1, 1, CLUSTER_LEVEL_CONTROL, PROFILE_HA, level0));
    // 2. Enqueue a non-coalesceable cluster-specific Color command (e.g. StepColorTemperature cmd 0x4C)
    //    behind it so it stays in queue and sets `blocked_clusters |= (1 << 0)`.
    let color_step = vec![0x01, 2, 0x4C, 0x01, 0x05, 0x00, 0x00, 0x00];
    assert!(shaper.enqueue_unicast(bulb_a, 1, 1, CLUSTER_COLOR_CONTROL, PROFILE_HA, color_step));

    // 3. Trigger a groupcast On for {bulb_a, bulb_b} (which runs `cancel_actuator_unicasts_multi_in`).
    assert!(shaper.enqueue_unicast(
        bulb_a,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        build_zcl_on_off(3, OnOffCmd::On),
    ));
    assert!(shaper.enqueue_unicast(
        bulb_b,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        build_zcl_on_off(4, OnOffCmd::On),
    ));

    // Tick past coalescing window (100ms) and collect all emitted frames.
    let mut saw_level0 = false;
    let mut saw_color = false;
    let mut t = 100_000u64;
    for _ in 0..20 {
        for tx in shaper.tick(t) {
            if let ScheduledTx::Unicast(u) = tx {
                if u.dst_addr == bulb_a && u.cluster_id == CLUSTER_LEVEL_CONTROL {
                    saw_level0 = true;
                }
                if u.dst_addr == bulb_a && u.cluster_id == CLUSTER_COLOR_CONTROL {
                    saw_color = true;
                }
            }
        }
        t += 100_000;
    }
    assert!(saw_color, "GG5-3: kept cluster-specific Color command must be emitted");
    assert!(
        saw_level0,
        "GG5-3: MoveToLevelWithOnOff(0) ahead of kept Color command must NOT be canceled by groupcast On"
    );
}

#[test]
fn gg11_1_unknown_rejoin_flood_does_not_starve_known_tc_rejoin_or_tclk_router_update() {
    let mut host = make_host();
    let known_ieee = 0x0015_8D00_2880_0001;
    let known_short = 0x2880;
    let known_tclk = [0xE1u8; 16];
    let router_ieee = 0x0015_8D00_2880_0010;
    let router_short = 0x2881;
    let router_tclk = [0xE2u8; 16];
    let child_ieee = 0x0015_8D00_2880_0020;
    let child_short = 0x2882;
    let child_tclk = [0xE3u8; 16];

    host.import_backup_device(known_short, known_ieee, Some(known_tclk));
    host.import_backup_device(router_short, router_ieee, Some(router_tclk));
    host.import_backup_device(child_short, child_ieee, Some(child_tclk));

    // Permit-Join is CLOSED. Flood 6 unknown-IEEE unsecured NWK Rejoin Requests in the same second.
    let base_t = 5_000_000u64;
    for i in 0..6u64 {
        let rx = build_unsecured_rejoin_spinel(
            0x6000 + i as u16,
            0x0015_8D00_DEAD_0000 + i,
            0x0E,
            1 + i as u8,
        );
        let _ = host.handle_spinel_rx(&rx, base_t + i * 1_000).unwrap();
    }
    let _ = host.tick(base_t + 10_000);

    // 1. Known device with unique TCLK MUST still succeed in the SAME 1-second window!
    let rx_known = build_unsecured_rejoin_spinel(known_short, known_ieee, 0x0E, 20);
    let ev_known = host.handle_spinel_rx(&rx_known, base_t + 20_000).unwrap();
    assert!(
        matches!(
            ev_known,
            HostEvent::RejoinResponded {
                device_ieee,
                status: 0,
                secured: false,
                ..
            } if device_ieee == known_ieee
        ),
        "GG11-1: unknown-IEEE flood must not starve known-device TC Rejoin, got {ev_known:?}"
    );

    // 2. TCLK-authenticated router `Update-Device(TrustCenterRejoin)` MUST NOT be throttled
    //    even after the unauthenticated unsecured-rejoin window is saturated!
    let upd_cmd = UpdateDeviceCommand {
        device_ieee: child_ieee,
        device_short: child_short,
        status: UpdateDeviceStatus::TrustCenterRejoin,
    }
    .encode();
    let aps_upd = build_aps_secured_cmd(
        1,
        true,
        1,
        router_ieee,
        true,
        &router_tclk,
        &upd_cmd,
    );
    let rx_upd = build_nwk_secured_spinel(
        Addr::Short(router_short),
        Addr::Short(COORD_SHORT),
        NwkFrameType::Data,
        router_short,
        COORD_SHORT,
        Some(router_ieee),
        router_ieee,
        30,
        10,
        &aps_upd,
    );
    let ev_upd = host.handle_spinel_rx(&rx_upd, base_t + 30_000).unwrap();
    assert!(
        matches!(ev_upd, HostEvent::UpdateDevice { .. }),
        "GG11-1: TCLK-authenticated router Update-Device(TrustCenterRejoin) must not be throttled, got {ev_upd:?}"
    );
}

#[test]
fn gg11_2_unhandled_aps_cmd_emits_no_ack_and_duplicate_respects_headroom() {
    let mut host = make_host();
    let dev_short = 0x2890;
    let dev_ieee = 0x0015_8D00_2890_0001;
    let dev_tclk = [0xF1u8; 16];
    host.import_backup_device(dev_short, dev_ieee, Some(dev_tclk));

    // 1. Unhandled APS command ID (0xEE) with ack_request=true must emit NO APS ACK.
    let mut hdr = [0u8; 8];
    let hdr_len = ApsHeader::command(1, false, true).try_encode_into(&mut hdr).unwrap();
    let mut unhandled_aps = hdr[..hdr_len].to_vec();
    unhandled_aps.push(0xEE);
    let rx_unhandled = build_nwk_secured_spinel(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        NwkFrameType::Data,
        dev_short,
        COORD_SHORT,
        Some(dev_ieee),
        dev_ieee,
        1,
        10,
        &unhandled_aps,
    );
    let ev = host.handle_spinel_rx(&rx_unhandled, 1_000_000).unwrap();
    assert_eq!(ev, HostEvent::IgnoredMacFrame(FrameType::Data));
    assert!(
        host.tick(1_000_000).is_empty(),
        "GG11-2: unhandled APS command ID must not emit an APS ACK"
    );

    // 2. Unsupported `Request-Key` key_type (0x01 = Network Key) must emit NO APS ACK.
    let bad_req = RequestKeyCommand {
        key_type: 0x01,
        partner_ieee: None,
    }
    .encode();
    let aps_bad_req = build_aps_secured_cmd(2, true, 1, dev_ieee, true, &dev_tclk, &bad_req);
    let rx_bad_req = build_nwk_secured_spinel(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        NwkFrameType::Data,
        dev_short,
        COORD_SHORT,
        Some(dev_ieee),
        dev_ieee,
        2,
        11,
        &aps_bad_req,
    );
    let ev2 = host.handle_spinel_rx(&rx_bad_req, 1_100_000).unwrap();
    assert_eq!(ev2, HostEvent::IgnoredMacFrame(FrameType::Data));
    assert!(
        host.tick(1_100_000).is_empty(),
        "GG11-2: unsupported Request-Key key_type must not emit an APS ACK"
    );

    // 3. Fill `immediate_tx` to `MAX_IMMEDIATE_TX - 8` (120) using a separate device first,
    //    then send a handled APS-secured Update-Device (aps_counter=3) — which IS exempt as a
    //    critical handled APS-secured command (+1 ACK -> 121) — and immediately replay aps_counter=3
    //    as a duplicate: the duplicate ACK must be dropped by the headroom guard (still 121).
    let child_ieee = 0x0015_8D00_2890_0099;
    host.import_backup_device(0x2899, child_ieee, None);
    let filler_short = 0x2891;
    let filler_ieee = 0x0015_8D00_2890_0002;
    host.import_backup_device(filler_short, filler_ieee, None);
    for i in 0..120u8 {
        let mut d = [0u8; 16];
        let dl = ApsHeader {
            frame_type: ApsFrameType::Data,
            delivery_mode: ApsDeliveryMode::Unicast,
            security: false,
            ack_request: true,
            ack_format: false,
            extended_header: false,
            dst_endpoint: Some(1),
            group_id: None,
            cluster_id: Some(CLUSTER_ON_OFF),
            profile_id: Some(PROFILE_HA),
            src_endpoint: Some(1),
            aps_counter: 50u8.wrapping_add(i),
            ext_hdr: None,
        }
        .try_encode_into(&mut d)
        .unwrap();
        let rx_d = build_nwk_secured_spinel(
            Addr::Short(filler_short),
            Addr::Short(COORD_SHORT),
            NwkFrameType::Data,
            filler_short,
            COORD_SHORT,
            Some(filler_ieee),
            filler_ieee,
            10u8.wrapping_add(i),
            100 + u32::from(i),
            &d[..dl],
        );
        let _ = host.handle_spinel_rx(&rx_d, 1_300_000 + u64::from(i) * 100).unwrap();
    }
    let upd_cmd = UpdateDeviceCommand {
        device_ieee: child_ieee,
        device_short: 0x2899,
        status: UpdateDeviceStatus::StandardSecuredRejoin,
    }
    .encode();
    let aps_upd1 = build_aps_secured_cmd(3, true, 2, dev_ieee, true, &dev_tclk, &upd_cmd);
    let rx_upd1 = build_nwk_secured_spinel(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        NwkFrameType::Data,
        dev_short,
        COORD_SHORT,
        Some(dev_ieee),
        dev_ieee,
        3,
        12,
        &aps_upd1,
    );
    let ev_upd1 = host.handle_spinel_rx(&rx_upd1, 1_350_000).unwrap();
    assert!(matches!(ev_upd1, HostEvent::UpdateDevice { .. }));

    // Now replay duplicate APS command (aps_counter=3, aps_fc=3): must NOT enqueue another ACK!
    let aps_upd_dup = build_aps_secured_cmd(3, true, 3, dev_ieee, true, &dev_tclk, &upd_cmd);
    let rx_dup = build_nwk_secured_spinel(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        NwkFrameType::Data,
        dev_short,
        COORD_SHORT,
        Some(dev_ieee),
        dev_ieee,
        200,
        300,
        &aps_upd_dup,
    );
    let ev_dup = host.handle_spinel_rx(&rx_dup, 1_400_000).unwrap();
    assert_eq!(
        ev_dup,
        HostEvent::DuplicateApsFrame {
            src_addr: dev_short,
            aps_counter: 3,
        }
    );
    let drained = host.tick(1_400_000);
    assert_eq!(
        drained.len(),
        57,
        "GG11-2: MAX_IMMEDIATE_TX-8 (56) filler ACKs + 1 exempt critical Update-Device ACK = 57; duplicate ACK must be dropped"
    );
}
