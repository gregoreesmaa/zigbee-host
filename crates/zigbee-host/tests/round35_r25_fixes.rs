//! Targeted regression tests for Round 25 consolidated audit fixes in `zigbee-host`
//! (`DD1-1`, `DD1-2`, `DD1-3`, `DD1-4`, `DD2-1`, `DD2-2`, `DD5-2`, `DD7-3`, `DD11-2`).

#![forbid(unsafe_code)]

use ieee802154_core::aes_ccm::{ccm_star_encrypt, SecurityLevel};
use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    ApsDeliveryMode, DeviceAnnce, UpdateDeviceCommand, UpdateDeviceStatus, VerifyKeyCommand,
    CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF,
};
use zigbee_host::green_power::{GpAppId, GpError, GpReplayTable};
use zigbee_host::nwk::{
    build_rejoin_request_cmd, NwkDiscoverRoute, NwkFrameType, RejoinRequestCmd,
    NWK_BROADCAST_RX_ON_IDLE,
};
use zigbee_host::storm_shaper::{StormShaper, StormShaperConfig};
use zigbee_host::{
    encrypt_nwk_frame, ApsHeader, HostEvent, NwkAuxSecHeader, NwkFrameControl, NwkHeader,
    ZigbeeHost, ZigbeeHostConfig, MAC_ASSOC_STATUS_PAN_AT_CAPACITY, MAC_ASSOC_STATUS_SUCCESS,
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
    host.set_tclk_rng_seed([0x25; 32]);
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

fn encrypt_aps_cmd(
    aps_counter: u8,
    aps_fc: u32,
    src_ieee: u64,
    cmd_payload: &[u8],
    key: &[u8; 16],
) -> Vec<u8> {
    let hdr = ApsHeader::command(aps_counter, true, true).encode();
    let aux_sec_ctrl: u8 = 0x20;
    let mut aux = Vec::with_capacity(13);
    aux.push(aux_sec_ctrl);
    aux.extend_from_slice(&aps_fc.to_le_bytes());
    aux.extend_from_slice(&src_ieee.to_le_bytes());
    let mut aad = Vec::with_capacity(hdr.len() + aux.len());
    aad.extend_from_slice(&hdr);
    aad.extend_from_slice(&aux);
    aad[hdr.len()] = aux_sec_ctrl | 0x05;
    let mut nonce = [0u8; 13];
    nonce[0..8].copy_from_slice(&src_ieee.to_le_bytes());
    nonce[8..12].copy_from_slice(&aps_fc.to_le_bytes());
    nonce[12] = aux_sec_ctrl | 0x05;
    let mut cipher = cmd_payload.to_vec();
    let mut mic = [0u8; 4];
    let mic_len = ccm_star_encrypt(
        key,
        &nonce,
        &aad,
        &mut cipher,
        SecurityLevel::EncMic32,
        &mut mic,
    )
    .unwrap();
    let mut frame = hdr;
    frame.extend_from_slice(&aux);
    frame.extend_from_slice(&cipher);
    frame.extend_from_slice(&mic[..mic_len]);
    frame
}

fn build_mac_assoc_req_spinel(src_ieee: u64, capability: u8, seq: u8) -> Vec<u8> {
    let payload = [MAC_CMD_ASSOC_REQ, capability];
    let fb = FrameBuilder {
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
        payload: &payload,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let n = build_frame(&fb, &mut psdu).unwrap();
    wrap_psdu_spinel(&psdu[..n])
}

fn build_unsecured_rejoin_spinel(
    mac_src: Addr,
    nwk_src: u16,
    device_ieee: u64,
    capability: u8,
    seq: u8,
) -> Vec<u8> {
    let cmd = build_rejoin_request_cmd(&RejoinRequestCmd { capability });
    let nwk_hdr = NwkHeader {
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
        src_addr: nwk_src,
        radius: 1,
        seq_num: seq,
        dst_ieee: None,
        src_ieee: Some(device_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let mut nwk = nwk_hdr.encode();
    nwk.extend_from_slice(&cmd);
    let src_addr_mode = match mac_src {
        Addr::Short(_) => AddrMode::Short,
        Addr::Extended(_) => AddrMode::Extended,
        Addr::None => AddrMode::None,
    };
    let fb = FrameBuilder {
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
        seq_num: Some(seq),
        dst_pan_id: Some(PAN_ID),
        dst_addr: Addr::Short(COORD_SHORT),
        src_pan_id: None,
        src_addr: mac_src,
        aux_security: None,
        header_ies: &[],
        payload: &nwk,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let n = build_frame(&fb, &mut psdu).unwrap();
    wrap_psdu_spinel(&psdu[..n])
}

#[allow(clippy::too_many_arguments)]
fn build_secured_nwk_spinel(
    mac_src: Addr,
    mac_dst: Addr,
    nwk_src: u16,
    nwk_dst: u16,
    nwk_src_ieee: Option<u64>,
    aux_src_ieee: u64,
    frame_type: NwkFrameType,
    seq: u8,
    nwk_fc: u32,
    payload: &[u8],
) -> Vec<u8> {
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl {
            frame_type,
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
        radius: 10,
        seq_num: seq,
        dst_ieee: None,
        src_ieee: nwk_src_ieee,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, aux_src_ieee, 0);
    let enc = encrypt_nwk_frame(&nwk_hdr, &aux, payload, &NWK_KEY).unwrap();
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
    let fb = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::Data,
            security_enabled: false,
            frame_pending: false,
            ack_request: false,
            pan_id_compression: true,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode,
            frame_version: FrameVersion::Ieee2003,
            src_addr_mode,
        },
        seq_num: Some(seq),
        dst_pan_id: Some(PAN_ID),
        dst_addr: mac_dst,
        src_pan_id: None,
        src_addr: mac_src,
        aux_security: None,
        header_ies: &[],
        payload: &enc,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let n = build_frame(&fb, &mut psdu).unwrap();
    wrap_psdu_spinel(&psdu[..n])
}

/// DD1-1: Unsecured and secured NWK Rejoin Requests with invalid `mac_src`
/// (`0x0000` or `0xFFF8..=0xFFFF`) must be rejected cleanly without binding or mutating state.
#[test]
fn dd1_1_rejoin_request_invalid_mac_src_rejected() {
    let mut host = make_host();
    let t0 = 10_000_000;
    host.permit_join(60, t0);

    let ieee1 = 0x0015_8D00_00DD_0101;
    let ieee2 = 0x0015_8D00_00DD_0102;

    for &(bad_short, ieee, seq) in &[(0x0000u16, ieee1, 1u8), (0xFFFFu16, ieee2, 2u8)] {
        let rx = build_unsecured_rejoin_spinel(Addr::Short(bad_short), bad_short, ieee, 0x80, seq);
        let ev = host.handle_spinel_rx(&rx, t0 + u64::from(seq) * 1_000).unwrap();
        assert_eq!(
            ev,
            HostEvent::IgnoredMacFrame(FrameType::Data),
            "unsecured Rejoin with invalid mac_src {bad_short:#06x} must be ignored"
        );
        assert!(
            host.ieee_to_short(ieee).is_none(),
            "invalid mac_src {bad_short:#06x} must not bind device"
        );
    }

    // Secured Rejoin Request with mac_src = 0x0000 / 0xFFFF must also be rejected as non-direct.
    let dev_ieee = 0x0015_8D00_00DD_0103;
    host.import_backup_device(0x3100, dev_ieee, Some([0x31; 16]));
    let cmd = build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x80 });
    let sec_rx = build_secured_nwk_spinel(
        Addr::Short(0xFFFF),
        Addr::Short(COORD_SHORT),
        0xFFFF,
        COORD_SHORT,
        Some(dev_ieee),
        dev_ieee,
        NwkFrameType::Command,
        3,
        10,
        &cmd,
    );
    let ev = host.handle_spinel_rx(&sec_rx, t0 + 10_000).unwrap();
    assert!(matches!(ev, HostEvent::NwkCommand { .. }));
    assert_eq!(
        host.indirect_tx_len(dev_ieee),
        0,
        "secured Rejoin with invalid mac_src must not enqueue Rejoin Response"
    );
}

/// DD1-2: `preserve_verified_existing` must never evict another verified-TCLK device's
/// `is_denied` indirect queue when `indirect_tx_queue.len() == 32 && denied_devices_count < 4`.
#[test]
fn dd1_2_preserve_verified_existing_does_not_evict_verified_tclk_denied_queue() {
    let mut host = make_host();
    let t0 = 10_000_000;
    host.permit_join(60, t0);

    // Fresh host with 31 known sleepy devices having normal (non-denied) indirect TX queues
    // (via secured NWK Rejoin Requests) + 1 verified-TCLK device A with an `is_denied` indirect
    // slot => total 32 devices, denied_devices_count = 1 < 4.
    let mut host = make_host();
    let t0 = 10_000_000;
    host.permit_join(60, t0);
    let rejoin_cmd = build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x80 });
    for i in 0..31u16 {
        let ieee = 0x0015_8D00_DD12_1001 + u64::from(i);
        let short = 0x2000 + i;
        host.import_backup_device(short, ieee, Some([0x41; 16]));
        let rx = build_secured_nwk_spinel(
            Addr::Short(short),
            Addr::Short(COORD_SHORT),
            short,
            COORD_SHORT,
            Some(ieee),
            ieee,
            NwkFrameType::Command,
            (i as u8).wrapping_add(1),
            10,
            &rejoin_cmd,
        );
        let _ = host.handle_spinel_rx(&rx, t0 + u64::from(i) * 1_000).unwrap();
        assert!(
            host.indirect_tx_len(ieee) > 0,
            "sleepy child {i} should have a normal indirect TX queued"
        );
    }

    // Verified-TCLK device A takes the 32nd slot with `is_denied = true` (via preserve_verified_existing).
    let dev_a_short = 0x4100u16;
    let dev_a_ieee = 0x0015_8D00_DD12_AAA1u64;
    host.import_backup_device(dev_a_short, dev_a_ieee, Some([0xAA; 16]));
    let assoc_a = build_mac_assoc_req_spinel(dev_a_ieee, 0x80, 50);
    let ev_a = host.handle_spinel_rx(&assoc_a, t0 + 100_000).unwrap();
    assert!(matches!(
        ev_a,
        HostEvent::AssociationResponded {
            status: MAC_ASSOC_STATUS_SUCCESS,
            ..
        }
    ));
    assert!(host.indirect_tx_len(dev_a_ieee) > 0);

    // Verified-TCLK device B now sends MAC AssociationRequest at len == 32, denied_devices_count == 1.
    // There is NO non-verified denied candidate, so B must get PAN_AT_CAPACITY and A's queue must survive!
    let dev_b_short = 0x4200u16;
    let dev_b_ieee = 0x0015_8D00_DD12_BBB2u64;
    host.import_backup_device(dev_b_short, dev_b_ieee, Some([0xBB; 16]));
    let assoc_b = build_mac_assoc_req_spinel(dev_b_ieee, 0x80, 51);
    let ev_b = host.handle_spinel_rx(&assoc_b, t0 + 110_000).unwrap();
    assert!(
        matches!(
            ev_b,
            HostEvent::AssociationResponded {
                status: MAC_ASSOC_STATUS_PAN_AT_CAPACITY,
                ..
            }
        ),
        "DD1-2: must return PAN_AT_CAPACITY instead of evicting verified-TCLK device A, got {ev_b:?}"
    );
    assert!(
        host.indirect_tx_len(dev_a_ieee) > 0,
        "DD1-2: verified-TCLK device A's indirect queue must NOT be evicted"
    );
}

/// DD1-3: 4 denied unknown AssociationRequests while Permit-Join is closed must not DoS
/// an `is_known` sleepy device's TC rejoin.
#[test]
fn dd1_3_closed_pj_known_sleepy_tc_rejoin_evicts_unknown_denied_slot() {
    let mut host = make_host();
    let t0 = 10_000_000;

    let known_short = 0x5100u16;
    let known_ieee = 0x0015_8D00_DD13_0001u64;
    host.import_backup_device(known_short, known_ieee, Some([0x51; 16]));

    // Fill all 4 denied indirect slots with unknown AssociationRequests while PJ is closed.
    let mut unknown_ieees = Vec::new();
    for i in 0..4u64 {
        let u_ieee = 0x0015_8D00_DD13_9000 + i;
        unknown_ieees.push(u_ieee);
        let assoc = build_mac_assoc_req_spinel(u_ieee, 0x80, (i as u8) + 1);
        let _ = host.handle_spinel_rx(&assoc, t0 + i * 1_000).unwrap();
        assert!(host.indirect_tx_len(u_ieee) > 0);
    }

    // Now the known verified-TCLK sleepy device performs an unsecured NWK Rejoin Request.
    let rejoin = build_unsecured_rejoin_spinel(
        Addr::Short(known_short),
        known_short,
        known_ieee,
        0x80,
        10,
    );
    let _ = host.handle_spinel_rx(&rejoin, t0 + 100_000).unwrap();
    assert!(
        host.indirect_tx_len(known_ieee) >= 2,
        "DD1-3: known sleepy TC rejoin must evict oldest unknown denied slot and queue RejoinRsp + TransportKey, got {}",
        host.indirect_tx_len(known_ieee)
    );
    assert_eq!(
        host.indirect_tx_len(unknown_ieees[0]),
        0,
        "DD1-3: oldest unknown denied device must have been evicted"
    );
}

/// DD1-4: `preserve_verified_existing` when `device_ieee` is already in `indirect_tx_queue`
/// at per-device cap returns `PAN_AT_CAPACITY` if unexpired, and prunes + succeeds once expired.
#[test]
fn dd1_4_preserve_verified_existing_per_device_cap_and_expiry_prune() {
    let mut host = make_host();
    let t0 = 10_000_000;
    let dev_short = 0x5200u16;
    let dev_ieee = 0x0015_8D00_DD14_0001u64;
    host.import_backup_device(dev_short, dev_ieee, Some([0x52; 16]));

    // Fill per-device denied cap (2 frames: RejoinRsp + TransportKey) via closed-PJ TC rejoin.
    let rejoin = build_unsecured_rejoin_spinel(Addr::Short(dev_short), dev_short, dev_ieee, 0x80, 1);
    let _ = host.handle_spinel_rx(&rejoin, t0).unwrap();
    assert_eq!(host.indirect_tx_len(dev_ieee), 2);

    // Open PJ and send MAC AssociationRequest while the 2 denied entries are still unexpired.
    host.permit_join(60, t0 + 100_000);
    let assoc1 = build_mac_assoc_req_spinel(dev_ieee, 0x80, 2);
    let ev1 = host.handle_spinel_rx(&assoc1, t0 + 200_000).unwrap();
    assert!(
        matches!(
            ev1,
            HostEvent::AssociationResponded {
                status: MAC_ASSOC_STATUS_PAN_AT_CAPACITY,
                ..
            }
        ),
        "DD1-4: unexpired per-device denied cap must return PAN_AT_CAPACITY cleanly, got {ev1:?}"
    );
    assert!(!host.is_sleepy_reply_target(dev_short, t0 + 200_000));

    // Advance past MAC_TRANSACTION_PERSISTENCE_TIME_US (7.68 s): expired entries are pruned -> SUCCESS!
    let assoc2 = build_mac_assoc_req_spinel(dev_ieee, 0x80, 3);
    let ev2 = host.handle_spinel_rx(&assoc2, t0 + 8_000_000).unwrap();
    assert!(
        matches!(
            ev2,
            HostEvent::AssociationResponded {
                status: MAC_ASSOC_STATUS_SUCCESS,
                ..
            }
        ),
        "DD1-4: once expired, per-device entries must be pruned and association must succeed, got {ev2:?}"
    );
}

/// DD2-1: Multi-hop NWK-only `Verify-Key` without `nwk.src_ieee` must resolve
/// `aps_originator_ieee` to the joiner (not the relaying router's `aux.source_ieee`).
#[test]
fn dd2_1_multihop_nwk_only_verify_key_without_nwk_src_ieee_resolves_joiner() {
    let mut host = make_host();
    let t0 = 10_000_000;

    let router_short = 0x2222u16;
    let router_ieee = 0x0015_8D00_DD21_0001u64;
    let joiner_short = 0x6222u16;
    let joiner_ieee = 0x0015_8D00_DD21_0002u64;
    let joiner_tclk = [0x62u8; 16];

    host.import_backup_device(router_short, router_ieee, Some([0x22; 16]));
    // Joiner has an active pending TCLK, but is NOT yet in short_to_ieee or pending_join_timeouts.
    host.register_pending_tclk(joiner_ieee, joiner_tclk);

    let verify = VerifyKeyCommand::for_tclk(joiner_ieee, &joiner_tclk);
    let mut aps = ApsHeader::command(1, false, false).encode();
    aps.extend_from_slice(&verify.encode());

    // Multi-hop relayed frame: mac_src = router_short != joiner_short, nwk.src_ieee = None,
    // aux.source_ieee = router_ieee.
    let rx = build_secured_nwk_spinel(
        Addr::Short(router_short),
        Addr::Short(COORD_SHORT),
        joiner_short,
        COORD_SHORT,
        None,
        router_ieee,
        NwkFrameType::Data,
        1,
        10,
        &aps,
    );
    let ev = host.handle_spinel_rx(&rx, t0 + 50_000).unwrap();
    assert_eq!(
        ev,
        HostEvent::TclkVerified {
            device_ieee: joiner_ieee
        },
        "DD2-1: multi-hop Verify-Key without nwk.src_ieee must verify joiner, not fail against router"
    );

    // Retry within VERIFY_KEY_RETRY_GRACE_US (when pending_tclk_keys is already consumed,
    // matched via last_confirm_keys) must also succeed!
    let mut aps_retry = ApsHeader::command(2, false, false).encode();
    aps_retry.extend_from_slice(&verify.encode());
    let rx_retry = build_secured_nwk_spinel(
        Addr::Short(router_short),
        Addr::Short(COORD_SHORT),
        joiner_short,
        COORD_SHORT,
        None,
        router_ieee,
        NwkFrameType::Data,
        2,
        11,
        &aps_retry,
    );
    let ev_retry = host.handle_spinel_rx(&rx_retry, t0 + 100_000).unwrap();
    assert_eq!(
        ev_retry,
        HostEvent::TclkVerified {
            device_ieee: joiner_ieee
        },
        "DD2-1: multi-hop Verify-Key retry within grace window must also resolve joiner"
    );
}

/// DD2-2: Multi-hop `Update-Device(TrustCenterRejoin)` for a verified-TCLK device with an
/// unbound new short address must seed a fallback source route via the reporting router.
#[test]
fn dd2_2_multihop_update_device_tc_rejoin_seeds_fallback_source_route_for_unbound_new_short() {
    let mut host = make_host();
    let t0 = 10_000_000;

    let router_short = 0x2233u16;
    let router_ieee = 0x0015_8D00_DD22_0001u64;
    let dev_old_short = 0x3333u16;
    let dev_new_short = 0x4444u16;
    let dev_ieee = 0x0015_8D00_DD22_0002u64;

    let router_tclk = [0x22u8; 16];
    host.import_backup_device(router_short, router_ieee, Some(router_tclk));
    host.import_backup_device(dev_old_short, dev_ieee, Some([0x33; 16]));

    let upd = UpdateDeviceCommand {
        device_ieee: dev_ieee,
        device_short: dev_new_short,
        status: UpdateDeviceStatus::TrustCenterRejoin,
    };
    let aps = encrypt_aps_cmd(1, 1, router_ieee, &upd.encode(), &router_tclk);

    let rx = build_secured_nwk_spinel(
        Addr::Short(router_short),
        Addr::Short(COORD_SHORT),
        router_short,
        COORD_SHORT,
        Some(router_ieee),
        router_ieee,
        NwkFrameType::Data,
        1,
        10,
        &aps,
    );
    let _ = host.handle_spinel_rx(&rx, t0).unwrap();
    assert_eq!(
        host.source_routes().get_relays(dev_new_short),
        Some(&[router_short][..]),
        "DD2-2: fallback source route via reporting router must be seeded for unbound new short"
    );
}

/// DD5-2: `StormShaper` must couple `CLUSTER_ON_OFF` and `CLUSTER_LEVEL_CONTROL` barriers
/// symmetrically for both unicast coalescing and groupcast supersession.
#[test]
fn dd5_2_storm_shaper_onoff_level_cross_cluster_barriers() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let t0 = 1_000_000;
    let dev = 0x1234u16;
    shaper.register_group(0x0001, [dev]);

    // 1. Enqueue MoveToLevel (LevelControl), then Global ReadAttributes on OnOff (non-coalesceable),
    //    then another MoveToLevel (LevelControl). The ReadAttributes on OnOff must act as a barrier
    //    preventing the second MoveToLevel from coalescing over the first!
    let level_1 = vec![0x01, 0x01, 0x00, 0x40, 0x0A, 0x00]; // MoveToLevel(0x40)
    let onoff_read = vec![0x00, 0x02, 0x00, 0x00, 0x00]; // Global ReadAttributes(0x0000) on OnOff
    let level_2 = vec![0x01, 0x03, 0x00, 0x80, 0x0A, 0x00]; // MoveToLevel(0x80)

    assert!(shaper.enqueue_unicast(dev, 1, 1, CLUSTER_LEVEL_CONTROL, 0x0104, level_1));
    assert!(shaper.enqueue_unicast(dev, 1, 1, CLUSTER_ON_OFF, 0x0104, onoff_read));
    assert!(shaper.enqueue_unicast(dev, 1, 1, CLUSTER_LEVEL_CONTROL, 0x0104, level_2));
    assert_eq!(
        shaper.queued_unicast_count(),
        3,
        "DD5-2: Global ReadAttributes on OnOff must block LevelControl coalescing across it"
    );

    // 2. Sending Off (`enqueue_light_on_off`) invokes `cancel_off_superseded_unicasts` ->
    //    `cancel_actuator_unicasts_multi_in`: it MUST cancel `level_2` in front of `onoff_read`,
    //    while preserving `level_1` behind the `onoff_read` cross-cluster barrier!
    let dev2 = 0x1235u16;
    shaper.register_group(0x0001, [dev, dev2]);
    shaper.enqueue_light_on_off(dev, false, t0 + 3_000);
    shaper.enqueue_light_on_off(dev2, false, t0 + 3_000);
    let emitted = shaper.tick(t0 + 200_000);
    // `level_1` must still be emitted first (not canceled behind `onoff_read`), while `level_2`
    // was canceled and replaced by the fallback Off unicast for `dev` (plus `dev2`'s Off).
    let first_dev_tx = emitted
        .iter()
        .find_map(|tx| match tx {
            zigbee_host::storm_shaper::ScheduledTx::Unicast(u) if u.dst_addr == dev => Some(u),
            _ => None,
        })
        .expect("dev should have an emitted unicast");
    assert_eq!(
        first_dev_tx.payload,
        vec![0x01, 0x01, 0x00, 0x40, 0x0A, 0x00],
        "DD5-2: pre-barrier level_1 must be preserved behind OnOff ReadAttributes barrier"
    );
}

/// DD7-3: `GpReplayTable::check_and_update_ep_with_key_type` must allow individual-key promotion
/// over a higher shared-key FC on exact match, and must reject shared-key concrete-EP frames
/// when an individual wildcard entry (`0x00`) exists alongside a higher-FC shared wildcard (`0xFF`).
#[test]
fn dd7_3_gp_replay_exact_match_promotion_and_dual_wildcard_isolation() {
    let mut table = GpReplayTable::new();
    let ieee = 0x0015_8D00_DD73_0001u64;

    // Part 1: SrcId exact-match shared -> individual promotion with lower FC must succeed.
    assert!(table
        .check_and_update_ep_with_key_type(GpAppId::SrcId, 0x1122_3344, 0, 100, false)
        .is_ok());
    assert!(
        table
            .check_and_update_ep_with_key_type(GpAppId::SrcId, 0x1122_3344, 0, 10, true)
            .is_ok(),
        "DD7-3: individual key must be allowed to promote over a higher shared-key FC on exact match"
    );
    // Once promoted to individual, shared-key frame with even higher FC must be rejected.
    assert_eq!(
        table.check_and_update_ep_with_key_type(GpAppId::SrcId, 0x1122_3344, 0, 200, false),
        Err(GpError::ReplayDetected)
    );

    // Part 2: IEEE concrete-EP exact-match shared -> individual promotion with lower FC must succeed.
    assert!(table
        .check_and_update_ep_with_key_type(GpAppId::Ieee, ieee, 0x01, 100, false)
        .is_ok());
    assert!(
        table
            .check_and_update_ep_with_key_type(GpAppId::Ieee, ieee, 0x01, 5, true)
            .is_ok(),
        "DD7-3: IEEE concrete-EP individual key must promote over higher shared-key FC"
    );

    // Part 3: Dual-wildcard isolation: wildcard 0x00 has individual key (FC=10),
    // wildcard 0xFF has shared key (FC=50). A shared-key concrete-EP frame (EP=2, FC=60)
    // must be rejected because `ieee_wildcard_individual` is true!
    let mut table2 = GpReplayTable::new();
    let ieee2 = 0x0015_8D00_DD73_0002u64;
    table2.seed_last_fc_ep_with_key_type(GpAppId::Ieee, ieee2, 0x00, 10, true);
    table2.seed_last_fc_ep_with_key_type(GpAppId::Ieee, ieee2, 0xFF, 50, false);
    assert_eq!(
        table2.check_and_update_ep_with_key_type(GpAppId::Ieee, ieee2, 0x02, 60, false),
        Err(GpError::ReplayDetected),
        "DD7-3: shared concrete-EP frame must be rejected when individual wildcard 0x00 exists alongside higher-FC shared wildcard 0xFF"
    );
}

/// DD11-2: Unbound `Device_annce` while Permit-Join is closed must return `IgnoredMacFrame`
/// instead of `DeviceAnnounced`.
#[test]
fn dd11_2_unbound_device_annce_while_pj_closed_returns_ignored() {
    let mut host = make_host();
    let t0 = 10_000_000;

    let dev_short = 0x7711u16;
    let dev_ieee = 0x0015_8D00_DD11_0002u64;
    let annce = DeviceAnnce {
        tsn: 1,
        nwk_addr: dev_short,
        ieee_addr: dev_ieee,
        capability: 0x8E,
    };
    let mut aps = ApsHeader {
        frame_type: zigbee_host::aps_zcl::ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Broadcast,
        ack_format: false,
        security: false,
        ack_request: false,
        extended_header: false,
        dst_endpoint: Some(0),
        group_id: None,
        cluster_id: Some(0x0013),
        profile_id: Some(0x0000),
        src_endpoint: Some(0),
        aps_counter: 1,
        ext_hdr: None,
    }
    .encode();
    aps.push(1); // ZDO TSN
    aps.extend_from_slice(&annce.nwk_addr.to_le_bytes());
    aps.extend_from_slice(&annce.ieee_addr.to_le_bytes());
    aps.push(annce.capability);

    let rx = build_secured_nwk_spinel(
        Addr::Short(dev_short),
        Addr::Short(0xFFFF),
        dev_short,
        NWK_BROADCAST_RX_ON_IDLE,
        Some(dev_ieee),
        dev_ieee,
        NwkFrameType::Data,
        1,
        10,
        &aps,
    );
    let ev = host.handle_spinel_rx(&rx, t0).unwrap();
    assert_eq!(
        ev,
        HostEvent::IgnoredMacFrame(FrameType::Data),
        "DD11-2: unbound Device_annce with PJ closed must return IgnoredMacFrame"
    );
    assert!(host.short_to_ieee(dev_short).is_none());
}
