//! Targeted regression tests for Round 22 consolidated audit fixes in `zigbee-host`
//! (`AA1-1`, `AA1-2`, `AA1-3`, `AA2-1`, `AA2-2`, `AA2-3`, `AA4-1`, `AA6-1`,
//!  `AA9-1`, `AA9-2`, `AA9-3`, `AA11-2`, `AA11-3`, `AA11-4`).

#![forbid(unsafe_code)]

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    build_zcl_on_off, derive_key_verify_hash, ApsDeliveryMode, ApsFrameType, DeviceAnnce, OnOffCmd,
    UpdateDeviceCommand, UpdateDeviceStatus, VerifyKeyCommand, CLUSTER_ON_OFF, PROFILE_HA,
    REQUEST_KEY_TYPE_TC_LINK_KEY, ZDO_DEVICE_ANNCE,
};
use zigbee_host::green_power::{GpAppId, GpError, GpReplayTable};
use zigbee_host::nwk::{
    build_end_device_timeout_req_cmd, build_rejoin_request_cmd, EndDeviceTimeoutReqCmd,
    RejoinRequestCmd, NWK_BROADCAST_RX_ON_IDLE,
};
use zigbee_host::storm_shaper::{ScheduledTx, StormShaper, StormShaperConfig};
use zigbee_host::{
    encrypt_nwk_frame, ApsHeader, DeviceType, HostEvent, NwkAuxSecHeader, NwkFrameControl,
    NwkFrameType, NwkHeader, ZigbeeHost, ZigbeeHostConfig, MAC_ASSOC_STATUS_PAN_ACCESS_DENIED,
    MAC_ASSOC_STATUS_PAN_AT_CAPACITY, MAC_ASSOC_STATUS_SUCCESS, MAX_DIRECT_MAC_PENDING_JOINS,
    MAX_INDIRECT_TX_DEVICES, MAX_PENDING_JOIN_INDIRECT_DEVICES,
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
    cfg.max_end_device_children = 16;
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

#[allow(clippy::too_many_arguments)]
fn build_secured_nwk_rx_ex(
    mac_src: Addr,
    mac_dst: Addr,
    nwk_src: u16,
    nwk_dst: u16,
    aux_src_ieee: u64,
    nwk_src_ieee: Option<u64>,
    frame_type: NwkFrameType,
    end_device_initiator: bool,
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
    fcf.end_device_initiator = end_device_initiator;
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
                ack_request: matches!(mac_dst, Addr::Short(s) if s < 0xFFF8),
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
    build_secured_nwk_rx_ex(
        mac_src,
        mac_dst,
        nwk_src,
        nwk_dst,
        aux_src_ieee,
        nwk_src_ieee,
        frame_type,
        false,
        radius,
        nwk_seq,
        nwk_fc,
        payload,
    )
}

fn build_mac_assoc_req(device_ieee: u64, capability: u8, seq: u8) -> Vec<u8> {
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

fn build_unsecured_nwk_rejoin_req(
    src_short: u16,
    device_ieee: u64,
    capability: u8,
    seq: u8,
) -> Vec<u8> {
    let payload = build_rejoin_request_cmd(&RejoinRequestCmd { capability });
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
    nwk.extend_from_slice(&payload);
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
            payload: &nwk,
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_spinel(&psdu[..len])
}

fn announce_direct_router(host: &mut ZigbeeHost, short: u16, ieee: u64, now_us: u64) {
    let annce = DeviceAnnce {
        tsn: 1,
        nwk_addr: short,
        ieee_addr: ieee,
        capability: 0x0E, // FFD Router
    };
    let mut aps = ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
    aps.extend_from_slice(&annce.encode());
    let rx = build_secured_nwk_rx(
        Addr::Short(short),
        Addr::Short(0xFFFF),
        short,
        NWK_BROADCAST_RX_ON_IDLE,
        ieee,
        Some(ieee),
        NwkFrameType::Data,
        5,
        1,
        1,
        &aps,
    );
    host.handle_spinel_rx(&rx, now_us).unwrap();
    assert_eq!(
        host.neighbors().get(short).map(|n| n.device_type),
        Some(DeviceType::Router)
    );
}

fn is_direct_child(host: &ZigbeeHost, ieee: u64) -> bool {
    host.export_snapshot()
        .devices
        .iter()
        .any(|d| d.ieee_addr == ieee && d.is_end_device)
}

/// AA1-1: An overheard 1-hop `Device_annce` after a router-mediated `Update-Device(TrustCenterRejoin)`
/// MUST NOT adopt the remote End Device as a direct child or wipe its fallback source route.
#[test]
fn r22_aa1_1_overheard_1hop_device_annce_after_router_tc_rejoin_does_not_hijack_remote_ed() {
    let mut host = make_host();
    let rtr_short = 0x2000u16;
    let rtr_ieee = 0x0015_8D00_0000_2000u64;
    let ed_old_short = 0x3001u16;
    let ed_new_short = 0x3002u16;
    let ed_ieee = 0x0015_8D00_0000_3001u64;

    host.import_backup_device(rtr_short, rtr_ieee, Some([0x11; 16]));
    host.import_backup_device(ed_old_short, ed_ieee, Some([0x22; 16]));

    // Router reports TC rejoin of verified-TCLK ED under rtr_short with new short ed_new_short.
    let ev = host
        .handle_update_device(
            rtr_short,
            UpdateDeviceCommand {
                device_ieee: ed_ieee,
                device_short: ed_new_short,
                status: UpdateDeviceStatus::TrustCenterRejoin,
            },
            1_000_000,
        )
        .unwrap();
    assert!(matches!(ev, HostEvent::UpdateDevice { .. }));

    // Coordinator overhears the ED's broadcast Device_annce directly over 1 hop (MAC src == ed_new_short).
    let annce = DeviceAnnce {
        tsn: 1,
        nwk_addr: ed_new_short,
        ieee_addr: ed_ieee,
        capability: 0x80, // sleepy EndDevice (not FFD, !rx_on_when_idle)
    };
    let mut aps = ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
    aps.extend_from_slice(&annce.encode());
    let rx = build_secured_nwk_rx(
        Addr::Short(ed_new_short),
        Addr::Short(0xFFFF),
        ed_new_short,
        NWK_BROADCAST_RX_ON_IDLE,
        ed_ieee,
        Some(ed_ieee),
        NwkFrameType::Data,
        5,
        1,
        1,
        &aps,
    );
    let ev = host.handle_spinel_rx(&rx, 2_000_000).unwrap();
    assert!(matches!(ev, HostEvent::DeviceAnnounced(_)));

    assert!(
        !is_direct_child(&host, ed_ieee),
        "AA1-1: overheard 1-hop Device_annce after router TC rejoin must NOT adopt remote ED as direct child"
    );
    assert_eq!(
        host.source_routes().get_relays(ed_new_short),
        Some(&[rtr_short][..]),
        "AA1-1: fallback source route via router parent must remain intact"
    );
}

/// AA1-2: Multi-hop `Verify-Key` (`aps.security == false`, `nwk.src_ieee == None`) MUST resolve
/// the pending joiner IEEE from the `Verify-Key` command body even when `short_to_ieee` currently
/// points to another non-TCLK holder on the same short address.
#[test]
fn r22_aa1_2_multihop_verify_key_without_nwk_src_ieee_resolves_pending_joiner_on_short_collision() {
    let mut host = make_host();
    host.permit_join(60, 1_000_000);

    let rtr_short = 0x2100u16;
    let rtr_ieee = 0x0015_8D00_0000_2100u64;
    let shared_short = 0x4100u16;
    let joiner_a = 0x0015_8D00_0000_4101u64;
    let joiner_b = 0x0015_8D00_0000_4102u64;

    host.import_backup_device(rtr_short, rtr_ieee, Some([0x33; 16]));
    // Existing verified-TCLK device `joiner_a` factory-resets and rejoins via router onto
    // `shared_short`, which is currently held by another unverified non-TCLK device `joiner_b`.
    host.import_backup_device(0x4099, joiner_a, Some([0x34; 16]));
    host.import_backup_device(shared_short, joiner_b, None);

    // Joiner A joins via router with short 0x4100 (recording pending_join_timeouts[joiner_a]
    // while short_to_ieee[shared_short] still points to joiner_b).
    host.handle_update_device(
        rtr_short,
        UpdateDeviceCommand {
            device_ieee: joiner_a,
            device_short: shared_short,
            status: UpdateDeviceStatus::StandardUnsecuredJoin,
        },
        1_100_000,
    )
    .unwrap();
    assert_eq!(host.short_to_ieee(shared_short), Some(joiner_b));

    let tclk_a = [0xA4u8; 16];
    host.register_pending_tclk(joiner_a, tclk_a);

    // Joiner A sends multi-hop Verify-Key with aps.security=false and nwk.src_ieee=None.
    let verify_cmd = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: joiner_a,
        initiator_hash: derive_key_verify_hash(&tclk_a),
    };
    let mut aps = ApsHeader {
        frame_type: ApsFrameType::Command,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: false,
        ack_request: true,
        extended_header: false,
        dst_endpoint: None,
        group_id: None,
        cluster_id: None,
        profile_id: None,
        src_endpoint: None,
        aps_counter: 1,
        ext_hdr: None,
    }
    .encode();
    aps.extend_from_slice(&verify_cmd.encode());

    let rx = build_secured_nwk_rx(
        Addr::Short(rtr_short),
        Addr::Short(COORD_SHORT),
        shared_short,
        COORD_SHORT,
        rtr_ieee,
        None,
        NwkFrameType::Data,
        5,
        10,
        10,
        &aps,
    );
    let ev = host.handle_spinel_rx(&rx, 1_500_000).unwrap();
    assert!(
        matches!(ev, HostEvent::TclkVerified { device_ieee } if device_ieee == joiner_a),
        "AA1-2: multi-hop Verify-Key without nwk.src_ieee must verify joiner_a despite short collision, got {ev:?}"
    );
    assert_eq!(host.device_link_key(joiner_a), tclk_a);
}

/// AA1-3: A spoofed multi-hop frame whose `nwk.src_ieee` disagrees with `short_to_ieee[src_addr]`
/// MUST NOT clear the victim's `pending_rejoin_sleepy` marker before `nwk_src_ieee_mismatch` rejects it.
#[test]
fn r22_aa1_3_multihop_nwk_src_ieee_mismatch_does_not_clear_pending_rejoin_sleepy() {
    let mut host = make_host();
    host.permit_join(60, 1_000_000);

    let rtr_short = 0x2200u16;
    let rtr_ieee = 0x0015_8D00_0000_2200u64;
    let victim_short = 0x4201u16;
    let victim_ieee = 0x0015_8D00_0000_4201u64;
    let other_short = 0x4202u16;
    let other_ieee = 0x0015_8D00_0000_4202u64;

    host.import_backup_device(rtr_short, rtr_ieee, None);
    host.import_backup_device(victim_short, victim_ieee, Some([0x44; 16]));
    host.import_backup_device(other_short, other_ieee, None);

    // Trigger pending_rejoin_sleepy for victim_ieee via sleepy MAC Assoc Request.
    let assoc = build_mac_assoc_req(victim_ieee, 0x80, 1);
    host.handle_spinel_rx(&assoc, 1_100_000).unwrap();

    // Attacker sends multi-hop frame with src_addr = other_short (bound to other_ieee),
    // but nwk.src_ieee = Some(victim_ieee).
    let zcl = build_zcl_on_off(1, OnOffCmd::On);
    let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    aps.extend_from_slice(&zcl);
    let spoof = build_secured_nwk_rx(
        Addr::Short(rtr_short),
        Addr::Short(COORD_SHORT),
        other_short,
        COORD_SHORT,
        rtr_ieee,
        Some(victim_ieee),
        NwkFrameType::Data,
        5,
        2,
        2,
        &aps,
    );
    let _ = host.handle_spinel_rx(&spoof, 1_200_000);

    // Consume pending_tc_rejoin_fc_reset via a normal direct frame so ONLY
    // pending_rejoin_sleepy can restore end_device_children on the subsequent Device_annce.
    let mut ed_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 2, false).encode();
    ed_aps.extend_from_slice(&zcl);
    let consume_tc = build_secured_nwk_rx(
        Addr::Short(victim_short),
        Addr::Short(COORD_SHORT),
        victim_short,
        COORD_SHORT,
        victim_ieee,
        Some(victim_ieee),
        NwkFrameType::Data,
        1,
        3,
        10,
        &ed_aps,
    );
    host.handle_spinel_rx(&consume_tc, 1_300_000).unwrap();

    let annce = DeviceAnnce {
        tsn: 2,
        nwk_addr: victim_short,
        ieee_addr: victim_ieee,
        capability: 0x80,
    };
    let mut annce_aps =
        ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 3, false).encode();
    annce_aps.extend_from_slice(&annce.encode());
    let rx = build_secured_nwk_rx(
        Addr::Short(victim_short),
        Addr::Short(0xFFFF),
        victim_short,
        NWK_BROADCAST_RX_ON_IDLE,
        victim_ieee,
        Some(victim_ieee),
        NwkFrameType::Data,
        1,
        4,
        11,
        &annce_aps,
    );
    host.handle_spinel_rx(&rx, 1_400_000).unwrap();
    assert!(
        is_direct_child(&host, victim_ieee),
        "AA1-3: spoofed multi-hop frame must not clear victim's pending_rejoin_sleepy"
    );
}

/// AA2-1: Pre-check `MAX_PENDING_JOIN_INDIRECT_DEVICES` before accepting MAC Association
/// or open-PJ sleepy unsecured NWK Rejoin, so denied joins return `PAN_AT_CAPACITY` without
/// mutating `devices` / `short_to_ieee` / `pending_join_timeouts`.
#[test]
fn r22_aa2_1_precheck_pending_join_indirect_capacity_on_mac_assoc_and_sleepy_rejoin() {
    let mut host = make_host();
    host.permit_join(60, 1_000_000);

    // Fill all MAX_PENDING_JOIN_INDIRECT_DEVICES (8) unverified indirect slots via MAC Assoc.
    for i in 0..MAX_PENDING_JOIN_INDIRECT_DEVICES {
        let ieee = 0x0015_8D00_AA21_0000u64 + (i as u64) + 1;
        let assoc = build_mac_assoc_req(ieee, 0x80, (i + 1) as u8);
        let ev = host
            .handle_spinel_rx(&assoc, 1_000_000 + (i as u64) * 100_000)
            .unwrap();
        assert!(matches!(
            ev,
            HostEvent::AssociationResponded {
                status: MAC_ASSOC_STATUS_SUCCESS,
                ..
            }
        ));
    }

    // 9th MAC Assoc must be rejected with PAN_AT_CAPACITY and MUST NOT mutate short_to_ieee.
    let overflow_mac_ieee = 0x0015_8D00_AA21_0099u64;
    let ev = host
        .handle_spinel_rx(&build_mac_assoc_req(overflow_mac_ieee, 0x80, 99), 2_000_000)
        .unwrap();
    assert!(
        matches!(
            ev,
            HostEvent::AssociationResponded {
                status: MAC_ASSOC_STATUS_PAN_AT_CAPACITY,
                ..
            }
        ),
        "AA2-1: 9th MAC Assoc must return PAN_AT_CAPACITY, got {ev:?}"
    );
    assert_eq!(host.ieee_to_short(overflow_mac_ieee), None);

    // Open-PJ sleepy unsecured NWK Rejoin must also return PAN_AT_CAPACITY without mutating tables.
    let overflow_rejoin_ieee = 0x0015_8D00_AA21_009Au64;
    let ev = host
        .handle_spinel_rx(
            &build_unsecured_nwk_rejoin_req(0x5555, overflow_rejoin_ieee, 0x80, 100),
            2_100_000,
        )
        .unwrap();
    assert!(
        matches!(
            ev,
            HostEvent::RejoinResponded {
                status: MAC_ASSOC_STATUS_PAN_AT_CAPACITY,
                ..
            }
        ),
        "AA2-1: open-PJ sleepy unsecured Rejoin at indirect cap must return PAN_AT_CAPACITY, got {ev:?}"
    );
    assert_eq!(host.ieee_to_short(overflow_rejoin_ieee), None);
}

/// AA11-2: Direct-MAC pending joins are capped at `MAX_DIRECT_MAC_PENDING_JOINS` (8) so they
/// cannot starve router-mediated `Update-Device` joins.
#[test]
fn r22_aa11_2_direct_mac_pending_join_cap_preserves_router_update_device_capacity() {
    let mut host = make_host();
    host.permit_join(60, 1_000_000);

    let rtr_short = 0x2300u16;
    let rtr_ieee = 0x0015_8D00_0000_2300u64;
    host.import_backup_device(rtr_short, rtr_ieee, Some([0x55; 16]));

    // Queue MAX_DIRECT_MAC_PENDING_JOINS non-sleepy unsecured NWK rejoins (no indirect slot used).
    for i in 0..MAX_DIRECT_MAC_PENDING_JOINS {
        let ieee = 0x0015_8D00_AA11_0000u64 + (i as u64) + 1;
        let short = 0x5001u16 + (i as u16);
        let ev = host
            .handle_spinel_rx(
                &build_unsecured_nwk_rejoin_req(short, ieee, 0x8E, (i + 1) as u8),
                1_000_000 + (i as u64) * 500_000,
            )
            .unwrap();
        assert!(matches!(
            ev,
            HostEvent::RejoinResponded {
                status: MAC_ASSOC_STATUS_SUCCESS,
                ..
            }
        ));
    }

    // 9th direct join must be rejected with PAN_AT_CAPACITY.
    let extra_direct_ieee = 0x0015_8D00_AA11_0099u64;
    let ev = host
        .handle_spinel_rx(
            &build_unsecured_nwk_rejoin_req(0x5099, extra_direct_ieee, 0x8E, 99),
            6_000_000,
        )
        .unwrap();
    assert!(matches!(
        ev,
        HostEvent::RejoinResponded {
            status: MAC_ASSOC_STATUS_PAN_AT_CAPACITY,
            ..
        }
    ));

    // Router-mediated Update-Device MUST still be accepted!
    let remote_ieee = 0x0015_8D00_AA11_00AAu64;
    let ev = host
        .handle_update_device(
            rtr_short,
            UpdateDeviceCommand {
                device_ieee: remote_ieee,
                device_short: 0x50AA,
                status: UpdateDeviceStatus::StandardUnsecuredJoin,
            },
            6_100_000,
        )
        .unwrap();
    assert!(
        matches!(ev, HostEvent::UpdateDevice { .. }),
        "AA11-2: router Update-Device must not be starved by direct-MAC pending join cap"
    );
}

/// AA2-2: When `tick` enqueues an indirect frame for a paired sleepy child and evicts an
/// unverified entry from `indirect_tx_queue`, the Spinel `PROP_VALUE_REMOVE` for the evicted
/// entry MUST be emitted strictly BEFORE `PROP_VALUE_INSERT` for the new entry.
#[test]
fn r22_aa2_2_src_match_insert_ordered_after_eviction_remove_in_poll_tx() {
    let mut host = make_host();
    host.permit_join(60, 1_000_000);

    // Join target as a direct sleepy EndDevice child and complete TCLK verification so it is paired.
    let target_ieee = 0x0015_8D00_AA22_0100u64;
    let ev = host
        .handle_spinel_rx(&build_mac_assoc_req(target_ieee, 0x80, 1), 1_000_000)
        .unwrap();
    let target_short = match ev {
        HostEvent::AssociationResponded {
            assigned_short,
            status: MAC_ASSOC_STATUS_SUCCESS,
            ..
        } => assigned_short,
        other => panic!("expected assoc success, got {other:?}"),
    };
    let target_tclk = [0x66u8; 16];
    host.register_pending_tclk(target_ieee, target_tclk);
    let _ = host
        .handle_tclk_verify_key(
            target_short,
            &VerifyKeyCommand {
                key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
                src_ieee: target_ieee,
                initiator_hash: derive_key_verify_hash(&target_tclk),
            },
        )
        .unwrap();
    // Expire target's initial Association Response from indirect_tx_queue so target starts empty.
    let _ = host.tick(10_000_000);

    // Put 1 unverified joiner into indirect_tx_queue via MAC Assoc.
    let unverified_ieee = 0x0015_8D00_AA22_0001u64;
    host.handle_spinel_rx(&build_mac_assoc_req(unverified_ieee, 0x80, 2), 11_000_000)
        .unwrap();
    let _ = host.tick(11_000_000);

    // Fill the remaining MAX_INDIRECT_TX_DEVICES - 1 slots with paired sleepy children.
    for i in 1..MAX_INDIRECT_TX_DEVICES {
        let short = 0x6200u16 + (i as u16);
        let ieee = 0x0015_8D00_AA22_1000u64 + (i as u64);
        host.import_backup_device(short, ieee, Some([0x67; 16]));
        host.set_neighbor_rx_on_when_idle(short, false);
        host.enqueue_indirect_tx_at(ieee, vec![0x01, 0x02, 0x03], 11_000_000);
    }

    // Now enqueue a unicast for target_short; ticking must evict unverified_ieee (Remove)
    // BEFORE inserting target_ieee (Insert).
    host.enqueue_unicast_with_options(
        target_short,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        false,
        0,
        build_zcl_on_off(2, OnOffCmd::Off),
    );
    let frames = host.tick(12_000_000);
    let mut first_remove_idx: Option<usize> = None;
    let mut first_insert_idx: Option<usize> = None;
    for (idx, raw) in frames.iter().enumerate() {
        if let Ok(sp) = decode_spinel_frame(raw) {
            if matches!(
                sp.prop,
                Some(SpinelProp::MacSrcMatchShortEntries | SpinelProp::MacSrcMatchExtEntries)
            ) {
                if sp.cmd == SpinelCmd::PropValueRemove && first_remove_idx.is_none() {
                    first_remove_idx = Some(idx);
                }
                if sp.cmd == SpinelCmd::PropValueInsert && first_insert_idx.is_none() {
                    first_insert_idx = Some(idx);
                }
            }
        }
    }
    assert!(
        first_remove_idx.is_some() && first_insert_idx.is_some(),
        "AA2-2: expected both Remove and Insert Spinel frames, got remove={first_remove_idx:?} insert={first_insert_idx:?}"
    );
    assert!(
        first_remove_idx.unwrap() < first_insert_idx.unwrap(),
        "AA2-2: eviction Remove ({first_remove_idx:?}) must precede new Insert ({first_insert_idx:?})"
    );
}

/// AA2-3: Relayed `Verify-Key` MUST NOT wipe source routes or adopt a direct child; and a
/// sleepy MAC Assoc spoof for a known Router MUST NOT arm `pending_rejoin_sleepy`.
#[test]
fn r22_aa2_3_relayed_verify_key_and_known_router_assoc_guards() {
    let mut host = make_host();
    host.permit_join(60, 1_000_000);

    let rtr_short = 0x2400u16;
    let rtr_ieee = 0x0015_8D00_0000_2400u64;
    let victim_rtr_short = 0x2401u16;
    let victim_rtr_ieee = 0x0015_8D00_0000_2401u64;
    let victim_key = [0x77; 16];

    host.import_backup_device(rtr_short, rtr_ieee, None);
    host.import_backup_device(victim_rtr_short, victim_rtr_ieee, Some(victim_key));
    announce_direct_router(&mut host, victim_rtr_short, victim_rtr_ieee, 1_000_000);
    host.seed_source_route(victim_rtr_short, &[rtr_short], 1_000_000);

    // Spoofed sleepy MAC Assoc for known Router victim_rtr_ieee during open Permit-Join.
    host.handle_spinel_rx(&build_mac_assoc_req(victim_rtr_ieee, 0x80, 1), 1_100_000)
        .unwrap();

    // Relayed Verify-Key from victim_rtr_short via rtr_short with a pending TCLK.
    let new_tclk = [0x88; 16];
    host.register_pending_tclk(victim_rtr_ieee, new_tclk);
    let verify_cmd = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: victim_rtr_ieee,
        initiator_hash: derive_key_verify_hash(&new_tclk),
    };
    let mut aps = ApsHeader {
        frame_type: ApsFrameType::Command,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: false,
        ack_request: true,
        extended_header: false,
        dst_endpoint: None,
        group_id: None,
        cluster_id: None,
        profile_id: None,
        src_endpoint: None,
        aps_counter: 1,
        ext_hdr: None,
    }
    .encode();
    aps.extend_from_slice(&verify_cmd.encode());
    let rx = build_secured_nwk_rx(
        Addr::Short(rtr_short),
        Addr::Short(COORD_SHORT),
        victim_rtr_short,
        COORD_SHORT,
        rtr_ieee,
        Some(victim_rtr_ieee),
        NwkFrameType::Data,
        5,
        2,
        2,
        &aps,
    );
    let ev = host.handle_spinel_rx(&rx, 1_300_000).unwrap();
    assert!(matches!(ev, HostEvent::TclkVerified { .. }));

    assert_eq!(
        host.source_routes().get_relays(victim_rtr_short),
        Some(&[rtr_short][..]),
        "AA2-3: relayed Verify-Key must NOT wipe source route"
    );
    assert!(
        !is_direct_child(&host, victim_rtr_ieee),
        "AA2-3: known router / relayed Verify-Key must NOT adopt device as direct EndDevice child"
    );
}

/// AA4-1: A retained (blocked) `is_mutating_onoff_level` entry in `unicast_queue` MUST trigger
/// `all_blocked = true` so older in-flight / queued actuator frames are NOT canceled past it.
#[test]
fn r22_aa4_1_retained_blocked_mutating_onoff_level_enforces_full_barrier() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let dst = 0x1234u16;

    // 1. Older OnOff::On -> moved in-flight.
    shaper.enqueue_unicast(
        dst,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        build_zcl_on_off(1, OnOffCmd::On),
    );
    let _ = shaper.tick(1_000_000);

    // 2. Queued Level MoveToLevelWithOnOff (cluster 0x0008, mutating_onoff_level + coalesceable).
    let move_lvl = vec![0x11, 1, 0x04, 0x80, 0x05, 0x00];
    shaper.enqueue_unicast(dst, 1, 1, 0x0008, PROFILE_HA, move_lvl);

    // 3. Newer non-coalesceable command on Level cluster (0x0008, ReadAttributes 0x00)
    //    which sets `blocked_clusters |= cbit(0x0008)` during reverse scan.
    shaper.enqueue_unicast(
        dst,
        1,
        1,
        0x0008,
        PROFILE_HA,
        vec![0x00, 2, 0x00, 0x00, 0x00],
    );

    // 4. Trigger cancel_actuator_unicasts_multi_in via enqueue_light_on_off(Off).
    shaper.enqueue_light_on_off(dst, false, 1_030_000);

    let canceled = shaper.take_canceled_aps_confirms();
    assert!(
        canceled.is_empty(),
        "AA4-1: retained blocked mutating_onoff_level must enforce full barrier and NOT cancel older in-flight OnOff, got {canceled:?}"
    );
    let retry = shaper.tick(3_000_000);
    assert!(
        retry
            .iter()
            .any(|tx| matches!(tx, ScheduledTx::Unicast(u) if u.dst_addr == dst && u.cluster_id == CLUSTER_ON_OFF)),
        "AA4-1: older in-flight OnOff must remain active, got {retry:?}"
    );
}

/// AA6-1: `GpReplayTable::check_and_update_ep_with_key_type` enforces a single monotonic floor
/// across wildcard (`0x00`/`0xFF`) and specific endpoints for `GpAppId::Ieee`, and reuses one
/// wildcard slot for `0x00` and `0xFF`.
#[test]
fn r22_aa6_1_gp_replay_wildcard_and_specific_endpoint_share_monotonic_floor() {
    let mut tbl = GpReplayTable::new();
    let ieee = 0x0015_8D00_AA61_0001u64;

    // 1. Specific endpoint 0x01 at fc=10.
    tbl.check_and_update_ep_with_key_type(GpAppId::Ieee, ieee, 0x01, 10, true)
        .unwrap();
    // 2. Wildcard 0xFF at fc=10 must be rejected (<= specific ep 0x01's 10).
    assert_eq!(
        tbl.check_and_update_ep_with_key_type(GpAppId::Ieee, ieee, 0xFF, 10, true),
        Err(GpError::ReplayDetected)
    );
    // 3. Wildcard 0xFF at fc=20 accepted.
    tbl.check_and_update_ep_with_key_type(GpAppId::Ieee, ieee, 0xFF, 20, true)
        .unwrap();
    // 4. Specific endpoint 0x01 at fc=15 (which is > 10, but <= wildcard 20!) MUST be rejected!
    assert_eq!(
        tbl.check_and_update_ep_with_key_type(GpAppId::Ieee, ieee, 0x01, 15, true),
        Err(GpError::ReplayDetected),
        "AA6-1: specific endpoint must not bypass higher wildcard floor"
    );
    // 5. Wildcard 0x00 at fc=25 reuses the existing 0xFF wildcard slot (count stays 2: ep 0x01 + wildcard).
    let count_before = tbl.len();
    tbl.check_and_update_ep_with_key_type(GpAppId::Ieee, ieee, 0x00, 25, true)
        .unwrap();
    assert_eq!(
        tbl.len(),
        count_before,
        "AA6-1: 0x00 and 0xFF must share a single wildcard slot"
    );
    // 6. Specific endpoint 0x01 at fc=25 rejected, at fc=26 accepted.
    assert_eq!(
        tbl.check_and_update_ep_with_key_type(GpAppId::Ieee, ieee, 0x01, 25, true),
        Err(GpError::ReplayDetected)
    );
    tbl.check_and_update_ep_with_key_type(GpAppId::Ieee, ieee, 0x01, 26, true)
        .unwrap();
}

/// AA9-1: When a direct child roams to a remote router with a NEW short address,
/// `handle_direct_child_roamed` MUST clean `old_short` from `neighbors`, `sleepy_neighbors`,
/// `end_device_timeouts`, `neighbor_link_costs`, and `source_routes`.
#[test]
fn r22_aa9_1_handle_direct_child_roamed_cleans_old_short_tables() {
    let mut host = make_host();
    host.permit_join(60, 1_000_000);

    let rtr_short = 0x2900u16;
    let rtr_ieee = 0x0015_8D00_0000_2900u64;
    let ed_ieee = 0x0015_8D00_0000_2901u64;
    host.import_backup_device(rtr_short, rtr_ieee, Some([0x91; 16]));

    // Join sleepy ED directly to coordinator.
    let ev = host
        .handle_spinel_rx(&build_mac_assoc_req(ed_ieee, 0x80, 1), 1_000_000)
        .unwrap();
    let old_short = match ev {
        HostEvent::AssociationResponded {
            assigned_short,
            status: MAC_ASSOC_STATUS_SUCCESS,
            ..
        } => assigned_short,
        other => panic!("expected assoc success, got {other:?}"),
    };
    // Send End_Device_Timeout_Req to populate end_device_timeouts[old_short].
    let ed_to = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 3,
        end_device_config: 0,
    });
    let rx = build_secured_nwk_rx(
        Addr::Short(old_short),
        Addr::Short(COORD_SHORT),
        old_short,
        COORD_SHORT,
        ed_ieee,
        Some(ed_ieee),
        NwkFrameType::Command,
        1,
        2,
        2,
        &ed_to,
    );
    host.handle_spinel_rx(&rx, 1_100_000).unwrap();
    assert!(host.neighbors().get(old_short).is_some());
    assert!(host.is_sleepy_direct_neighbor(old_short));
    assert!(host.end_device_timeout(old_short).is_some());

    // Now ED roams under rtr_short with a NEW short address via StandardSecuredRejoin.
    let new_short = old_short.wrapping_add(1);
    host.handle_update_device(
        rtr_short,
        UpdateDeviceCommand {
            device_ieee: ed_ieee,
            device_short: new_short,
            status: UpdateDeviceStatus::StandardSecuredRejoin,
        },
        2_000_000,
    )
    .unwrap();

    assert!(
        host.neighbors().get(old_short).is_none(),
        "AA9-1: old_short must be removed from neighbors on roam"
    );
    assert!(
        !host.is_sleepy_direct_neighbor(old_short),
        "AA9-1: old_short must be removed from sleepy_neighbors on roam"
    );
    assert!(
        host.end_device_timeout(old_short).is_none(),
        "AA9-1: old_short must be removed from end_device_timeouts on roam"
    );
    assert!(
        !is_direct_child(&host, ed_ieee),
        "AA9-1: roamed ED must be removed from end_device_children"
    );
}

/// AA9-2: A relayed FFD `Device_annce` for an active direct EndDevice child (even with a
/// different `nwk_addr` while Permit-Join is open) MUST be ignored BEFORE removing the child
/// from `end_device_children` or wiping its `old_short` neighbor/sleepy/timeout state.
#[test]
fn r22_aa9_2_relayed_ffd_device_annce_rejected_before_removing_end_device_child() {
    let mut host = make_host();
    host.permit_join(60, 1_000_000);

    let rtr_short = 0x2910u16;
    let rtr_ieee = 0x0015_8D00_0000_2910u64;
    let ed_ieee = 0x0015_8D00_0000_2911u64;
    host.import_backup_device(rtr_short, rtr_ieee, None);

    let ev = host
        .handle_spinel_rx(&build_mac_assoc_req(ed_ieee, 0x80, 1), 1_000_000)
        .unwrap();
    let ed_short = match ev {
        HostEvent::AssociationResponded {
            assigned_short,
            status: MAC_ASSOC_STATUS_SUCCESS,
            ..
        } => assigned_short,
        other => panic!("expected assoc success, got {other:?}"),
    };
    assert!(is_direct_child(&host, ed_ieee));

    // Spoofed relayed FFD Device_annce with a NEW short address while Permit-Join is open.
    let annce = DeviceAnnce {
        tsn: 1,
        nwk_addr: ed_short.wrapping_add(5),
        ieee_addr: ed_ieee,
        capability: 0x0E, // FFD Router
    };
    let mut aps = ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
    aps.extend_from_slice(&annce.encode());
    let rx = build_secured_nwk_rx(
        Addr::Short(rtr_short),
        Addr::Short(0xFFFF),
        annce.nwk_addr,
        NWK_BROADCAST_RX_ON_IDLE,
        rtr_ieee,
        None,
        NwkFrameType::Data,
        5,
        10,
        10,
        &aps,
    );
    let ev = host.handle_spinel_rx(&rx, 1_500_000).unwrap();
    assert!(matches!(ev, HostEvent::IgnoredMacFrame(_)));
    assert!(
        is_direct_child(&host, ed_ieee),
        "AA9-2: relayed FFD Device_annce must not evict direct end_device_child"
    );
    assert!(
        host.neighbors().get(ed_short).is_some(),
        "AA9-2: relayed FFD Device_annce must not wipe old_short neighbor entry"
    );
}

/// AA9-3: `bdbJoinUsesInstallCodeKey` MUST be enforced on secured NWK Rejoin and
/// `Update-Device(StandardSecuredRejoin)` for unknown devices even when Permit-Join is open.
#[test]
fn r22_aa9_3_join_uses_install_code_key_enforced_on_secured_rejoin_and_update_device() {
    let mut host = make_host();
    host.set_join_uses_install_code_key(true);
    host.permit_join(60, 1_000_000);

    let rtr_short = 0x2930u16;
    let rtr_ieee = 0x0015_8D00_0000_2930u64;
    host.import_backup_device(rtr_short, rtr_ieee, Some([0x93; 16]));

    // 1. Unknown device without install-code key sends secured NWK Rejoin during open PJ -> denied!
    let unknown_ieee_1 = 0x0015_8D00_AA93_0001u64;
    let req = build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x80 });
    let rx = build_secured_nwk_rx(
        Addr::Short(0x4931),
        Addr::Short(COORD_SHORT),
        0x4931,
        COORD_SHORT,
        unknown_ieee_1,
        Some(unknown_ieee_1),
        NwkFrameType::Command,
        1,
        1,
        1,
        &req,
    );
    let ev = host.handle_spinel_rx(&rx, 1_100_000).unwrap();
    assert!(
        matches!(
            ev,
            HostEvent::RejoinResponded {
                status: MAC_ASSOC_STATUS_PAN_ACCESS_DENIED,
                secured: true,
                ..
            }
        ),
        "AA9-3: secured NWK rejoin by unknown device must be denied when join_uses_install_code_key=true, got {ev:?}"
    );

    // 2. Router sends Update-Device(StandardSecuredRejoin) for unknown device without install-code key -> ignored!
    let unknown_ieee_2 = 0x0015_8D00_AA93_0002u64;
    let ev = host
        .handle_update_device(
            rtr_short,
            UpdateDeviceCommand {
                device_ieee: unknown_ieee_2,
                device_short: 0x4932,
                status: UpdateDeviceStatus::StandardSecuredRejoin,
            },
            1_200_000,
        )
        .unwrap();
    assert!(
        matches!(ev, HostEvent::IgnoredMacFrame(_)),
        "AA9-3: Update-Device(StandardSecuredRejoin) for unknown device must be ignored when join_uses_install_code_key=true, got {ev:?}"
    );
    assert_eq!(host.ieee_to_short(unknown_ieee_2), None);
}

/// AA11-3: A single source flooding 32+ NWK broadcasts within 9 s MUST NOT exhaust the global
/// 32-slot `IncomingBtt` and blackhole broadcasts from other legitimate routers.
#[test]
fn r22_aa11_3_incoming_btt_per_source_quota_prevents_broadcast_blackholing() {
    let mut host = make_host();
    let flooder_short = 0x7001u16;
    let flooder_ieee = 0x0015_8D00_AA11_7001u64;
    let legit_short = 0x7002u16;
    let legit_ieee = 0x0015_8D00_AA11_7002u64;
    host.import_backup_device(flooder_short, flooder_ieee, None);
    host.import_backup_device(legit_short, legit_ieee, None);

    // Flooder sends 40 distinct broadcasts within 1 s.
    let zcl = build_zcl_on_off(1, OnOffCmd::On);
    for seq in 1u8..=40u8 {
        let mut aps = ApsHeader {
            frame_type: ApsFrameType::Data,
            delivery_mode: ApsDeliveryMode::Broadcast,
            ack_format: false,
            security: false,
            ack_request: false,
            extended_header: false,
            dst_endpoint: Some(1),
            group_id: None,
            cluster_id: Some(CLUSTER_ON_OFF),
            profile_id: Some(PROFILE_HA),
            src_endpoint: Some(1),
            aps_counter: seq,
            ext_hdr: None,
        }
        .encode();
        aps.extend_from_slice(&zcl);
        let rx = build_secured_nwk_rx(
            Addr::Short(flooder_short),
            Addr::Short(0xFFFF),
            flooder_short,
            NWK_BROADCAST_RX_ON_IDLE,
            flooder_ieee,
            None,
            NwkFrameType::Data,
            5,
            seq,
            u32::from(seq),
            &aps,
        );
        let _ = host.handle_spinel_rx(&rx, 1_000_000 + u64::from(seq) * 10_000);
    }

    // Legitimate router sends a broadcast -> MUST be delivered, NOT blackholed!
    let mut aps = ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Broadcast,
        ack_format: false,
        security: false,
        ack_request: false,
        extended_header: false,
        dst_endpoint: Some(1),
        group_id: None,
        cluster_id: Some(CLUSTER_ON_OFF),
        profile_id: Some(PROFILE_HA),
        src_endpoint: Some(1),
        aps_counter: 1,
        ext_hdr: None,
    }
    .encode();
    aps.extend_from_slice(&zcl);
    let rx = build_secured_nwk_rx(
        Addr::Short(legit_short),
        Addr::Short(0xFFFF),
        legit_short,
        NWK_BROADCAST_RX_ON_IDLE,
        legit_ieee,
        None,
        NwkFrameType::Data,
        5,
        1,
        1,
        &aps,
    );
    let ev = host.handle_spinel_rx(&rx, 2_000_000).unwrap();
    assert!(
        matches!(ev, HostEvent::ZclFrame { src_addr, .. } if src_addr == legit_short),
        "AA11-3: legitimate broadcast must not be blackholed by single-source BTT flood, got {ev:?}"
    );
}

/// AA11-4: 1-hop `end_device_initiator == true` frames from a known Router MUST NOT emit
/// `NWK Leave`, and orphan `end_device_initiator` Leaves MUST respect the 30 s per-IEEE cooldown
/// and 2/s global rate limit.
#[test]
fn r22_aa11_4_end_device_initiator_skips_router_and_rate_limits_orphan_leave() {
    let mut host = make_host();

    let rtr_short = 0x7100u16;
    let rtr_ieee = 0x0015_8D00_AA11_7100u64;
    host.import_backup_device(rtr_short, rtr_ieee, None);
    announce_direct_router(&mut host, rtr_short, rtr_ieee, 1_000_000);
    // Drain the jittered Device_annce broadcast relay (<= 64 ms) before testing end_device_initiator.
    let _ = host.tick(1_070_000);

    let zcl = build_zcl_on_off(1, OnOffCmd::On);
    let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    aps.extend_from_slice(&zcl);

    // 1. Known router with end_device_initiator=true -> dropped WITHOUT emitting NWK Leave.
    let rx_rtr = build_secured_nwk_rx_ex(
        Addr::Short(rtr_short),
        Addr::Short(COORD_SHORT),
        rtr_short,
        COORD_SHORT,
        rtr_ieee,
        Some(rtr_ieee),
        NwkFrameType::Data,
        true,
        1,
        2,
        2,
        &aps,
    );
    let ev = host.handle_spinel_rx(&rx_rtr, 1_100_000).unwrap();
    assert!(matches!(ev, HostEvent::IgnoredMacFrame(_)));
    assert!(
        host.tick(1_100_000).is_empty(),
        "AA11-4: known Router must NOT receive NWK Leave on end_device_initiator frame"
    );

    // 2. Orphan ED sends 2 frames 1 s apart -> only 1 NWK Leave emitted (30 s per-IEEE cooldown).
    let orphan1_short = 0x7101u16;
    let orphan1_ieee = 0x0015_8D00_AA11_7101u64;
    host.import_backup_device(orphan1_short, orphan1_ieee, None);
    let rx1 = build_secured_nwk_rx_ex(
        Addr::Short(orphan1_short),
        Addr::Short(COORD_SHORT),
        orphan1_short,
        COORD_SHORT,
        orphan1_ieee,
        Some(orphan1_ieee),
        NwkFrameType::Data,
        true,
        1,
        1,
        1,
        &aps,
    );
    host.handle_spinel_rx(&rx1, 2_000_000).unwrap();
    assert_eq!(host.tick(2_000_000).len(), 1);

    let rx1_dup = build_secured_nwk_rx_ex(
        Addr::Short(orphan1_short),
        Addr::Short(COORD_SHORT),
        orphan1_short,
        COORD_SHORT,
        orphan1_ieee,
        Some(orphan1_ieee),
        NwkFrameType::Data,
        true,
        1,
        2,
        2,
        &aps,
    );
    host.handle_spinel_rx(&rx1_dup, 3_000_000).unwrap();
    assert!(
        host.tick(3_000_000).is_empty(),
        "AA11-4: per-IEEE 30 s cooldown must suppress repeat orphan NWK Leave"
    );

    // 3. Global 2/s rate limit: 3 distinct orphans in the same 1 s window -> at most 2 Leaves.
    let mut leaves = 0usize;
    for i in 0..3u16 {
        let s = 0x7110 + i;
        let e = 0x0015_8D00_AA11_7110u64 + u64::from(i);
        host.import_backup_device(s, e, None);
        let rx = build_secured_nwk_rx_ex(
            Addr::Short(s),
            Addr::Short(COORD_SHORT),
            s,
            COORD_SHORT,
            e,
            Some(e),
            NwkFrameType::Data,
            true,
            1,
            1,
            1,
            &aps,
        );
        host.handle_spinel_rx(&rx, 10_000_000 + u64::from(i) * 10_000)
            .unwrap();
        leaves += host.tick(10_000_000 + u64::from(i) * 10_000).len();
    }
    assert_eq!(
        leaves, 2,
        "AA11-4: global 2/s rate limit must cap orphan NWK Leaves"
    );
}
