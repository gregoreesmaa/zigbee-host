//! Targeted regression tests for Round 21 consolidated audit fixes
//! (`Z1-1`, `Z1-2`, `Z1-3`, `Z3-1`, `Z3-2`, `Z4-1`, `Z4-2`, `Z6-1`,
//!  `Z9-1`..`Z9-4`, `Z11-1`..`Z11-5`, `Z12-1`..`Z12-4`).

#![forbid(unsafe_code)]

use ieee802154_core::aes_ccm::{ccm_star_encrypt, SecurityLevel};
use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    build_node_desc_req, build_zcl_on_off, ApsDeliveryMode, DeviceAnnce, OnOffCmd,
    RequestKeyCommand, UpdateDeviceCommand, UpdateDeviceStatus, VerifyKeyCommand,
    CLUSTER_COLOR_CONTROL, CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF, PROFILE_HA,
    REQUEST_KEY_TYPE_TC_LINK_KEY, ZDO_DEVICE_ANNCE, ZDO_NODE_DESC_REQ,
};
use zigbee_host::green_power::{GpAppId, GpError, GpReplayTable};
use zigbee_host::nwk::{
    build_end_device_timeout_req_cmd, build_leave_cmd, build_rejoin_request_cmd,
    EndDeviceTimeoutReqCmd, LeaveCmd, RejoinRequestCmd, NWK_BROADCAST_RX_ON_IDLE,
    NWK_CMD_ROUTE_RECORD,
};
use zigbee_host::storm_shaper::{BroadcastTx, ScheduledTx, StormShaper, StormShaperConfig};
use zigbee_host::{
    encrypt_nwk_frame, ApsHeader, HostEvent, NwkAuxSecHeader, NwkFrameControl, NwkFrameType,
    NwkHeader, ZigbeeHost, ZigbeeHostConfig, MAC_ASSOC_STATUS_SUCCESS,
    MAC_TRANSACTION_PERSISTENCE_TIME_US, MAX_INDIRECT_TX_DEVICES,
    MAX_PENDING_JOIN_INDIRECT_DEVICES, ZIGBEE_ALLIANCE_09_KEY,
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

fn build_aps_secured_cmd(
    aps_counter: u8,
    aps_fc: u32,
    src_ieee: u64,
    key: &[u8; 16],
    cmd_payload: &[u8],
) -> Vec<u8> {
    let aps = ApsHeader::command(aps_counter, true, false);
    let aps_hdr = aps.encode();
    // APS Aux header: sec_ctrl = 0x20 (extended_nonce=1, key_type=DataKey=0, sec_level=0 on wire),
    // frame_counter (4 LE), source_ieee (8 LE).
    let mut aux_bytes = [0u8; 13];
    aux_bytes[0] = 0x20;
    aux_bytes[1..5].copy_from_slice(&aps_fc.to_le_bytes());
    aux_bytes[5..13].copy_from_slice(&src_ieee.to_le_bytes());
    let mut aad = Vec::with_capacity(aps_hdr.len() + aux_bytes.len());
    aad.extend_from_slice(&aps_hdr);
    aad.extend_from_slice(&aux_bytes);
    // In CCM* AAD, sec_ctrl has effective security level (0x05 = EncMic32) ORed in.
    let mut ccm_aad = aad.clone();
    ccm_aad[aps_hdr.len()] = 0x25;
    let mut nonce = [0u8; 13];
    nonce[0..8].copy_from_slice(&src_ieee.to_le_bytes());
    nonce[8..12].copy_from_slice(&aps_fc.to_le_bytes());
    nonce[12] = 0x25;
    let mut cipher = cmd_payload.to_vec();
    let mut mic = [0u8; 16];
    let mic_len = ccm_star_encrypt(
        key,
        &nonce,
        &ccm_aad,
        &mut cipher,
        SecurityLevel::EncMic32,
        &mut mic,
    )
    .unwrap();
    let mut out = aad;
    out.extend_from_slice(&cipher);
    out.extend_from_slice(&mic[..mic_len]);
    out
}

fn build_assoc_req(dev_ieee: u64, cap: u8, seq: u8) -> Vec<u8> {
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
            src_addr: Addr::Extended(dev_ieee),
            aux_security: None,
            header_ies: &[],
            payload: &[MAC_CMD_ASSOC_REQ, cap],
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_spinel(&psdu[..len])
}

/// Z1-2 & Z1-3:
/// - `StandardUnsecuredJoin` for a verified-TCLK child with an unbound new short seeds fallback
///   source route from `parent_short`.
/// - APS `Command` from an active pending joiner bypasses a stale unverified `short_to_ieee`
///   collision and resolves to the pending joiner's IEEE.
/// - Verified-TCLK router `Update-Device(TrustCenterRejoin)` with a new short allows matching
///   `Device_annce` to rebind the verified-TCLK child and seed fallback source route while PJ is closed.
#[test]
fn r21_z1_2_and_z1_3_multihop_join_and_tc_rejoin_rebind() {
    let mut host = make_host();
    let rtr_short = 0x2001u16;
    let rtr_ieee = 0x0015_8D00_0021_2001u64;
    let rtr_tclk = [0xA1u8; 16];
    let child_old_short = 0x3001u16;
    let child_new_short = 0x3002u16;
    let child_ieee = 0x0015_8D00_0021_3001u64;
    let child_tclk = [0xB2u8; 16];

    host.import_backup_device(rtr_short, rtr_ieee, Some(rtr_tclk));
    host.import_backup_device(child_old_short, child_ieee, Some(child_tclk));

    // Z1-3: Permit-Join is CLOSED. Verified-TCLK router sends Update-Device(TrustCenterRejoin)
    // reporting child_ieee moved to child_new_short.
    let upd_tc = UpdateDeviceCommand {
        device_ieee: child_ieee,
        device_short: child_new_short,
        status: UpdateDeviceStatus::TrustCenterRejoin,
    };
    let upd_aps = build_aps_secured_cmd(1, 1, rtr_ieee, &rtr_tclk, &upd_tc.encode());
    let upd_rx = build_secured_nwk_rx(
        Addr::Short(rtr_short),
        Addr::Short(COORD_SHORT),
        rtr_short,
        COORD_SHORT,
        rtr_ieee,
        Some(rtr_ieee),
        NwkFrameType::Data,
        5,
        1,
        1,
        &upd_aps,
    );
    let ev = host.handle_spinel_rx(&upd_rx, 10_000).unwrap();
    assert!(matches!(ev, HostEvent::UpdateDevice { .. }));
    // Still bound to old short before Device_annce arrives.
    assert_eq!(host.ieee_to_short(child_ieee), Some(child_old_short));

    // Relayed Device_annce with matching (child_new_short, child_ieee) rebinds child_ieee
    // and seeds fallback source route via rtr_short even with Permit-Join closed!
    let annce = DeviceAnnce {
        tsn: 1,
        nwk_addr: child_new_short,
        ieee_addr: child_ieee,
        capability: 0x80,
    };
    let mut annce_aps =
        ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 2, false).encode();
    annce_aps.extend_from_slice(&annce.encode());
    let annce_rx = build_secured_nwk_rx(
        Addr::Short(rtr_short),
        Addr::Short(0xFFFF),
        child_new_short,
        NWK_BROADCAST_RX_ON_IDLE,
        rtr_ieee,
        None,
        NwkFrameType::Data,
        5,
        2,
        2,
        &annce_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&annce_rx, 20_000).unwrap(),
        HostEvent::DeviceAnnounced(annce)
    );
    assert_eq!(host.ieee_to_short(child_ieee), Some(child_new_short));
    assert_eq!(host.short_to_ieee(child_new_short), Some(child_ieee));
    assert_eq!(
        host.source_routes().get_relays(child_new_short),
        Some(&[rtr_short][..])
    );

    // Z1-2 part 1: StandardUnsecuredJoin for verified-TCLK child on an unbound new short
    // seeds fallback source route from parent_short.
    host.permit_join(60, 30_000);
    let join_new_short = 0x3005u16;
    let upd_join = UpdateDeviceCommand {
        device_ieee: child_ieee,
        device_short: join_new_short,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let upd_join_aps = build_aps_secured_cmd(3, 2, rtr_ieee, &rtr_tclk, &upd_join.encode());
    let upd_join_rx = build_secured_nwk_rx(
        Addr::Short(rtr_short),
        Addr::Short(COORD_SHORT),
        rtr_short,
        COORD_SHORT,
        rtr_ieee,
        Some(rtr_ieee),
        NwkFrameType::Data,
        5,
        3,
        3,
        &upd_join_aps,
    );
    let _ = host.handle_spinel_rx(&upd_join_rx, 30_000).unwrap();
    assert_eq!(
        host.source_routes().get_relays(join_new_short),
        Some(&[rtr_short][..]),
        "Z1-2: verified-TCLK StandardUnsecuredJoin must seed fallback route for unbound new short"
    );

    // Z1-2 part 2: Stale unverified holder occupies `join_new_short`; active pending joiner
    // sending APS Request-Key with `nwk_header.src_ieee = Some(child_ieee)` bypasses stale mismatch.
    let stale_ieee = 0x0015_8D00_0021_9999u64;
    host.import_backup_device(join_new_short, stale_ieee, None);
    let new_tclk = [0xC3u8; 16];
    host.register_pending_tclk(child_ieee, new_tclk);
    let req_key = RequestKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        partner_ieee: None,
    };
    let req_aps =
        build_aps_secured_cmd(4, 1, child_ieee, &ZIGBEE_ALLIANCE_09_KEY, &req_key.encode());
    let req_rx = build_secured_nwk_rx(
        Addr::Short(rtr_short),
        Addr::Short(COORD_SHORT),
        join_new_short,
        COORD_SHORT,
        rtr_ieee,
        Some(child_ieee),
        NwkFrameType::Data,
        5,
        4,
        4,
        &req_aps,
    );
    let ev_req = host.handle_spinel_rx(&req_rx, 40_000).unwrap();
    assert_eq!(
        ev_req,
        HostEvent::TclkRequested {
            src_addr: join_new_short,
            device_ieee: child_ieee,
        },
        "Z1-2: active pending joiner APS Command must bypass stale unverified short_to_ieee holder"
    );
}

/// Z3-2 & Z11-5:
/// - `enqueue_indirect_or_immediate_for_ieee` emits `MacSrcMatch` remove when an expired queue
///   empties and the new frame cannot be enqueued (oversized PSDU).
/// - Open Permit-Join association flood caps unverified pending-join entries in `indirect_tx_queue`
///   at `MAX_PENDING_JOIN_INDIRECT_DEVICES` (8), and paired SEDs can evict unverified entries at 32.
#[test]
fn r21_z3_2_and_z11_5_indirect_src_match_and_pending_join_cap() {
    let mut host = make_host();
    let sed_short = 0x4101u16;
    let sed_ieee = 0x0015_8D00_0021_4101u64;
    host.import_backup_device(sed_short, sed_ieee, Some([0x33; 16]));
    host.enqueue_indirect_tx_at(sed_ieee, vec![0x41, 0x88, 0x01, 0x62, 0x1A], 1_000);
    let _ = host.tick(1_000);

    // Advance past persistence time so existing entry expires inside enqueue_indirect_or_immediate_for_ieee,
    // and pass an oversized spinel frame (> 3 + MAX_PSDU_LEN) so enqueue fails.
    let expired_ts = 1_000 + MAC_TRANSACTION_PERSISTENCE_TIME_US + 100;
    let oversized = vec![0xAA; 3 + MAX_PSDU_LEN + 10];
    host.enqueue_indirect_or_immediate_for_ieee(sed_ieee, sed_short, oversized, expired_ts);
    let tx = host.tick(expired_ts);
    assert!(
        tx.iter().any(|f| {
            decode_spinel_frame(f).is_ok_and(|sp| {
                sp.cmd == SpinelCmd::PropValueRemove
                    && sp.prop == Some(SpinelProp::MacSrcMatchExtEntries)
            })
        }),
        "Z3-2: failed enqueue after expired queue drain must remove stale MacSrcMatch entry"
    );

    // Z11-5: Open Permit-Join and flood > MAX_PENDING_JOIN_INDIRECT_DEVICES unverified joins.
    let mut host2 = make_host();
    host2.permit_join(60, 0);
    for i in 0..(MAX_PENDING_JOIN_INDIRECT_DEVICES + 4) {
        let ieee = 0x0015_8D00_0099_0001 + i as u64;
        let assoc = build_assoc_req(ieee, 0x80, (i as u8) + 1);
        let _ = host2.handle_spinel_rx(&assoc, 1_000 + (i as u64) * 500_000);
    }
    let queued_unverified = (0..(MAX_PENDING_JOIN_INDIRECT_DEVICES + 4))
        .filter(|&i| host2.indirect_tx_len(0x0015_8D00_0099_0001 + i as u64) > 0)
        .count();
    assert!(
        queued_unverified <= MAX_PENDING_JOIN_INDIRECT_DEVICES,
        "Z11-5: unverified pending joins in indirect_tx_queue must be capped at {MAX_PENDING_JOIN_INDIRECT_DEVICES}, got {queued_unverified}"
    );

    // Fill remaining slots with paired verified-TCLK devices up to MAX_INDIRECT_TX_DEVICES,
    // then verify one more paired device evicts an unverified pending-join slot instead of dropping!
    let mut paired_count = 0usize;
    for i in 0..MAX_INDIRECT_TX_DEVICES {
        let p_short = 0x5000 + i as u16;
        let p_ieee = 0x0015_8D00_00AA_0001 + i as u64;
        host2.import_backup_device(p_short, p_ieee, Some([0x55; 16]));
        host2.enqueue_indirect_tx_at(p_ieee, vec![0x41, 0x88, 0x01, 0x62, 0x1A], 100_000);
        if host2.indirect_tx_len(p_ieee) > 0 {
            paired_count += 1;
        }
    }
    assert_eq!(
        paired_count, MAX_INDIRECT_TX_DEVICES,
        "Z11-5: paired devices must be able to evict unverified pending-join indirect TX slots"
    );
}

/// Z4-1 & Z4-2/Z12-4:
/// - `StormShaper` `cancel_actuator_unicasts_multi_in`: unrelated Basic cluster frame does NOT
///   block canceling OnOff/Level/Color; non-coalesceable ColorControl blocks only ColorControl.
/// - `purge_device` clamps already-expired in-flight timeout to `last_unicast_tx_us + unicast_pacing_us`.
#[test]
fn r21_z4_1_and_z4_2_storm_shaper_barriers_and_timeout_clamp() {
    let mut cfg = StormShaperConfig::default();
    cfg.unicast_pacing_us = 10_000;
    cfg.aps_ack_timeout_us = 500_000;
    let mut shaper = StormShaper::new(cfg);

    let short = 0x2201u16;
    shaper.register_group(0x0001, [short]);

    // Queue coalesceable OnOff::On (DDR=1 -> 0x11), coalesceable ColorControl (MoveToColorTemp = 0x0A, DDR=1),
    // a non-coalesceable ColorControl (MoveColor = 0x08, DDR=1), and an unrelated Basic ReadAttributes.
    let mut on_ddr = build_zcl_on_off(1, OnOffCmd::On);
    on_ddr[0] |= 0x10;
    let _ = shaper.enqueue_unicast(short, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, on_ddr);
    let _ = shaper.enqueue_unicast(
        short,
        1,
        1,
        CLUSTER_COLOR_CONTROL,
        PROFILE_HA,
        vec![0x11, 2, 0x0A, 0xFA, 0x00, 0x00, 0x00],
    );
    let _ = shaper.enqueue_unicast(
        short,
        1,
        1,
        CLUSTER_COLOR_CONTROL,
        PROFILE_HA,
        vec![0x11, 3, 0x08, 0x01, 0x00, 0x00, 0x00], // non-coalesceable MoveColor
    );
    let _ = shaper.enqueue_unicast(
        short,
        1,
        1,
        0x0000, // Basic cluster
        PROFILE_HA,
        vec![0x00, 4, 0x00, 0x00, 0x00],
    );

    // Enqueue a Group Off command -> cancels OnOff/Level/Color unicasts respecting per-cluster barriers.
    let mut off_ddr = build_zcl_on_off(5, OnOffCmd::Off);
    off_ddr[0] |= 0x10;
    let mut grp_aps = ApsHeader::groupcast_ha(0x0001, 1, CLUSTER_ON_OFF, 1).encode();
    grp_aps.extend_from_slice(&off_ddr);
    let _ = shaper.enqueue_broadcast(BroadcastTx {
        dst_addr: NWK_BROADCAST_RX_ON_IDLE,
        radius: 30,
        is_nwk_command: false,
        payload: grp_aps.clone(),
    });
    // Drain all scheduled frames over time and inspect which unicasts survived.
    let mut sent_clusters = Vec::new();
    let mut t = 2_000u64;
    for _ in 0..20 {
        let mut out = Vec::new();
        shaper.tick_into(t, &mut out);
        for tx in out {
            if let ScheduledTx::Unicast(u) = tx {
                sent_clusters.push((u.cluster_id, u.payload[2]));
            }
        }
        t += 50_000;
    }
    assert!(
        sent_clusters.contains(&(CLUSTER_ON_OFF, 0x01)),
        "EE5-1: pending ColorControl command must block canceling preceding OnOff::On"
    );
    assert!(
        sent_clusters.contains(&(CLUSTER_COLOR_CONTROL, 0x0A)),
        "Z4-1: non-coalesceable ColorControl command must still block older ColorControl"
    );
    assert!(
        sent_clusters.contains(&(0x0000, 0x00)),
        "Z4-1: unrelated Basic cluster command must be preserved"
    );

    // Z4-1: unrelated Basic cluster command alone still must NOT block canceling OnOff.
    let mut shaper_basic = StormShaper::new(cfg);
    shaper_basic.register_group(0x0001, [short]);
    let mut on_ddr2 = build_zcl_on_off(1, OnOffCmd::On);
    on_ddr2[0] |= 0x10;
    let _ = shaper_basic.enqueue_unicast(short, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, on_ddr2);
    let _ = shaper_basic.enqueue_unicast(
        short,
        1,
        1,
        0x0000,
        PROFILE_HA,
        vec![0x00, 2, 0x00, 0x00, 0x00],
    );
    let _ = shaper_basic.enqueue_broadcast(BroadcastTx {
        dst_addr: NWK_BROADCAST_RX_ON_IDLE,
        radius: 30,
        is_nwk_command: false,
        payload: grp_aps.clone(),
    });
    let mut basic_sent = Vec::new();
    let mut tb = 2_000u64;
    for _ in 0..10 {
        let mut out = Vec::new();
        shaper_basic.tick_into(tb, &mut out);
        for tx in out {
            if let ScheduledTx::Unicast(u) = tx {
                basic_sent.push((u.cluster_id, u.payload[2]));
            }
        }
        tb += 50_000;
    }
    assert!(
        !basic_sent.iter().any(|&(c, _)| c == CLUSTER_ON_OFF),
        "Z4-1: unrelated Basic cluster command must NOT block canceling OnOff"
    );
    assert!(
        basic_sent.contains(&(0x0000, 0x00)),
        "Z4-1: unrelated Basic cluster command must be preserved"
    );

    // Z4-2 / Z12-4: purge_device clamps already-expired remaining in-flight timeout.
    let mut shaper2 = StormShaper::new(cfg);
    let _ = shaper2.enqueue_unicast(
        0x3001,
        1,
        1,
        CLUSTER_LEVEL_CONTROL,
        PROFILE_HA,
        vec![0x01, 1, 0x04, 0x80, 0, 0],
    );
    let _ = shaper2.enqueue_unicast(
        0x3002,
        1,
        1,
        CLUSTER_LEVEL_CONTROL,
        PROFILE_HA,
        vec![0x01, 2, 0x04, 0x80, 0, 0],
    );
    let mut out = Vec::new();
    shaper2.tick_into(1_000, &mut out); // sends 0x3001 at 1_000 (timeout 501_000)
    shaper2.tick_into(11_000, &mut out); // sends 0x3002 at 11_000 (timeout 511_000)
                                         // Advance last_tick_us past 501_000, trigger a tx at 505_000 (pacing_us = 10_000 -> next paced = 515_000)
    let _ = shaper2.enqueue_unicast_with_options(
        0x3003,
        1,
        1,
        0x0000,
        PROFILE_HA,
        false,
        30,
        vec![0x00, 3, 0x00, 0, 0],
    );
    shaper2.tick_into(505_000, &mut out);
    // Now 0x3001's raw timeout (501_000) <= last_tick_us (505_000). Purge 0x3002 -> next_wakeup must be clamped!
    shaper2.purge_device(0x3002);
    let wakeup = shaper2.next_wakeup_us(505_000).unwrap();
    assert!(
        wakeup > 505_000,
        "Z4-2: purge_device must clamp already-expired in-flight timeout past last_tick_us, got {wakeup}"
    );
}

/// Z6-1: `GpReplayTable` for `GpAppId::Ieee` enforces cross-endpoint replay protection between
/// wildcard (`0xFF`/`0x00`) and specific endpoints in both directions.
#[test]
fn r21_z6_1_gp_replay_ieee_wildcard_cross_endpoint() {
    let mut table = GpReplayTable::new();
    let ieee = 0x0015_8D00_1234_5678u64;

    // 1. Wildcard entry recorded at FC=100 -> specific endpoint 0x01 with FC<=100 rejected, FC=101 accepted.
    table
        .check_and_update_ep_with_key_type(GpAppId::Ieee, ieee, 0xFF, 100, true)
        .unwrap();
    assert_eq!(
        table.check_and_update_ep_with_key_type(GpAppId::Ieee, ieee, 0x01, 100, true),
        Err(GpError::ReplayDetected)
    );
    assert_eq!(
        table.check_and_update_ep_with_key_type(GpAppId::Ieee, ieee, 0x01, 50, true),
        Err(GpError::ReplayDetected)
    );
    table
        .check_and_update_ep_with_key_type(GpAppId::Ieee, ieee, 0x01, 101, true)
        .unwrap();

    // 2. Specific endpoint recorded at FC=200 -> wildcard endpoint 0xFF with FC<=200 rejected, FC=201 accepted.
    let ieee2 = 0x0015_8D00_8765_4321u64;
    table
        .check_and_update_ep_with_key_type(GpAppId::Ieee, ieee2, 0x02, 200, true)
        .unwrap();
    assert_eq!(
        table.check_and_update_ep_with_key_type(GpAppId::Ieee, ieee2, 0xFF, 200, true),
        Err(GpError::ReplayDetected)
    );
    assert_eq!(
        table.check_and_update_ep_with_key_type(GpAppId::Ieee, ieee2, 0x00, 150, true),
        Err(GpError::ReplayDetected)
    );
    table
        .check_and_update_ep_with_key_type(GpAppId::Ieee, ieee2, 0xFF, 201, true)
        .unwrap();
}

/// Z9-2, Z9-3, Z9-4, Z11-1, Z11-2, Z11-3, Z11-4, Z12-1, Z12-2:
/// Consolidated security & cross-table invariant regressions.
#[test]
fn r21_security_and_cross_table_invariants() {
    let mut host = make_host();
    let victim_short = 0x6001u16;
    let victim_ieee = 0x0015_8D00_0021_6001u64;
    let victim_tclk = [0x77u8; 16];
    let rtr_short = 0x6002u16;
    let rtr_ieee = 0x0015_8D00_0021_6002u64;
    let rtr_tclk = [0x88u8; 16];
    host.import_backup_device(victim_short, victim_ieee, Some(victim_tclk));
    host.import_backup_device(rtr_short, rtr_ieee, Some(rtr_tclk));

    // Z9-2: Read-only Node_Desc_req during open-PJ pending_tc_rejoin_fc_reset (without
    // pending_join_timeouts) enforces strictly increasing NWK FC.
    host.permit_join(60, 1_000);
    // Advance victim's incoming_nwk_fc to 50.
    let mut nd_aps = ApsHeader::zdo(ApsDeliveryMode::Unicast, ZDO_NODE_DESC_REQ, 1, false).encode();
    nd_aps.extend_from_slice(&build_node_desc_req(1, COORD_SHORT));
    let nd50 = build_secured_nwk_rx(
        Addr::Short(victim_short),
        Addr::Short(COORD_SHORT),
        victim_short,
        COORD_SHORT,
        victim_ieee,
        Some(victim_ieee),
        NwkFrameType::Data,
        1,
        1,
        50,
        &nd_aps,
    );
    let _ = host.handle_spinel_rx(&nd50, 1_000).unwrap();

    // Arm pending_tc_rejoin_fc_reset via Update-Device(TrustCenterRejoin) (does NOT create pending_join_timeouts).
    let upd_tc = UpdateDeviceCommand {
        device_ieee: victim_ieee,
        device_short: victim_short,
        status: UpdateDeviceStatus::TrustCenterRejoin,
    };
    let upd_aps = build_aps_secured_cmd(1, 1, rtr_ieee, &rtr_tclk, &upd_tc.encode());
    let upd_rx = build_secured_nwk_rx(
        Addr::Short(rtr_short),
        Addr::Short(COORD_SHORT),
        rtr_short,
        COORD_SHORT,
        rtr_ieee,
        Some(rtr_ieee),
        NwkFrameType::Data,
        5,
        2,
        1,
        &upd_aps,
    );
    let _ = host.handle_spinel_rx(&upd_rx, 2_000).unwrap();

    // Read-only Node_Desc_req at low FC=5 passes, but replay at FC=5 is rejected!
    let nd5 = build_secured_nwk_rx(
        Addr::Short(victim_short),
        Addr::Short(COORD_SHORT),
        victim_short,
        COORD_SHORT,
        victim_ieee,
        Some(victim_ieee),
        NwkFrameType::Data,
        1,
        3,
        5,
        &nd_aps,
    );
    let _ = host.handle_spinel_rx(&nd5, 3_000).unwrap();
    assert!(
        host.handle_spinel_rx(&nd5, 4_000).is_err(),
        "Z9-2: replayed read-only Node_Desc_req at same FC must be rejected"
    );

    // Z9-3: Unbound Device_annce while Permit-Join is CLOSED does not populate neighbors.
    host.permit_join(0, 5_000);
    let alien_short = 0x6099u16;
    let alien_ieee = 0x0015_8D00_0021_6099u64;
    let alien_annce = DeviceAnnce {
        tsn: 9,
        nwk_addr: alien_short,
        ieee_addr: alien_ieee,
        capability: 0x0E,
    };
    let mut alien_aps =
        ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 9, false).encode();
    alien_aps.extend_from_slice(&alien_annce.encode());
    let alien_rx = build_secured_nwk_rx(
        Addr::Short(alien_short),
        Addr::Short(0xFFFF),
        alien_short,
        NWK_BROADCAST_RX_ON_IDLE,
        alien_ieee,
        Some(alien_ieee),
        NwkFrameType::Data,
        1,
        9,
        1,
        &alien_aps,
    );
    let _ = host.handle_spinel_rx(&alien_rx, 5_000).unwrap();
    assert!(
        host.neighbors().get(alien_short).is_none(),
        "Z9-3: unbound Device_annce with closed PJ must not populate neighbor table"
    );

    // Z11-1: NWK Leave with mismatched short_to_ieee is ignored.
    let leave_cmd = build_leave_cmd(&LeaveCmd {
        rejoin: false,
        request: false,
        remove_children: false,
    });
    let spoof_leave_rx = build_secured_nwk_rx(
        Addr::Short(victim_short),
        Addr::Short(COORD_SHORT),
        victim_short,
        COORD_SHORT,
        rtr_ieee,
        Some(rtr_ieee),
        NwkFrameType::Command,
        1,
        10,
        2,
        &leave_cmd,
    );
    let ev_leave = host.handle_spinel_rx(&spoof_leave_rx, 6_000).unwrap();
    assert!(
        matches!(ev_leave, HostEvent::NwkCommand { .. }),
        "Z11-1: NWK Leave with mismatched short_to_ieee must be ignored"
    );
    assert_eq!(host.short_to_ieee(victim_short), Some(victim_ieee));

    // Z11-3 part 2: Route Record with mismatched nwk_header.src_ieee is ignored.
    let rr_payload = [NWK_CMD_ROUTE_RECORD, 1, 0x02, 0x60];
    let spoof_rr_rx = build_secured_nwk_rx(
        Addr::Short(rtr_short),
        Addr::Short(COORD_SHORT),
        victim_short,
        COORD_SHORT,
        rtr_ieee,
        Some(alien_ieee), // mismatched src_ieee != victim_ieee!
        NwkFrameType::Command,
        5,
        11,
        3,
        &rr_payload,
    );
    let _ = host.handle_spinel_rx(&spoof_rr_rx, 7_000).unwrap();
    assert!(
        host.source_routes().get_relays(victim_short).is_none(),
        "Z11-3: Route Record with mismatched nwk_header.src_ieee must be ignored"
    );

    // Z11-4 & Z12-2: Make victim a direct sleepy child, then verify:
    // (a) spoofed routed frame with wrong nwk_header.src_ieee does not evict victim or seed route
    // (b) relayed FFD Device_annce does not strip victim's direct child / sleepy state.
    let ed_req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 5,
        end_device_config: 0,
    });
    let ed_rx = build_secured_nwk_rx(
        Addr::Short(victim_short),
        Addr::Short(COORD_SHORT),
        victim_short,
        COORD_SHORT,
        victim_ieee,
        Some(victim_ieee),
        NwkFrameType::Command,
        1,
        12,
        60,
        &ed_req,
    );
    let _ = host.handle_spinel_rx(&ed_rx, 8_000).unwrap();
    assert!(host.is_sleepy_direct_neighbor(victim_short));

    let spoof_routed_rx = build_secured_nwk_rx(
        Addr::Short(rtr_short),
        Addr::Short(COORD_SHORT),
        victim_short,
        COORD_SHORT,
        rtr_ieee,
        Some(alien_ieee),
        NwkFrameType::Data,
        5,
        13,
        4,
        &ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 13, false).encode(),
    );
    let _ = host.handle_spinel_rx(&spoof_routed_rx, 9_000);
    assert!(
        host.is_sleepy_direct_neighbor(victim_short),
        "Z11-4: routed frame with mismatched nwk_header.src_ieee must not evict direct child"
    );
    assert!(
        host.source_routes().get_relays(victim_short).is_none(),
        "Z11-4: routed frame with mismatched nwk_header.src_ieee must not seed source route"
    );

    let spoof_ffd = DeviceAnnce {
        tsn: 14,
        nwk_addr: victim_short,
        ieee_addr: victim_ieee,
        capability: 0x0E,
    };
    let mut ffd_aps =
        ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 14, false).encode();
    ffd_aps.extend_from_slice(&spoof_ffd.encode());
    let relayed_ffd_rx = build_secured_nwk_rx(
        Addr::Short(rtr_short),
        Addr::Short(0xFFFF),
        victim_short,
        NWK_BROADCAST_RX_ON_IDLE,
        rtr_ieee,
        None,
        NwkFrameType::Data,
        5,
        14,
        5,
        &ffd_aps,
    );
    let ev_ffd = host.handle_spinel_rx(&relayed_ffd_rx, 10_000).unwrap();
    assert_eq!(
        ev_ffd,
        HostEvent::IgnoredMacFrame(FrameType::Data),
        "Z12-2: relayed FFD Device_annce for direct child must be ignored"
    );
    assert!(
        host.is_sleepy_direct_neighbor(victim_short),
        "Z12-2: relayed FFD Device_annce must not strip direct child sleepy state"
    );

    // Z9-4: RFD secured NWK Rejoin whose src_addr collides with a different router's short
    // is NOT falsely denied by `is_known_router`.
    host.permit_join(60, 11_000);
    // Register rtr_short as Router neighbor via direct Device_annce
    let rtr_annce = DeviceAnnce {
        tsn: 15,
        nwk_addr: rtr_short,
        ieee_addr: rtr_ieee,
        capability: 0x0E,
    };
    let mut rtr_aps =
        ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 15, false).encode();
    rtr_aps.extend_from_slice(&rtr_annce.encode());
    let rtr_annce_rx = build_secured_nwk_rx(
        Addr::Short(rtr_short),
        Addr::Short(0xFFFF),
        rtr_short,
        NWK_BROADCAST_RX_ON_IDLE,
        rtr_ieee,
        Some(rtr_ieee),
        NwkFrameType::Data,
        1,
        15,
        6,
        &rtr_aps,
    );
    let _ = host.handle_spinel_rx(&rtr_annce_rx, 11_000).unwrap();
    let new_rfd_ieee = 0x0015_8D00_0021_7777u64;
    let rejoin_req = build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x80 });
    let rejoin_rx = build_secured_nwk_rx(
        Addr::Short(rtr_short), // colliding short!
        Addr::Short(COORD_SHORT),
        rtr_short,
        COORD_SHORT,
        new_rfd_ieee,
        Some(new_rfd_ieee),
        NwkFrameType::Command,
        1,
        16,
        1,
        &rejoin_req,
    );
    let ev_rej = host.handle_spinel_rx(&rejoin_rx, 12_000).unwrap();
    assert!(
        matches!(
            ev_rej,
            HostEvent::RejoinResponded {
                device_ieee,
                status: MAC_ASSOC_STATUS_SUCCESS,
                ..
            } if device_ieee == new_rfd_ieee
        ),
        "Z9-4: RFD secured rejoin with colliding router short must not be falsely denied: {ev_rej:?}"
    );
}

/// Z12-3: `Verify-Key` direct-child neighbor/sleepy mutation guards require matching
/// `short_to_ieee` + `ieee_to_short`.
#[test]
fn r21_z12_3_verify_key_requires_matching_short_binding_for_neighbor_mutation() {
    let mut host = make_host();
    let dev_short = 0x7001u16;
    let other_short = 0x7002u16;
    let dev_ieee = 0x0015_8D00_0021_7001u64;
    let pending_key = [0x44u8; 16];
    host.import_backup_device(dev_short, dev_ieee, None);
    host.register_pending_tclk(dev_ieee, pending_key);

    // Verify-Key called with mismatched `other_short` != `dev_short` must NOT create a neighbor
    // entry at `other_short`.
    let vk = VerifyKeyCommand::for_tclk(dev_ieee, &pending_key);
    let (ok, _) = host.handle_tclk_verify_key(other_short, &vk).unwrap();
    assert!(ok);
    assert!(
        host.neighbors().get(other_short).is_none(),
        "Z12-3: Verify-Key with mismatched short must not mutate neighbor table at other_short"
    );
}
