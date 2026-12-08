//! Targeted regression tests for Round 11 consolidated audit fixes
//! (`K4-1`, `K4-2`, `K5-1`, `K6-1`, `K6-2`, `S11-1`, `S12-1`, `S12-2`).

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
    RequestKeyCommand, VerifyKeyCommand, REQUEST_KEY_TYPE_TC_LINK_KEY, ZDO_IEEE_ADDR_REQ,
    ZDO_IEEE_ADDR_RSP, ZDO_MGMT_LQI_REQ, ZDO_MGMT_LQI_RSP, ZIGBEE_ALLIANCE_09_KEY,
};
use zigbee_host::nwk::{build_zigbee_nonce, NwkError, ZigbeeKeyType, NWK_BROADCAST_RX_ON_IDLE};
use zigbee_host::{
    decrypt_nwk_frame, encrypt_nwk_frame, ApsDeliveryMode, ApsHeader, BroadcastTx,
    DeviceSnapshotEntry, HostError, HostEvent, NwkAuxSecHeader, NwkFrameControl, NwkFrameType,
    NwkHeader, ScheduledTx, StormShaper, StormShaperConfig, ZigbeeHost, ZigbeeHostConfig,
    CLUSTER_ON_OFF, MAC_ASSOC_STATUS_SUCCESS, PROFILE_HA,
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
const CLUSTER_SCENES: u16 = 0x0005;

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

fn build_unencrypted_aps_cmd(aps_counter: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = ApsHeader::command(aps_counter, false, false).encode();
    out.extend_from_slice(payload);
    out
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

fn decode_tx_nwk(spinel_frame: &[u8]) -> Option<(NwkHeader, Vec<u8>)> {
    let sp = decode_spinel_frame(spinel_frame).ok()?;
    if sp.prop != Some(SpinelProp::StreamRaw) {
        return None;
    }
    let mac = parse_frame(sp.payload).ok()?;
    if mac.prefix.fcf.frame_type != FrameType::Data {
        return None;
    }
    let dec = decrypt_nwk_frame(mac.payload, &NWK_KEY, None).ok()?;
    Some((dec.header, dec.payload))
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
// K4-1: Monotonic sequence ordering & barrier-bounded cross-cancellation
// ===========================================================================

#[test]
fn k4_1_pending_groupcast_before_barrier_drains_first_and_post_barrier_does_not_cross_cancel_earlier(
) {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    shaper.register_group(0x1001, [0x0101, 0x0102]);
    shaper.register_group(0x1002, [0x0201, 0x0202]);

    // Subcase A: pending_groupcasts On (older seq) enqueued BEFORE Toggle barrier (newer seq).
    // Fill all 7 BTT slots (5 General + 2 Priority on unrelated group 0x9999) so neither
    // emits immediately when flushed.
    let dummy_bcast = BroadcastTx {
        dst_addr: NWK_BROADCAST_RX_ON_IDLE,
        is_nwk_command: false,
        radius: 30,
        payload: vec![0x00, 0x01],
    };
    let dummy_prio = make_groupcast_tx(0x9999, CLUSTER_ON_OFF, &[0x01, 0x01, 0x01]);
    let mut t = 0u64;
    let mut out = Vec::new();
    for _ in 0..5 {
        shaper.enqueue_broadcast_at(dummy_bcast.clone(), t);
        out.clear();
        shaper.tick_into(t, &mut out);
        t += 600_000;
    }
    for _ in 0..2 {
        shaper.enqueue_broadcast_at(dummy_prio.clone(), t);
        out.clear();
        shaper.tick_into(t, &mut out);
        t += 300_000;
    }

    // Queue coalesced On for group 0x1001 -> flush into pending_groupcasts (older seq).
    let cw = shaper.config().coalesce_window_us;
    shaper.enqueue_light_on_off(0x0101, true, t);
    shaper.enqueue_light_on_off(0x0102, true, t);
    t += cw; // past coalesce window
    out.clear();
    shaper.tick_into(t, &mut out);
    assert!(out.is_empty(), "BTT full, coalesced On stays queued");

    // Enqueue Toggle barrier for group 0x1001 AFTER the coalesced On (newer seq).
    let toggle_1001 = make_groupcast_tx(0x1001, CLUSTER_ON_OFF, &[0x01, 0x01, 0x02]);
    assert!(shaper.enqueue_broadcast_at(toggle_1001, t));

    // Advance until both drain: coalesced On (older seq) MUST drain BEFORE Toggle (newer seq).
    let mut emitted_1001 = Vec::new();
    for _ in 0..40 {
        let Some(next) = shaper.next_wakeup_us(t) else {
            break;
        };
        t = next;
        out.clear();
        shaper.tick_into(t, &mut out);
        for item in &out {
            match item {
                ScheduledTx::GroupcastOnOff {
                    group_id: 0x1001,
                    on: true,
                } => emitted_1001.push("on"),
                ScheduledTx::Broadcast(tx) => {
                    if let Ok((aps, aps_len)) = ApsHeader::parse(&tx.payload) {
                        if aps.group_id == Some(0x1001)
                            && tx.payload.get(aps_len + 2) == Some(&0x02)
                        {
                            emitted_1001.push("toggle");
                        }
                    }
                }
                _ => {}
            }
        }
        if emitted_1001.len() == 2 {
            break;
        }
    }
    assert_eq!(
        emitted_1001,
        vec!["on", "toggle"],
        "older pending_groupcast must drain before newer broadcast_queue barrier"
    );

    // Subcase B: On (bq) -> Toggle (bq) -> coalesced Off (pg).
    // Coalesced Off MUST NOT cross-cancel the pre-barrier On in broadcast_queue,
    // and must drain strictly after Toggle.
    for _ in 0..5 {
        shaper.enqueue_broadcast_at(dummy_bcast.clone(), t);
        out.clear();
        shaper.tick_into(t, &mut out);
        t += 600_000;
    }
    for _ in 0..2 {
        shaper.enqueue_broadcast_at(dummy_prio.clone(), t);
        out.clear();
        shaper.tick_into(t, &mut out);
        t += 300_000;
    }
    let on_1002 = make_groupcast_tx(0x1002, CLUSTER_ON_OFF, &[0x01, 0x01, 0x01]);
    let toggle_1002 = make_groupcast_tx(0x1002, CLUSTER_ON_OFF, &[0x01, 0x02, 0x02]);
    assert!(shaper.enqueue_broadcast_at(on_1002, t));
    assert!(shaper.enqueue_broadcast_at(toggle_1002, t));

    shaper.enqueue_light_on_off(0x0201, false, t);
    shaper.enqueue_light_on_off(0x0202, false, t);
    t += cw;
    out.clear();
    shaper.tick_into(t, &mut out);

    let mut emitted_1002 = Vec::new();
    for _ in 0..60 {
        let Some(next) = shaper.next_wakeup_us(t) else {
            break;
        };
        t = next;
        out.clear();
        shaper.tick_into(t, &mut out);
        for item in &out {
            match item {
                ScheduledTx::GroupcastOnOff {
                    group_id: 0x1002,
                    on: false,
                } => emitted_1002.push("off"),
                ScheduledTx::Broadcast(tx) => {
                    if let Ok((aps, aps_len)) = ApsHeader::parse(&tx.payload) {
                        if aps.group_id == Some(0x1002) {
                            match tx.payload.get(aps_len + 2) {
                                Some(&0x01) => emitted_1002.push("on"),
                                Some(&0x02) => emitted_1002.push("toggle"),
                                _ => {}
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        if emitted_1002.len() == 3 {
            break;
        }
    }
    assert_eq!(
        emitted_1002,
        vec!["on", "toggle", "off"],
        "coalesced Off must not cross-cancel pre-barrier On and must drain after Toggle"
    );
}

// ===========================================================================
// K4-2: Non-coalesceable groupcasts (e.g. RecallScene) act as uniform barriers
// ===========================================================================

#[test]
fn k4_2_non_coalesceable_recall_scene_blocks_priority_off_and_pending_groupcast() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    shaper.register_group(0x2002, [0x0301, 0x0302]);

    // Fill 5 BTT slots so General RecallScene is BTT-throttled while Priority Off would
    // otherwise be eligible on reserved Slot 7.
    let dummy_bcast = BroadcastTx {
        dst_addr: NWK_BROADCAST_RX_ON_IDLE,
        is_nwk_command: false,
        radius: 30,
        payload: vec![0x00, 0x01],
    };
    let mut t = 0u64;
    let mut out = Vec::new();
    for _ in 0..5 {
        shaper.enqueue_broadcast_at(dummy_bcast.clone(), t);
        out.clear();
        shaper.tick_into(t, &mut out);
        t += 600_000;
    }

    // Group 0x2001: RecallScene (non-coalesceable, non-state-mutation) followed by Priority Off.
    let recall_2001 = make_groupcast_tx(0x2001, CLUSTER_SCENES, &[0x01, 0x01, 0x05, 0x01, 0x20, 1]);
    let off_2001 = make_groupcast_tx(0x2001, CLUSTER_ON_OFF, &[0x01, 0x02, 0x00]);
    assert!(shaper.enqueue_broadcast_at(recall_2001, t));
    assert!(shaper.enqueue_broadcast_at(off_2001, t));

    // At t, RecallScene is blocked by BTT (5 active); Priority Off MUST be blocked by RecallScene!
    out.clear();
    shaper.tick_into(t, &mut out);
    assert!(
        out.is_empty(),
        "Priority Off must not bypass earlier non-coalesceable RecallScene for same group"
    );
    // next_wakeup_us must NOT spin at `t` (it must skip blocked Priority Off).
    let wakeup = shaper.next_wakeup_us(t).expect("RecallScene wakeup");
    assert!(
        wakeup > t,
        "next_wakeup_us must skip blocked Priority Off behind RecallScene"
    );

    // Drain both and verify strict ordering: RecallScene then Off.
    let mut emitted_2001 = Vec::new();
    for _ in 0..40 {
        let Some(next) = shaper.next_wakeup_us(t) else {
            break;
        };
        t = next;
        out.clear();
        shaper.tick_into(t, &mut out);
        for item in &out {
            if let ScheduledTx::Broadcast(tx) = item {
                if let Ok((aps, _)) = ApsHeader::parse(&tx.payload) {
                    if aps.group_id == Some(0x2001) {
                        match aps.cluster_id {
                            Some(CLUSTER_SCENES) => emitted_2001.push("recall"),
                            Some(CLUSTER_ON_OFF) => emitted_2001.push("off"),
                            _ => {}
                        }
                    }
                }
            }
        }
        if emitted_2001.len() == 2 {
            break;
        }
    }
    assert_eq!(emitted_2001, vec!["recall", "off"]);

    // Group 0x2002: RecallScene in broadcast_queue followed by coalesced On in pending_groupcasts.
    for _ in 0..5 {
        shaper.enqueue_broadcast_at(dummy_bcast.clone(), t);
        out.clear();
        shaper.tick_into(t, &mut out);
        t += 600_000;
    }
    let recall_2002 = make_groupcast_tx(0x2002, CLUSTER_SCENES, &[0x01, 0x03, 0x05, 0x02, 0x20, 1]);
    assert!(shaper.enqueue_broadcast_at(recall_2002, t));
    shaper.enqueue_light_on_off(0x0301, true, t);
    shaper.enqueue_light_on_off(0x0302, true, t);
    t += shaper.config().coalesce_window_us;
    out.clear();
    shaper.tick_into(t, &mut out);
    assert!(
        out.is_empty(),
        "coalesced On in pending_groupcasts must be blocked by earlier RecallScene"
    );

    let mut emitted_2002 = Vec::new();
    for _ in 0..40 {
        let Some(next) = shaper.next_wakeup_us(t) else {
            break;
        };
        t = next;
        out.clear();
        shaper.tick_into(t, &mut out);
        for item in &out {
            match item {
                ScheduledTx::Broadcast(tx) => {
                    if let Ok((aps, _)) = ApsHeader::parse(&tx.payload) {
                        if aps.group_id == Some(0x2002) && aps.cluster_id == Some(CLUSTER_SCENES) {
                            emitted_2002.push("recall");
                        }
                    }
                }
                ScheduledTx::GroupcastOnOff {
                    group_id: 0x2002,
                    on: true,
                } => emitted_2002.push("on"),
                _ => {}
            }
        }
        if emitted_2002.len() == 2 {
            break;
        }
    }
    assert_eq!(emitted_2002, vec!["recall", "on"]);
}

// ===========================================================================
// K5-1: FrameCounterExhausted / NwkError::BufferTooSmall aborts in-flight TX
// ===========================================================================

#[test]
fn k5_1_nwk_frame_counter_exhausted_aborts_in_flight_and_records_failure() {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.initial_nwk_frame_counter = u32::MAX;
    let mut host = ZigbeeHost::new(cfg);

    assert!(host.enqueue_unicast(0x1234, 1, 1, PROFILE_HA, CLUSTER_ON_OFF, vec![1, 1, 1]));
    let tx = host.tick(1_000_000);
    assert!(tx.is_empty(), "exhausted NWK frame counter must not emit");
    assert_eq!(
        host.in_flight_count(),
        0,
        "in-flight unicast must be aborted immediately on FrameCounterExhausted"
    );
    let failures = host.drain_aps_tx_failures();
    assert_eq!(failures.len(), 1);
    assert_eq!(failures[0].0, 0x1234);
}

// ===========================================================================
// K6-1 & K6-2: Strictly ascending pagination for AssocDevList & Mgmt_Lqi_rsp
// ===========================================================================

#[test]
fn k6_1_and_k6_2_assoc_dev_and_mgmt_lqi_pagination_strictly_ascending() {
    let mut host = make_host();
    let requester_short = 0x5555u16;
    let requester_ieee = 0x0012_4B00_5555_5555u64;

    // Restore devices in deliberately scrambled short-address order.
    let mut snap = host.export_snapshot();
    snap.devices.extend([
        snapshot_device(0x4004, 0x0012_4B00_0000_4004, true, false),
        snapshot_device(0x1001, 0x0012_4B00_0000_1001, true, false),
        snapshot_device(0x5005, 0x0012_4B00_0000_5005, true, false),
        snapshot_device(0x3003, 0x0012_4B00_0000_3003, true, true),
        snapshot_device(0x2002, 0x0012_4B00_0000_2002, true, true),
        snapshot_device(requester_short, requester_ieee, false, true),
    ]);
    host.restore_snapshot(&snap);

    // K6-1: IEEE_addr_req (extended, start_index = 0)
    let mut ieee_req_payload = Vec::new();
    let aps = ApsHeader::zdo(ApsDeliveryMode::Unicast, ZDO_IEEE_ADDR_REQ, 1, false);
    let mut hdr_buf = [0u8; 16];
    let hdr_len = aps.encode_into(&mut hdr_buf);
    ieee_req_payload.extend_from_slice(&hdr_buf[..hdr_len]);
    // tsn=0x11, nwk_addr=0x0000, req_type=1 (extended), start_index=0
    ieee_req_payload.extend_from_slice(&[0x11, 0x00, 0x00, 0x01, 0x00]);
    let rx = build_secured_nwk_rx(
        Addr::Short(requester_short),
        Addr::Short(COORD_SHORT),
        requester_short,
        COORD_SHORT,
        requester_ieee,
        Some(requester_ieee),
        NwkFrameType::Data,
        1,
        1,
        &ieee_req_payload,
    );
    host.handle_spinel_rx(&rx, 2_000_000).unwrap();
    let tx = host.tick(2_000_000);
    let (_, nwk_pl) = tx
        .iter()
        .find_map(|f| decode_tx_nwk(f))
        .expect("IEEE_addr_rsp");
    let (rsp_aps, rsp_hdr_len) = ApsHeader::parse(&nwk_pl).unwrap();
    assert_eq!(rsp_aps.cluster_id, Some(ZDO_IEEE_ADDR_RSP));
    let body = &nwk_pl[rsp_hdr_len..];
    // [tsn, status, ieee(8), nwk(2), num_assoc, start_idx, assoc_list...]
    assert_eq!(body[1], 0x00);
    let num_assoc = body[12] as usize;
    assert_eq!(num_assoc, 5);
    let assoc_addrs: Vec<u16> = body[14..14 + num_assoc * 2]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    assert_eq!(
        assoc_addrs,
        vec![0x1001, 0x2002, 0x3003, 0x4004, 0x5005],
        "assoc_dev_list must be strictly ascending"
    );

    // K6-2: Mgmt_Lqi_req across pages (start_index = 0, 2, 4)
    let mut lqi_addrs = Vec::new();
    for (seq, start_idx) in [(2u8, 0u8), (3u8, 2u8), (4u8, 4u8)] {
        let mut req_pl = Vec::new();
        let aps = ApsHeader::zdo(ApsDeliveryMode::Unicast, ZDO_MGMT_LQI_REQ, seq, false);
        let hl = aps.encode_into(&mut hdr_buf);
        req_pl.extend_from_slice(&hdr_buf[..hl]);
        req_pl.extend_from_slice(&[0x20 + seq, start_idx]);
        let rx = build_secured_nwk_rx(
            Addr::Short(requester_short),
            Addr::Short(COORD_SHORT),
            requester_short,
            COORD_SHORT,
            requester_ieee,
            Some(requester_ieee),
            NwkFrameType::Data,
            seq,
            u32::from(seq),
            &req_pl,
        );
        host.handle_spinel_rx(&rx, 3_000_000 + u64::from(seq) * 1000)
            .unwrap();
        let tx = host.tick(3_000_000 + u64::from(seq) * 1000);
        let (_, nwk_pl) = tx
            .iter()
            .find_map(|f| decode_tx_nwk(f))
            .expect("Mgmt_Lqi_rsp");
        let (rsp_aps, rsp_hl) = ApsHeader::parse(&nwk_pl).unwrap();
        assert_eq!(rsp_aps.cluster_id, Some(ZDO_MGMT_LQI_RSP));
        let body = &nwk_pl[rsp_hl..];
        assert_eq!(body[1], 0x00);
        let count = body[4] as usize;
        for i in 0..count {
            let off = 5 + i * 22;
            let nwk_addr = u16::from_le_bytes([body[off + 16], body[off + 17]]);
            lqi_addrs.push(nwk_addr);
        }
    }
    assert!(
        lqi_addrs.len() >= 4,
        "expected all neighbors across Mgmt_Lqi_rsp pages, got {lqi_addrs:?}"
    );
    assert!(
        lqi_addrs.windows(2).all(|w| w[0] < w[1]),
        "Mgmt_Lqi_rsp entries must be strictly ascending across pages, got {lqi_addrs:?}"
    );
}

// ===========================================================================
// S11-1: Unencrypted APS Command with stale NWK FC rejected without pending TCLK
// ===========================================================================

#[test]
fn s11_1_unencrypted_aps_cmd_with_stale_nwk_fc_rejected_when_no_pending_tclk() {
    let mut host = make_host();
    let dev_short = 0x2222u16;
    let dev_ieee = 0x0012_4B00_2222_2222u64;
    let verified_tclk = [0xAAu8; 16];

    let mut snap = host.export_snapshot();
    let mut entry = snapshot_device(dev_short, dev_ieee, false, true);
    entry.incoming_nwk_fc = 100;
    entry.has_nwk_fc = true;
    entry.link_key = Some(verified_tclk);
    snap.devices.push(entry);
    host.restore_snapshot(&snap);

    // Arm `pending_tc_rejoin_fc_reset` via MAC Association Request (preserve_verified_existing = true)
    // while NO pending TCLK is staged in `pending_tclk_keys`.
    host.permit_join(60, 2_000_000);
    let assoc = build_mac_assoc_req(dev_ieee, 0x8E, 1);
    host.handle_spinel_rx(&assoc, 2_000_000).unwrap();

    // Send an unencrypted APS Verify-Key command with stale NWK FC (50 <= 100).
    let vk = VerifyKeyCommand {
        key_type: 0x04,
        src_ieee: dev_ieee,
        initiator_hash: [0u8; 16],
    };
    let aps_pl = build_unencrypted_aps_cmd(1, &vk.encode());
    let rx = build_secured_nwk_rx(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        2,
        50,
        &aps_pl,
    );
    let err = host.handle_spinel_rx(&rx, 2_500_000).expect_err(
        "unencrypted APS command with stale NWK FC must be rejected without pending TCLK",
    );
    assert!(
        matches!(err, HostError::Nwk(NwkError::ReplayDetected)),
        "expected ReplayDetected, got {err:?}"
    );
}

// ===========================================================================
// S12-1: Direct factory-reset SED TCLK re-pairing preserves indirect delivery,
//        clears stale multi-hop source route, and promotes child on Verify-Key
// ===========================================================================

#[test]
fn s12_1_direct_factory_reset_sed_tclk_rejoin_clears_stale_route_and_promotes_child() {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.max_end_device_children = 16;
    let mut host = ZigbeeHost::new(cfg);
    let dev_short = 0x3456u16;
    let dev_ieee = 0x0012_4B00_3456_3456u64;
    let old_tclk = [0x33u8; 16];
    let new_tclk = [0x77u8; 16];

    // Device previously roamed behind router 0x1111 (NOT a direct child, has stale source route).
    let mut snap = host.export_snapshot();
    let mut entry = snapshot_device(dev_short, dev_ieee, false, true);
    entry.incoming_nwk_fc = 500;
    entry.has_nwk_fc = true;
    entry.link_key = Some(old_tclk);
    snap.devices.push(entry);
    host.restore_snapshot(&snap);
    host.seed_source_route(dev_short, &[0x1111], 1_000_000);
    assert!(host.source_routes().get(dev_short).is_some());
    assert!(!host.is_sleepy_direct_neighbor(dev_short));

    // Open permit-join and send direct factory-reset SED MAC Association Request (RFD, !rx_on_when_idle).
    host.permit_join(60, 2_000_000);
    let assoc = build_mac_assoc_req(dev_ieee, 0x80, 1);
    let ev = host.handle_spinel_rx(&assoc, 2_000_000).unwrap();
    assert_eq!(
        ev,
        HostEvent::AssociationResponded {
            device_ieee: dev_ieee,
            assigned_short: dev_short,
            status: MAC_ASSOC_STATUS_SUCCESS,
        }
    );

    // Poll #1 delivers Association Response and queues Transport-Key(NWK) INDIRECTLY (not immediate TX).
    let _ = host.tick(2_000_000);
    let poll1 = build_mac_data_request(Addr::Extended(dev_ieee), 2);
    host.handle_spinel_rx(&poll1, 2_100_000).unwrap();
    let tx_after_poll1 = host.tick(2_100_000);
    assert!(
        tx_after_poll1.iter().all(|f| decode_tx_nwk(f).is_none()),
        "Transport-Key(NWK) must stay indirect for factory-reset SED, not emit directly"
    );

    // Poll #2 delivers the indirect Transport-Key(NWK).
    let poll2 = build_mac_data_request(Addr::Extended(dev_ieee), 3);
    host.handle_spinel_rx(&poll2, 2_200_000).unwrap();
    let _ = host.tick(2_200_000);

    // Stage known new TCLK so we can compute the exact Verify-Key hash.
    host.register_pending_tclk(dev_ieee, new_tclk);

    // Send 1-hop Request-Key(TCLK) encrypted with default ZIGBEE_ALLIANCE_09_KEY and fresh NWK FC=1.
    let req_key = RequestKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        partner_ieee: None,
    };
    let req_key_aps = encrypt_aps_cmd(1, 1, dev_ieee, &ZIGBEE_ALLIANCE_09_KEY, &req_key.encode());
    let rx_rk = build_secured_nwk_rx(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        4,
        1,
        &req_key_aps,
    );
    let ev_rk = host.handle_spinel_rx(&rx_rk, 2_300_000).unwrap();
    assert!(matches!(ev_rk, HostEvent::TclkRequested { src_addr, .. } if src_addr == dev_short));
    assert!(
        host.source_routes().get(dev_short).is_none(),
        "stale multi-hop source route must be removed on direct Request-Key"
    );

    // S12-1: Transport-Key(TCLK) for the factory-reset SED is buffered in `indirect_tx_queue`
    // (via `is_sleepy_reply_target`) and delivered on MAC Data Request with NO stale source route.
    let _ = host.tick(2_300_000);
    assert_eq!(
        host.indirect_tx_len(dev_ieee),
        1,
        "Transport-Key(TCLK) must be buffered indirectly for factory-reset SED"
    );
    let poll3 = build_mac_data_request(Addr::Short(dev_short), 5);
    host.handle_spinel_rx(&poll3, 2_350_000).unwrap();
    let tx_tk = host.tick(2_350_000);
    let (tk_nwk_hdr, _) = tx_tk
        .iter()
        .find_map(|f| decode_tx_nwk(f))
        .expect("Transport-Key(TCLK) delivered on SED poll after Request-Key");
    assert!(
        tk_nwk_hdr.source_route.is_none(),
        "Transport-Key(TCLK) must transmit 1-hop directly without stale source route"
    );

    // Send 1-hop Verify-Key with the staged TCLK hash.
    let vk = VerifyKeyCommand::for_tclk(dev_ieee, &new_tclk);
    let vk_aps = build_unencrypted_aps_cmd(2, &vk.encode());
    let rx_vk = build_secured_nwk_rx(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        6,
        2,
        &vk_aps,
    );
    let ev_vk = host.handle_spinel_rx(&rx_vk, 2_500_000).unwrap();
    assert_eq!(
        ev_vk,
        HostEvent::TclkVerified {
            device_ieee: dev_ieee
        }
    );
    assert!(
        host.is_sleepy_direct_neighbor(dev_short),
        "Verify-Key must promote direct factory-reset SED into sleepy_neighbors"
    );
    assert!(
        host.neighbors().get(dev_short).is_some(),
        "Verify-Key must promote direct factory-reset SED into neighbors"
    );
    let mut found_child = false;
    for i in 0..16 {
        if let Some((short, _, rx_on)) = host.export_direct_end_device_entry(i) {
            if short == dev_short && !rx_on {
                found_child = true;
                break;
            }
        }
    }
    assert!(
        found_child,
        "Verify-Key must promote direct factory-reset SED into end_device_children"
    );
}

// ===========================================================================
// S12-2: pending_tclk_cmd_retries triggers source-route failover on 2nd retry
// ===========================================================================

#[test]
fn s12_2_tclk_cmd_retry_triggers_source_route_failover_on_second_retry() {
    let mut host = make_host();
    let dev_short = 0x4567u16;
    let dev_ieee = 0x0012_4B00_4567_4567u64;
    let new_tclk = [0x88u8; 16];

    let mut snap = host.export_snapshot();
    snap.devices
        .push(snapshot_device(dev_short, dev_ieee, false, true));
    host.restore_snapshot(&snap);
    // Seed backup route [0x2002] first, then primary route [0x2001] (last seed becomes primary).
    host.seed_source_route(dev_short, &[0x2002], 1_000_000);
    host.seed_source_route(dev_short, &[0x2001], 1_100_000);
    assert_eq!(
        host.source_routes().get_relays(dev_short),
        Some(&[0x2001][..])
    );

    host.permit_join(60, 2_000_000);
    host.register_pending_tclk(dev_ieee, new_tclk);

    let req_key = RequestKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        partner_ieee: None,
    };
    let req_key_aps = encrypt_aps_cmd(1, 1, dev_ieee, &ZIGBEE_ALLIANCE_09_KEY, &req_key.encode());
    // Arrive via router 0x2001 (multi-hop).
    let rx_rk = build_secured_nwk_rx(
        Addr::Short(0x2001),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        1,
        1,
        &req_key_aps,
    );
    host.handle_spinel_rx(&rx_rk, 2_000_000).unwrap();

    // Initial TX uses primary relay [0x2001].
    let tx0 = host.tick(2_000_000);
    let (hdr0, _) = tx0
        .iter()
        .find_map(|f| decode_tx_nwk(f))
        .expect("initial Transport-Key(TCLK)");
    assert_eq!(
        hdr0.source_route.as_ref().map(|sr| sr.relays.as_slice()),
        Some(&[0x2001][..])
    );

    // 1st retry (+1.6s) still uses primary relay [0x2001].
    let tx1 = host.tick(3_600_000);
    let (hdr1, _) = tx1
        .iter()
        .find_map(|f| decode_tx_nwk(f))
        .expect("1st TCLK retry");
    assert_eq!(
        hdr1.source_route.as_ref().map(|sr| sr.relays.as_slice()),
        Some(&[0x2001][..]),
        "1st TCLK retry should still use primary route"
    );

    // 2nd retry (+3.2s) triggers source_routes.failover(dev_short) BEFORE building frame -> [0x2002].
    let tx2 = host.tick(5_200_000);
    let (hdr2, _) = tx2
        .iter()
        .find_map(|f| decode_tx_nwk(f))
        .expect("2nd TCLK retry");
    assert_eq!(
        hdr2.source_route.as_ref().map(|sr| sr.relays.as_slice()),
        Some(&[0x2002][..]),
        "2nd TCLK retry must fail over to backup source route"
    );
}
