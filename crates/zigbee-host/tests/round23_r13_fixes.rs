//! Targeted regression tests for Round 13 consolidated audit fixes
//! (`M4-1`, `M4-2`, `M5-1`, `M8-1`, `M8-2`, `S11-1`, `S12-1`, `S12-3`).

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
    ApsDeliveryMode, RequestKeyCommand, VerifyKeyCommand, REQUEST_KEY_TYPE_TC_LINK_KEY,
    ZIGBEE_ALLIANCE_09_KEY,
};
use zigbee_host::nwk::{
    build_rejoin_request_cmd, build_zigbee_nonce, RejoinRequestCmd, ZigbeeKeyType,
    NWK_BROADCAST_RX_ON_IDLE, NWK_CMD_ROUTE_RECORD,
};
use zigbee_host::{
    decrypt_nwk_frame, encrypt_nwk_frame, ApsHeader, BroadcastTx, CoalescedZclCmd, HostError,
    HostEvent, NwkAuxSecHeader, NwkError, NwkFrameControl, NwkFrameType, NwkHeader, ScheduledTx,
    StormShaper, StormShaperConfig, ZigbeeHost, ZigbeeHostConfig, CLUSTER_LEVEL_CONTROL,
    CLUSTER_ON_OFF, MAC_ASSOC_STATUS_SUCCESS, PROFILE_HA, PROFILE_ZDO, ZDO_IEEE_ADDR_REQ,
    ZDO_IEEE_ADDR_RSP, ZDO_MGMT_LQI_REQ, ZDO_MGMT_LQI_RSP, ZDO_NODE_DESC_REQ, ZDO_NODE_DESC_RSP,
};

const PAN_ID: u16 = 0x1A62;
const CHANNEL: u8 = 15;
const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_1122_3344;
const NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];
const MAC_CMD_ASSOC_REQ: u8 = 0x01;
const BDB_TC_NODE_JOIN_TIMEOUT_US: u64 = 15_000_000;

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
    hdr_src_ieee: Option<u64>,
    frame_type: NwkFrameType,
    mac_seq: u8,
    nwk_fc: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut fcf = match frame_type {
        NwkFrameType::Data => NwkFrameControl::data_secured(),
        NwkFrameType::Command => NwkFrameControl::command_secured(),
    };
    fcf.src_ieee = hdr_src_ieee.is_some();
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: nwk_dst,
        src_addr: nwk_src,
        radius: 5,
        seq_num: mac_seq,
        dst_ieee: None,
        src_ieee: hdr_src_ieee,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader {
        key_type: ZigbeeKeyType::NetworkKey,
        extended_nonce: true,
        sec_ctrl_upper: 0,
        frame_counter: nwk_fc,
        source_ieee: Some(aux_ieee),
        key_seq_num: Some(0),
    };
    let enc = encrypt_nwk_frame(&hdr, &aux, payload, &NWK_KEY).unwrap();
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: match mac_dst {
                    Addr::Short(_) => AddrMode::Short,
                    Addr::Extended(_) => AddrMode::Extended,
                    Addr::None => AddrMode::None,
                },
                frame_version: FrameVersion::Ieee2006,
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
            payload: &enc,
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_spinel(&psdu[..psdu_len])
}

fn build_unsecured_rejoin_rx(short: u16, ieee: u64, capability: u8, seq: u8) -> Vec<u8> {
    let mut fcf = NwkFrameControl::command_secured();
    fcf.security = false;
    fcf.src_ieee = true;
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: COORD_SHORT,
        src_addr: short,
        radius: 1,
        seq_num: seq,
        dst_ieee: None,
        src_ieee: Some(ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let mut nwk_bytes = hdr.encode();
    nwk_bytes.extend_from_slice(&build_rejoin_request_cmd(&RejoinRequestCmd { capability }));
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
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
                frame_version: FrameVersion::Ieee2006,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(seq),
            dst_pan_id: Some(PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr: Addr::Short(short),
            aux_security: None,
            header_ies: &[],
            payload: &nwk_bytes,
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_spinel(&psdu[..psdu_len])
}

fn build_mac_assoc_req(dev_ieee: u64, capability: u8, seq: u8) -> Vec<u8> {
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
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
                frame_version: FrameVersion::Ieee2006,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(seq),
            dst_pan_id: Some(PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: Some(0xFFFF),
            src_addr: Addr::Extended(dev_ieee),
            aux_security: None,
            header_ies: &[],
            payload: &[MAC_CMD_ASSOC_REQ, capability],
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_spinel(&psdu[..psdu_len])
}

fn build_zdo_data_aps(cluster_id: u16, aps_counter: u8, zdo_payload: &[u8]) -> Vec<u8> {
    let mut out = ApsHeader::zdo(ApsDeliveryMode::Unicast, cluster_id, aps_counter, true).encode();
    out.extend_from_slice(zdo_payload);
    out
}

fn decode_tx_zdo_reply(spinel_frame: &[u8]) -> Option<(u16, Vec<u8>)> {
    let sp = decode_spinel_frame(spinel_frame).ok()?;
    if sp.prop != Some(SpinelProp::StreamRaw) {
        return None;
    }
    let mac = parse_frame(sp.payload).ok()?;
    let dec = decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE)).ok()?;
    if dec.header.frame_ctrl.frame_type != NwkFrameType::Data {
        return None;
    }
    let (aps, aps_len) = ApsHeader::parse(&dec.payload).ok()?;
    if aps.profile_id != Some(PROFILE_ZDO) {
        return None;
    }
    Some((aps.cluster_id?, dec.payload[aps_len..].to_vec()))
}

// ---------------------------------------------------------------------------
// M4-1: Equal class_rank tie-breaking between broadcast_queue & pending_groupcasts
// ---------------------------------------------------------------------------

#[test]
fn m4_1_equal_rank_broadcast_and_groupcast_tiebreak_by_seq() {
    // Case A: Priority broadcast in `broadcast_queue` (seq = lower) vs Priority coalesced
    // OnOff groupcast in `pending_groupcasts` (seq = higher).
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    shaper.register_group(0x0010, [0x1111, 0x2222]);

    // Enqueue a Priority groupcast (OnOff On for group 0x0020) directly into `broadcast_queue`.
    let bcast_tx = make_groupcast_tx(0x0020, CLUSTER_ON_OFF, &[0x01, 1, 0x01]);
    let bcast_payload = bcast_tx.payload.clone();
    assert!(shaper.enqueue_broadcast_at(bcast_tx, 1_000_000));

    // Coalesce a full-group OnOff for group 0x0010 into `pending_groupcasts` (higher seq, same Priority rank).
    let t0 = 1_000_000;
    assert!(shaper.enqueue_light_on_off(0x1111, true, t0));
    assert!(shaper.enqueue_light_on_off(0x2222, true, t0 + 1_000));

    // Advance past coalesce window so both `broadcast_queue` and `pending_groupcasts` are eligible simultaneously.
    let emitted = shaper.tick(t0 + 200_000);
    assert!(!emitted.is_empty());
    match &emitted[0] {
        ScheduledTx::Broadcast(tx) => {
            assert_eq!(
                tx.payload, bcast_payload,
                "M4-1: earlier-seq Priority broadcast must dispatch before later-seq pending_groupcast"
            );
        }
        other => panic!("expected Broadcast first, got {other:?}"),
    }

    // Case B: Priority coalesced groupcast in `pending_groupcasts` (lower seq) vs Priority
    // broadcast in `broadcast_queue` (higher seq).
    let mut shaper2 = StormShaper::new(StormShaperConfig::default());
    shaper2.register_group(0x0010, [0x1111, 0x2222]);
    // Emit one Priority broadcast at t0 to start the 200ms pacing window.
    assert!(shaper2.enqueue_broadcast_at(
        make_groupcast_tx(0x0099, CLUSTER_ON_OFF, &[0x01, 0, 0x01]),
        t0,
    ));
    let _ = shaper2.tick(t0);

    // Coalesce group 0x0010 into `pending_groupcasts` at t0 + 150_000 (inside pacing gap -> stays queued).
    assert!(shaper2.enqueue_light_on_off(0x1111, true, t0 + 1_000));
    assert!(shaper2.enqueue_light_on_off(0x2222, true, t0 + 2_000));
    assert!(shaper2.tick(t0 + 150_000).is_empty());

    // Now enqueue a Priority broadcast into `broadcast_queue` with a HIGHER seq.
    assert!(shaper2.enqueue_broadcast_at(
        make_groupcast_tx(0x0020, CLUSTER_ON_OFF, &[0x01, 2, 0x01]),
        t0 + 160_000,
    ));

    // Advance past pacing gap so both are eligible simultaneously.
    let emitted2 = shaper2.tick(t0 + 2_000_000);
    assert!(!emitted2.is_empty());
    match &emitted2[0] {
        ScheduledTx::GroupcastOnOff { group_id, .. } => {
            assert_eq!(
                *group_id, 0x0010,
                "M4-1: earlier-seq pending_groupcast must dispatch before later-seq broadcast_queue item"
            );
        }
        other => panic!("expected GroupcastOnOff first, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// M4-2: Ungrouped fast-path must not cancel prior unicasts/state on full queue
// ---------------------------------------------------------------------------

#[test]
fn m4_2_ungrouped_fast_path_full_queue_preserves_prior_unicasts_and_state() {
    let cfg = StormShaperConfig {
        max_unicast_queue: 2,
        ..StormShaperConfig::default()
    };

    // Part A: `enqueue_light_on_off` ungrouped fast-path when queue is full and nothing can be
    // cancelled or superseded (`On` does not cancel `MoveToLevelWithOnOff(128)`).
    let mut shaper = StormShaper::new(cfg.clone());
    let now = 1_000_000;
    let level_cmd = CoalescedZclCmd {
        cluster_id: CLUSTER_LEVEL_CONTROL,
        cmd_id: 0x04,
        payload: [128, 10, 0, 0, 0, 0, 0, 0],
        payload_len: 3,
    };
    assert!(shaper.enqueue_light_zcl(0x1111, 1, level_cmd, now));
    // Fill second slot with another device so queue is at capacity (2/2).
    assert!(shaper.enqueue_unicast(
        0x2222,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        vec![0x11, 1, 0x01]
    ));
    // Now enqueue ungrouped On for 0x1111 -> rejected because queue is full and no slot is freed!
    assert!(
        !shaper.enqueue_light_on_off(0x1111, true, now),
        "M4-2: OnOff must fail when unicast queue is full with nothing to cancel/supersede"
    );
    // The prior Level unicast for 0x1111 must STILL be intact and dispatchable!
    let emitted = shaper.tick(now);
    assert!(
        emitted.iter().any(|tx| matches!(
            tx,
            ScheduledTx::Unicast(u) if u.dst_addr == 0x1111 && u.cluster_id == CLUSTER_LEVEL_CONTROL
        )),
        "M4-2: failed ungrouped OnOff must not cancel prior Level unicast; got {emitted:?}"
    );

    // Part B: `enqueue_light_zcl` ungrouped fast-path when queue is full with unrelated devices.
    let mut shaper2 = StormShaper::new(cfg);
    shaper2.update_light_state_at(0x1111, false, now);
    assert!(shaper2.enqueue_unicast(
        0x2222,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        vec![0x11, 1, 0x01]
    ));
    assert!(shaper2.enqueue_unicast(
        0x3333,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        vec![0x11, 2, 0x01]
    ));
    // Try to enqueue MoveToLevelWithOnOff(level=128) for 0x1111 -> rejected because queue is full!
    assert!(
        !shaper2.enqueue_light_zcl(0x1111, 1, level_cmd, now),
        "M4-2: ZCL must fail when unicast queue is full with nothing to cancel/supersede"
    );
    // Verify `known_light_states` was NOT invalidated by the rejected ZCL enqueue.
    assert_eq!(
        shaper2.known_light_state(0x1111),
        Some(false),
        "M4-2: known_light_states must remain intact when ungrouped ZCL enqueue failed"
    );
    // Verify queued unicasts remain intact.
    assert_eq!(shaper2.queued_unicast_count(), 2);
}

// ---------------------------------------------------------------------------
// M5-1: export_device_entries lazy BTreeMap iterator strictly ascending by IEEE
// ---------------------------------------------------------------------------

#[test]
fn m5_1_export_device_entries_is_sorted_ascending_by_ieee() {
    let mut host = make_host();
    host.import_backup_device(0x3333, 0x0015_8D00_0000_0003, None);
    host.import_backup_device(0x1111, 0x0015_8D00_0000_0001, Some([0x11; 16]));
    host.import_backup_device(0x2222, 0x0015_8D00_0000_0002, None);

    let entries: Vec<(u16, u64, bool)> = host
        .export_device_entries()
        .map(|(short, ieee, key)| (short, ieee, key.is_some()))
        .collect();
    assert_eq!(
        entries,
        vec![
            (0x1111, 0x0015_8D00_0000_0001, true),
            (0x2222, 0x0015_8D00_0000_0002, false),
            (0x3333, 0x0015_8D00_0000_0003, false),
        ]
    );
}

// ---------------------------------------------------------------------------
// M8-1: Expired pending_join_timeouts must not authorize Request-Key(TCLK)
// ---------------------------------------------------------------------------

#[test]
fn m8_1_expired_pending_join_timeout_rejected_on_request_key() {
    let mut host = make_host();
    let dev_ieee: u64 = 0x0015_8D00_0000_8101;
    let t0 = 1_000_000;

    // Open permit-join and associate new device to arm `pending_join_timeouts`.
    host.permit_join(60, t0);
    let assoc = build_mac_assoc_req(dev_ieee, 0x8E, 1);
    let ev = host.handle_spinel_rx(&assoc, t0 + 1_000).unwrap();
    let dev_short = match ev {
        HostEvent::AssociationResponded { assigned_short, .. } => assigned_short,
        other => panic!("expected AssociationResponded, got {other:?}"),
    };
    let _ = host.tick(t0 + 1_000);

    // Close permit-join.
    host.permit_join(0, t0 + 2_000);
    let _ = host.tick(t0 + 2_000);

    // Jump past `BDB_TC_NODE_JOIN_TIMEOUT_US` WITHOUT calling `tick()`, leaving the expired
    // entry in `pending_join_timeouts`.
    let after_deadline = t0 + 1_000 + BDB_TC_NODE_JOIN_TIMEOUT_US + 1;
    let req_payload = RequestKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        partner_ieee: None,
    }
    .encode();
    let aps = encrypt_aps_cmd(1, 1, dev_ieee, &ZIGBEE_ALLIANCE_09_KEY, &req_payload);
    let rx = build_secured_nwk_rx(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        None,
        NwkFrameType::Data,
        2,
        1,
        &aps,
    );
    let err = host
        .handle_spinel_rx(&rx, after_deadline)
        .expect_err("M8-1: expired pending_join_timeouts must reject Request-Key(TCLK)");
    assert!(
        matches!(err, HostError::ApsZcl(_)),
        "expected ApsZcl security rejection, got {err:?}"
    );
}

// ---------------------------------------------------------------------------
// M8-2: Expired pending_tclk_keys must not be accepted in Verify-Key or APS RX
// ---------------------------------------------------------------------------

#[test]
fn m8_2_expired_pending_tclk_rejected_in_verify_key_and_aps_decrypt() {
    let mut host = make_host();
    let dev_short: u16 = 0x4444;
    let dev_ieee: u64 = 0x0015_8D00_0000_8202;
    let pending_key: [u8; 16] = [0x5A; 16];
    let t0 = 2_000_000;

    host.import_backup_device(dev_short, dev_ieee, None);
    host.permit_join(60, t0);
    // Stage `pending_tclk_keys` at `t0` via `Request-Key` (expires at `t0 + BDB_TC_NODE_JOIN_TIMEOUT_US`).
    host.register_pending_tclk(dev_ieee, pending_key);
    let req_payload = RequestKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        partner_ieee: None,
    }
    .encode();
    let aps_req = encrypt_aps_cmd(1, 1, dev_ieee, &ZIGBEE_ALLIANCE_09_KEY, &req_payload);
    let rx_req = build_secured_nwk_rx(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        None,
        NwkFrameType::Data,
        1,
        1,
        &aps_req,
    );
    let ev = host.handle_spinel_rx(&rx_req, t0).unwrap();
    assert!(matches!(ev, HostEvent::TclkRequested { .. }));
    let _ = host.tick(t0);

    // Advance past `expires_at_us` WITHOUT calling `tick()`, leaving the expired entry in
    // `pending_tclk_keys`.
    let after_expiry = t0 + BDB_TC_NODE_JOIN_TIMEOUT_US + 1;

    // 1. APS-encrypted command using the expired pending key must fail decryption.
    let aps_enc_with_expired = encrypt_aps_cmd(2, 2, dev_ieee, &pending_key, &req_payload);
    let rx_enc = build_secured_nwk_rx(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        None,
        NwkFrameType::Data,
        2,
        2,
        &aps_enc_with_expired,
    );
    assert!(
        host.handle_spinel_rx(&rx_enc, after_expiry).is_err(),
        "M8-2: expired pending_tclk_keys must not decrypt APS commands"
    );

    // 2. Unencrypted Verify-Key matching the expired pending key must NOT verify or promote it.
    let vk = VerifyKeyCommand::for_tclk(dev_ieee, &pending_key).encode();
    let aps_vk = build_unencrypted_aps_cmd(3, &vk);
    let rx_vk = build_secured_nwk_rx(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        None,
        NwkFrameType::Data,
        3,
        3,
        &aps_vk,
    );
    // R20 Y9-5: Unencrypted Verify-Key with expired pending_tclk_keys is rejected early
    // with SecurityNotEnabled (before allocating a Confirm-Key reply).
    let res_vk = host.handle_spinel_rx(&rx_vk, after_expiry);
    assert_eq!(
        res_vk,
        Err(zigbee_host::HostError::ApsZcl(
            zigbee_host::ApsZclError::SecurityNotEnabled,
        )),
        "M8-2 / Y9-5: expired pending_tclk_keys must reject unencrypted Verify-Key"
    );
    assert_eq!(
        host.device_link_key(dev_ieee),
        ZIGBEE_ALLIANCE_09_KEY,
        "M8-2: expired pending key must not be promoted"
    );
}

// ---------------------------------------------------------------------------
// S11-1: Unsecured sleepy Rejoin spoof protection + multi-hop self-heal
// ---------------------------------------------------------------------------

#[test]
fn s11_1_unsecured_rejoin_spoof_blocked_and_multihop_self_heals() {
    let mut host = make_host();
    let dev_short: u16 = 0x5555;
    let dev_ieee: u64 = 0x0015_8D00_0000_5555;
    let router_short: u16 = 0x2222;
    let router_ieee: u64 = 0x0015_8D00_0000_2222;
    let tclk: [u8; 16] = [0x33; 16];
    let t0 = 5_000_000;

    host.import_backup_device(dev_short, dev_ieee, Some(tclk));
    host.import_backup_device(router_short, router_ieee, Some([0x22; 16]));

    // Part A: Permit-Join CLOSED + known device -> spoofed unsecured sleepy NWK Rejoin
    // must NOT set `pending_rejoin_sleepy`.
    let spoof_rejoin = build_unsecured_rejoin_rx(dev_short, dev_ieee, 0x80, 1);
    let _ = host.handle_spinel_rx(&spoof_rejoin, t0).unwrap();
    assert!(
        !host.is_sleepy_reply_target(dev_short, t0),
        "S11-1: closed-PJ spoofed unsecured sleepy Rejoin must not arm pending_rejoin_sleepy"
    );

    // Part B: Permit-Join OPEN, but device has a known source route -> unsecured sleepy NWK
    // Rejoin must NOT set `pending_rejoin_sleepy`.
    host.permit_join(60, t0 + 100_000);
    let rr_payload = [NWK_CMD_ROUTE_RECORD, 1, 0x22, 0x22];
    let rr_rx = build_secured_nwk_rx(
        Addr::Short(router_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        router_ieee,
        None,
        NwkFrameType::Command,
        2,
        10,
        &rr_payload,
    );
    let _ = host.handle_spinel_rx(&rr_rx, t0 + 110_000).unwrap();
    assert!(host.source_routes().get(dev_short).is_some());

    let spoof_rejoin2 = build_unsecured_rejoin_rx(dev_short, dev_ieee, 0x80, 3);
    let _ = host.handle_spinel_rx(&spoof_rejoin2, t0 + 120_000).unwrap();
    assert!(
        !host.is_sleepy_reply_target(dev_short, t0 + 120_000),
        "S11-1: device with source route must not arm pending_rejoin_sleepy on unsecured sleepy Rejoin"
    );

    // Part C: EE11-1: Direct MAC Association Request while Permit-Join is open does NOT arm
    // `pending_rejoin_sleepy` when the verified-TCLK device already has an active multi-hop source
    // route; for a device WITHOUT a source route, it arms `pending_rejoin_sleepy` and an
    // authenticated multi-hop NWK frame immediately clears it!
    let t_assoc = t0 + 8_000_000;
    let assoc = build_mac_assoc_req(dev_ieee, 0x80, 4);
    let _ = host.handle_spinel_rx(&assoc, t_assoc).unwrap();
    assert!(
        !host.is_sleepy_reply_target(dev_short, t_assoc),
        "EE11-1: spoofed direct MAC Assoc for multi-hop verified-TCLK device must NOT arm pending_rejoin_sleepy"
    );

    // For a verified-TCLK device without an active source route, direct MAC Assoc arms
    // `pending_rejoin_sleepy` and an authenticated multi-hop NWK frame clears it.
    let dev2_short: u16 = 0x5556;
    let dev2_ieee: u64 = 0x0015_8D00_0000_5556;
    host.import_backup_device(dev2_short, dev2_ieee, Some(tclk));
    let assoc2 = build_mac_assoc_req(dev2_ieee, 0x80, 5);
    let _ = host.handle_spinel_rx(&assoc2, t_assoc).unwrap();
    assert!(
        host.is_sleepy_reply_target(dev2_short, t_assoc),
        "direct MAC Assoc while PJ open without active source route must arm pending_rejoin_sleepy"
    );

    // Deliver an authenticated multi-hop NWK-secured frame (MAC src = router_short != dev2_short,
    // NWK dst = COORD_SHORT, strict FC = 11 > 10).
    let zdo_aps = build_zdo_data_aps(ZDO_NODE_DESC_REQ, 1, &[1, 0x00, 0x00]);
    let multihop_rx = build_secured_nwk_rx(
        Addr::Short(router_short),
        Addr::Short(COORD_SHORT),
        dev2_short,
        COORD_SHORT,
        router_ieee,
        Some(dev2_ieee),
        NwkFrameType::Data,
        6,
        11,
        &zdo_aps,
    );
    let _ = host.handle_spinel_rx(&multihop_rx, t_assoc + 10_000).unwrap();
    assert!(
        !host.is_sleepy_reply_target(dev2_short, t_assoc + 10_000),
        "S11-1: authenticated multi-hop RX must clear pending_rejoin_sleepy so device self-heals"
    );
}

// ---------------------------------------------------------------------------
// S12-1: Factory-reset Node_Desc_req allowed after PJ closes while pending_join_timeouts active
// ---------------------------------------------------------------------------

#[test]
fn s12_1_node_desc_req_allowed_after_pj_closes_within_pending_join_timeout() {
    let mut host = make_host();
    let dev_short: u16 = 0x6666;
    let dev_ieee: u64 = 0x0015_8D00_0000_6666;
    let tclk: [u8; 16] = [0x77; 16];
    let t0 = 10_000_000;

    host.import_backup_device(dev_short, dev_ieee, Some(tclk));
    host.restore_incoming_frame_counters(&[(dev_ieee, 500)]);

    // Open permit-join and perform MAC Association Request (arms `pending_tc_rejoin_fc_reset`
    // and `pending_join_timeouts` with `device_short = dev_short`).
    host.permit_join(60, t0);
    let assoc = build_mac_assoc_req(dev_ieee, 0x8E, 1);
    let ev = host.handle_spinel_rx(&assoc, t0 + 1_000).unwrap();
    assert_eq!(
        ev,
        HostEvent::AssociationResponded {
            device_ieee: dev_ieee,
            assigned_short: dev_short,
            status: MAC_ASSOC_STATUS_SUCCESS,
        }
    );
    let _ = host.tick(t0 + 1_000);

    // Close permit-join immediately!
    host.permit_join(0, t0 + 2_000);
    let _ = host.tick(t0 + 2_000);

    // Within `pending_join_timeouts`, the factory-reset device sends ZDO `Node_Desc_req` with
    // reset NWK FC = 1 (<= 500). Must be accepted and answered with `Node_Desc_rsp`!
    let node_desc_aps = build_zdo_data_aps(ZDO_NODE_DESC_REQ, 1, &[0x42, 0x00, 0x00]);
    let rx_ok = build_secured_nwk_rx(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        None,
        NwkFrameType::Data,
        2,
        1,
        &node_desc_aps,
    );
    let _ = host.handle_spinel_rx(&rx_ok, t0 + 500_000).unwrap();
    let tx_frames = host.tick(t0 + 500_000);
    assert!(
        tx_frames
            .iter()
            .filter_map(|f| decode_tx_zdo_reply(f))
            .any(|(cid, _)| cid == ZDO_NODE_DESC_RSP),
        "S12-1: read-only Node_Desc_req must succeed after PJ closes while pending_join_timeouts is active"
    );

    // After `pending_join_timeouts` expires (without calling `tick()`), a replayed Node_Desc_req
    // with FC = 2 (<= 500) must be rejected with `ReplayDetected`.
    let after_deadline = t0 + 1_000 + BDB_TC_NODE_JOIN_TIMEOUT_US + 1;
    let rx_late = build_secured_nwk_rx(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        None,
        NwkFrameType::Data,
        3,
        2,
        &node_desc_aps,
    );
    let err = host.handle_spinel_rx(&rx_late, after_deadline).expect_err(
        "S12-1: Node_Desc_req with low FC must be rejected once pending_join_timeouts expires",
    );
    assert!(
        matches!(err, HostError::Nwk(NwkError::ReplayDetected)),
        "expected ReplayDetected, got {err:?}"
    );
}

// ---------------------------------------------------------------------------
// S12-3: Single-pass BTreeMap pagination for Mgmt_Lqi_rsp & IEEE_addr_rsp assoc list
// ---------------------------------------------------------------------------

#[test]
fn s12_3_mgmt_lqi_and_assoc_dev_page_return_sorted_paginated_entries() {
    let mut host = make_host();
    let t0 = 1_000_000;
    host.permit_join(60, t0);

    // Populate neighbors in non-sorted short_addr order (mix of routers and end devices):
    // EndDevices via unsecured rejoin (brand-new with PJ open so they become direct EndDevice
    // neighbors at their requested short addresses), and a Router via secured rejoin.
    let ed_shorts = [
        (0x4000u16, 0x0015_8D00_0000_4000u64),
        (0x3000u16, 0x0015_8D00_0000_3000u64),
        (0x2000u16, 0x0015_8D00_0000_2000u64),
    ];
    for (idx, &(short, ieee)) in ed_shorts.iter().enumerate() {
        let rx = build_unsecured_rejoin_rx(short, ieee, 0x88, (idx + 1) as u8);
        let _ = host
            .handle_spinel_rx(&rx, t0 + (idx as u64 + 1) * 1_000)
            .unwrap();
    }

    let req_short = 0x1000u16;
    let req_ieee = 0x0015_8D00_0000_1000u64;
    host.import_backup_device(req_short, req_ieee, Some([0x10; 16]));
    let rtr_rejoin = build_secured_nwk_rx(
        Addr::Short(req_short),
        Addr::Short(COORD_SHORT),
        req_short,
        COORD_SHORT,
        req_ieee,
        Some(req_ieee),
        NwkFrameType::Command,
        10,
        1,
        &build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x8E }),
    );
    let _ = host.handle_spinel_rx(&rtr_rejoin, t0 + 10_000).unwrap();
    let _ = host.tick(t0 + 10_000);

    // 1. ZDO Mgmt_Lqi_req with start_index = 0 -> sorted [0x1000, 0x2000, 0x3000, 0x4000].
    let lqi_aps_0 = build_zdo_data_aps(ZDO_MGMT_LQI_REQ, 1, &[0x11, 0]);
    let lqi_rx_0 = build_secured_nwk_rx(
        Addr::Short(req_short),
        Addr::Short(COORD_SHORT),
        req_short,
        COORD_SHORT,
        req_ieee,
        None,
        NwkFrameType::Data,
        11,
        2,
        &lqi_aps_0,
    );
    let _ = host.handle_spinel_rx(&lqi_rx_0, t0 + 20_000).unwrap();
    let rsp0 = host
        .tick(t0 + 20_000)
        .into_iter()
        .filter_map(|f| decode_tx_zdo_reply(&f))
        .find(|(cid, _)| *cid == ZDO_MGMT_LQI_RSP)
        .expect("expected ZDO_MGMT_LQI_RSP")
        .1;
    // Mgmt_Lqi_rsp: [tsn, status, total, start_idx, list_count, entries(22B each)...]
    assert_eq!(rsp0[1], 0x00);
    assert_eq!(rsp0[2], 4);
    assert_eq!(rsp0[3], 0);
    let count0 = usize::from(rsp0[4]);
    assert!(count0 >= 2);
    let mut shorts0 = Vec::new();
    for i in 0..count0 {
        let off = 5 + i * 22 + 16; // network_addr is at +16 inside 22B entry
        shorts0.push(u16::from_le_bytes([rsp0[off], rsp0[off + 1]]));
    }
    assert_eq!(shorts0, &[0x1000, 0x2000, 0x3000, 0x4000][..count0]);

    // 2. ZDO Mgmt_Lqi_req with start_index = 2 -> [0x3000, 0x4000].
    let lqi_aps_2 = build_zdo_data_aps(ZDO_MGMT_LQI_REQ, 2, &[0x12, 2]);
    let lqi_rx_2 = build_secured_nwk_rx(
        Addr::Short(req_short),
        Addr::Short(COORD_SHORT),
        req_short,
        COORD_SHORT,
        req_ieee,
        None,
        NwkFrameType::Data,
        12,
        3,
        &lqi_aps_2,
    );
    let _ = host.handle_spinel_rx(&lqi_rx_2, t0 + 30_000).unwrap();
    let rsp2 = host
        .tick(t0 + 30_000)
        .into_iter()
        .filter_map(|f| decode_tx_zdo_reply(&f))
        .find(|(cid, _)| *cid == ZDO_MGMT_LQI_RSP)
        .expect("expected ZDO_MGMT_LQI_RSP")
        .1;
    assert_eq!(rsp2[3], 2);
    assert_eq!(rsp2[4], 2);
    let s2_0 = u16::from_le_bytes([rsp2[5 + 16], rsp2[5 + 17]]);
    let s2_1 = u16::from_le_bytes([rsp2[5 + 22 + 16], rsp2[5 + 22 + 17]]);
    assert_eq!([s2_0, s2_1], [0x3000, 0x4000]);

    // 3. ZDO IEEE_addr_req (extended, start_index = 1) -> EndDevice children are [0x2000, 0x3000, 0x4000],
    //    so start_index = 1 must return [0x3000, 0x4000]!
    let ieee_aps = build_zdo_data_aps(ZDO_IEEE_ADDR_REQ, 3, &[0x13, 0x00, 0x00, 0x01, 1]);
    let ieee_rx = build_secured_nwk_rx(
        Addr::Short(req_short),
        Addr::Short(COORD_SHORT),
        req_short,
        COORD_SHORT,
        req_ieee,
        None,
        NwkFrameType::Data,
        13,
        4,
        &ieee_aps,
    );
    let _ = host.handle_spinel_rx(&ieee_rx, t0 + 40_000).unwrap();
    let rsp_ieee = host
        .tick(t0 + 40_000)
        .into_iter()
        .filter_map(|f| decode_tx_zdo_reply(&f))
        .find(|(cid, _)| *cid == ZDO_IEEE_ADDR_RSP)
        .expect("expected ZDO_IEEE_ADDR_RSP")
        .1;
    // IEEE_addr_rsp: [tsn, status, ieee(8), nwk(2), num_assoc(1), start_idx(1), assoc_list(2*N)]
    assert_eq!(rsp_ieee[1], 0x00);
    assert_eq!(rsp_ieee[12], 2);
    assert_eq!(rsp_ieee[13], 1);
    let a0 = u16::from_le_bytes([rsp_ieee[14], rsp_ieee[15]]);
    let a1 = u16::from_le_bytes([rsp_ieee[16], rsp_ieee[17]]);
    assert_eq!([a0, a1], [0x3000, 0x4000]);
}
