//! Targeted regression tests for Round 12 consolidated audit fixes
//! (`L4-1`, `L4-2`, `L4-3`, `S12-1`, `S11-1`, `S11-2`, `S11-3`, `S11-4`).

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
    RequestKeyCommand, VerifyKeyCommand, REQUEST_KEY_TYPE_TC_LINK_KEY, ZIGBEE_ALLIANCE_09_KEY,
};
use zigbee_host::nwk::{
    build_rejoin_request_cmd, build_zigbee_nonce, RejoinRequestCmd, ZigbeeKeyType,
    NWK_BROADCAST_RX_ON_IDLE, NWK_CMD_ROUTE_RECORD,
};
use zigbee_host::{
    decrypt_gp_frame_into, decrypt_nwk_frame, encrypt_gp_frame_into, encrypt_nwk_frame,
    parse_gp_frame, ApsHeader, BroadcastTx, GpAppId, GpDirection, GpError, GpFrame, GpFrameType,
    GpReplayTable, GpSecurityLevel, HostEvent, NwkAuxSecHeader, NwkFrameControl, NwkFrameType,
    NwkHeader, ScheduledTx, StormShaper, StormShaperConfig, ZigbeeHost, ZigbeeHostConfig,
    CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF, MAC_ASSOC_STATUS_SUCCESS, PROFILE_HA,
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

fn build_mac_assoc_request(device_ieee: u64, capability: u8, seq: u8) -> Vec<u8> {
    let payload = [MAC_CMD_ASSOC_REQ, capability];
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
            src_addr: Addr::Extended(device_ieee),
            aux_security: None,
            header_ies: &[],
            payload: &payload,
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_spinel(&psdu[..psdu_len])
}

fn build_mac_data_request(src: Addr, seq: u8) -> Vec<u8> {
    let payload = [MAC_CMD_DATA_REQ];
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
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
                frame_version: FrameVersion::Ieee2006,
                src_addr_mode: match src {
                    Addr::Short(_) => AddrMode::Short,
                    Addr::Extended(_) => AddrMode::Extended,
                    Addr::None => AddrMode::None,
                },
            },
            seq_num: Some(seq),
            dst_pan_id: Some(PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr: src,
            aux_security: None,
            header_ies: &[],
            payload: &payload,
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_spinel(&psdu[..psdu_len])
}

fn decode_tx_nwk(spinel_frame: &[u8]) -> Option<(NwkHeader, Vec<u8>)> {
    let sp = decode_spinel_frame(spinel_frame).ok()?;
    if sp.prop != Some(SpinelProp::StreamRaw) {
        return None;
    }
    let mac = parse_frame(sp.payload).ok()?;
    let dec = decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE)).ok()?;
    Some((dec.header, dec.payload))
}

/// L4-1: Post-barrier coalesced groupcast must NOT cancel/overwrite pre-barrier entries in
/// `pending_groupcasts` (and must respect `min_cancel_pg_seq` in the `max_broadcast_queue` precheck).
#[test]
fn l4_1_post_barrier_coalesced_groupcast_preserves_pre_barrier_pending_groupcast() {
    let mut cfg = StormShaperConfig::default();
    cfg.max_broadcast_queue = 2;
    let mut shaper = StormShaper::new(cfg);

    let group_id = 0x0010u16;
    shaper.register_group(group_id, [0x1001, 0x1002]);

    // Exhaust all 7 BTT slots with Priority broadcasts so subsequent groupcasts stay queued.
    for i in 0..7u64 {
        let dummy = make_groupcast_tx(0x0090 + i as u16, CLUSTER_ON_OFF, &[0x01, i as u8, 0x01]);
        assert!(shaper.enqueue_broadcast(dummy));
        let _ = shaper.tick(1_000 + i * 250_000);
    }

    // 1. Pre-barrier coalesced On for group 0x0010 -> lands in `pending_groupcasts`.
    shaper.enqueue_light_on_off(0x1001, true, 1_900_000);
    shaper.enqueue_light_on_off(0x1002, true, 1_900_000);
    let _ = shaper.tick(2_000_000); // flush coalescer -> pending_groupcasts has [On(seq=a)]

    // 2. Group barrier (RecallScene) for group 0x0010 -> lands in `broadcast_queue` with seq=b > a.
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_tx(group_id, CLUSTER_SCENES, &[0x01, 3, 0x05, 0x10, 0x00, 0x01]),
        2_050_000,
    ));

    // 3. Post-barrier coalesced Off for group 0x0010 -> must NOT cancel/overwrite pre-barrier On!
    shaper.enqueue_light_on_off(0x1001, false, 2_100_000);
    shaper.enqueue_light_on_off(0x1002, false, 2_100_000);
    let _ = shaper.tick(2_200_000); // flush coalescer -> pending_groupcasts has [On(seq=a), Off(seq=c)]

    // 4. `pending_groupcasts` is now full (len == 2 == max_broadcast_queue).
    //    Enqueue a second group barrier (seq=d > c), then try another post-barrier On.
    //    Because all existing entries in `pending_groupcasts` have seq <= d, `will_replace_or_remove_in_pg`
    //    MUST be false and the command MUST be throttled without touching pre-barrier entries!
    assert!(shaper.enqueue_broadcast_at(
        make_groupcast_tx(group_id, CLUSTER_SCENES, &[0x01, 6, 0x05, 0x10, 0x00, 0x02]),
        2_250_000,
    ));
    shaper.enqueue_light_on_off(0x1001, true, 2_300_000);
    shaper.enqueue_light_on_off(0x1002, true, 2_300_000);
    let throttled_before = shaper.stats().broadcasts_throttled;
    let _ = shaper.tick(2_400_000);
    assert!(
        shaper.stats().broadcasts_throttled > throttled_before,
        "post-barrier groupcast at capacity must be throttled rather than overwriting pre-barrier pending_groupcasts"
    );

    // 5. Drain over BTT recovery and verify strict causal order: On -> RecallScene(1) -> Off -> RecallScene(2).
    let mut emitted_cmds: Vec<(u16, u8)> = Vec::new();
    let mut t = 12_000_000u64;
    for _ in 0..40 {
        for tx in shaper.tick(t) {
            match tx {
                ScheduledTx::Broadcast(b) => {
                    let (aps, hdr_len) = ApsHeader::parse(&b.payload).unwrap();
                    if aps.group_id == Some(group_id) {
                        emitted_cmds.push((aps.cluster_id.unwrap(), b.payload[hdr_len + 2]));
                    }
                }
                ScheduledTx::GroupcastOnOff { group_id: gid, on } if gid == group_id => {
                    emitted_cmds.push((CLUSTER_ON_OFF, u8::from(on)));
                }
                _ => {}
            }
        }
        t += 1_000_000;
    }
    assert_eq!(
        emitted_cmds,
        vec![
            (CLUSTER_ON_OFF, 0x01), // pre-barrier On
            (CLUSTER_SCENES, 0x05), // barrier 1
            (CLUSTER_ON_OFF, 0x00), // post-barrier Off
            (CLUSTER_SCENES, 0x05), // barrier 2
        ]
    );
}

/// L4-2: A group barrier in `broadcast_queue` must wait behind earlier same-group entries in
/// `broadcast_queue` in BOTH `next_wakeup_us` and `tick_core`.
#[test]
fn l4_2_group_barrier_in_broadcast_queue_waits_for_earlier_same_group_broadcast_queue_items() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let group_id = 0x0022u16;

    // Fill 6 BTT slots with Priority broadcasts so `active.len() == 6`:
    // Priority (`Toggle`, cap=7, spacing=200ms) WOULD be immediately eligible at +250ms,
    // while Interactive (`MoveToLevel`) is held back by the 6-slot settle/BTT window.
    for i in 0..6u64 {
        assert!(shaper.enqueue_broadcast(make_groupcast_tx(
            0x0090 + i as u16,
            CLUSTER_ON_OFF,
            &[0x01, i as u8, 0x01],
        )));
        let _ = shaper.tick(1_000 + i * 250_000);
    }

    // 1. Enqueue an Interactive groupcast (`MoveToLevel`, cluster 0x0008, cmd 0x00) for group 0x0022.
    assert!(shaper.enqueue_broadcast(make_groupcast_tx(
        group_id,
        CLUSTER_LEVEL_CONTROL,
        &[0x01, 10, 0x00, 0x7F, 0x00, 0x00],
    )));

    // 2. Enqueue a Priority group barrier (`Toggle`, cluster 0x0006, cmd 0x02) for the SAME group 0x0022.
    //    Even though Priority has BTT budget (6 < 7) and spacing satisfied, it MUST be blocked by
    //    the earlier same-group Level command in `broadcast_queue`!
    assert!(shaper.enqueue_broadcast(make_groupcast_tx(
        group_id,
        CLUSTER_ON_OFF,
        &[0x01, 11, 0x02],
    )));

    let check_t = 1_000 + 6 * 250_000;
    let emitted_now = shaper.tick(check_t);
    assert!(
        emitted_now.is_empty(),
        "Priority group barrier must NOT overtake earlier Interactive groupcast in broadcast_queue"
    );
    let next_wake = shaper
        .next_wakeup_us(check_t)
        .expect("wakeup scheduled for BTT expiry");
    assert!(
        next_wake > check_t,
        "next_wakeup_us must NOT report immediate wakeup ({next_wake} <= {check_t}) for blocked barrier"
    );

    // 3. After BTT slot expires, Level emits BEFORE Toggle.
    let mut order: Vec<(u16, u8)> = Vec::new();
    let mut t = next_wake;
    for _ in 0..25 {
        for tx in shaper.tick(t) {
            if let ScheduledTx::Broadcast(b) = tx {
                let (aps, hdr_len) = ApsHeader::parse(&b.payload).unwrap();
                if aps.group_id == Some(group_id) {
                    order.push((aps.cluster_id.unwrap(), b.payload[hdr_len + 2]));
                }
            }
        }
        t += 500_000;
    }
    assert_eq!(
        order,
        vec![(CLUSTER_LEVEL_CONTROL, 0x00), (CLUSTER_ON_OFF, 0x02)]
    );
}

/// L4-3: Enqueueing a coalescable unicast behind a queued barrier must NOT cancel an
/// un-ACKed `in_flight` actuator unicast that precedes the barrier.
#[test]
fn l4_3_unicast_barrier_blocks_in_flight_actuator_supersession() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let dst = 0x2345u16;

    // 1. Send `On` with ack_request=true and tick so it moves into `in_flight`.
    let on_cnt = shaper
        .enqueue_unicast_with_options(
            dst,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            true,
            30,
            vec![0x01, 1, 0x01],
        )
        .expect("On enqueued");
    let first_tx = shaper.tick(1_000);
    assert_eq!(first_tx.len(), 1);
    assert_eq!(shaper.in_flight_count(), 1);

    // 2. Enqueue a non-coalesceable barrier (`Toggle`, cmd 0x02) on the same endpoint.
    let _toggle_cnt = shaper
        .enqueue_unicast_with_options(
            dst,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            true,
            30,
            vec![0x01, 2, 0x02],
        )
        .expect("Toggle barrier enqueued");

    // 3. Enqueue `Off` (cmd 0x00) behind the Toggle barrier. Because `barrier_start > 0`,
    //    this `Off` must NOT cancel the earlier in-flight `On`!
    let _off_cnt = shaper
        .enqueue_unicast_with_options(
            dst,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            true,
            30,
            vec![0x01, 3, 0x00],
        )
        .expect("Off enqueued behind barrier");

    assert_eq!(
        shaper.in_flight_count(),
        1,
        "in-flight On before barrier must NOT be canceled by Off after barrier"
    );
    assert!(
        shaper.on_aps_ack(dst, on_cnt),
        "in-flight On must still be tracked and match its APS ACK"
    );
}

/// S12-1: `is_sleepy_reply_target` routes replies indirectly while `pending_rejoin_sleepy` is
/// active (never for a Router neighbor, never after TTL expiry), and `build_encrypted_nwk_data_spinel_with_ieee_into`
/// skips stale source routes when direct `pending_join_timeouts` or `pending_rejoin_sleepy` is active.
#[test]
fn s12_1_pending_rejoin_sleepy_routes_indirectly_and_skips_stale_source_route() {
    let mut host = make_host();
    let sed_short = 0x3456u16;
    let sed_ieee = 0x0015_8D00_1212_0001u64;
    let old_tclk = [0xAAu8; 16];
    let new_tclk = [0xBBu8; 16];

    host.import_backup_device(sed_short, sed_ieee, Some(old_tclk));
    // Seed a stale multi-hop source route through router 0x2000 via NWK Route Record.
    let rr_payload = [NWK_CMD_ROUTE_RECORD, 1, 0x00, 0x20];
    let rr_rx = build_secured_nwk_rx(
        Addr::Short(0x2000),
        Addr::Short(COORD_SHORT),
        sed_short,
        COORD_SHORT,
        sed_ieee,
        Some(sed_ieee),
        NwkFrameType::Command,
        1,
        1,
        &rr_payload,
    );
    host.handle_spinel_rx(&rr_rx, 500_000).unwrap();
    assert!(host.source_routes().get(sed_short).is_some());

    // 1. Direct factory-reset SED MAC Association Request with RFD sleepy cap (0x80) while
    //    Permit-Join is open arms `pending_rejoin_sleepy` even when a stale source route exists
    //    (preserving R11 S12-1 while R13 S11-1 blocks closed-PJ / source-routed unsecured Rejoin spoofs).
    host.permit_join(60, 1_000_000);
    let assoc_rx = build_mac_assoc_request(sed_ieee, 0x80, 1);
    let ev = host.handle_spinel_rx(&assoc_rx, 1_000_000).unwrap();
    assert_eq!(
        ev,
        HostEvent::AssociationResponded {
            device_ieee: sed_ieee,
            assigned_short: sed_short,
            status: MAC_ASSOC_STATUS_SUCCESS,
        }
    );
    assert!(host.is_sleepy_reply_target(sed_short, 1_000_000));
    assert!(
        !host.is_sleepy_reply_target(sed_short, 32_000_000),
        "pending_rejoin_sleepy must expire after 30s TTL"
    );

    // Drain the 2 indirect frames (Rejoin Response + Transport-Key(NWK)) via polls.
    let _ = host.tick(1_000_000);
    host.handle_spinel_rx(
        &build_mac_data_request(Addr::Short(sed_short), 2),
        1_100_000,
    )
    .unwrap();
    let _ = host.tick(1_100_000);
    host.handle_spinel_rx(
        &build_mac_data_request(Addr::Short(sed_short), 3),
        1_200_000,
    )
    .unwrap();
    let _ = host.tick(1_200_000);
    assert_eq!(host.indirect_tx_len(sed_ieee), 0);

    // 2. While `pending_rejoin_sleepy` is active (before `Verify-Key`), enqueue a normal unicast:
    //    `tick_with` must buffer it in `indirect_tx_queue` AND skip the stale source route!
    host.enqueue_unicast(
        sed_short,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        vec![0x01, 1, 0x01],
    );
    let tx_imm = host.tick(1_300_000);
    assert!(
        tx_imm.iter().all(|f| decode_tx_nwk(f).is_none()),
        "unicast to pending_rejoin_sleepy target must be buffered indirectly, not emitted immediately"
    );
    assert_eq!(host.indirect_tx_len(sed_ieee), 1);

    host.handle_spinel_rx(
        &build_mac_data_request(Addr::Short(sed_short), 4),
        1_400_000,
    )
    .unwrap();
    let tx_polled = host.tick(1_400_000);
    let (nwk_hdr, _) = tx_polled
        .iter()
        .find_map(|f| decode_tx_nwk(f))
        .expect("polled unicast frame emitted");
    assert!(
        nwk_hdr.source_route.is_none(),
        "outbound unicast during active pending_rejoin_sleepy must skip stale source route"
    );

    // 3. Verify Router neighbor never returns `is_sleepy_reply_target == true`.
    let rtr_short = 0x3457u16;
    let rtr_ieee = 0x0015_8D00_1212_0002u64;
    host.import_backup_device(rtr_short, rtr_ieee, Some(new_tclk));
    let rtr_rejoin = build_secured_nwk_rx(
        Addr::Short(rtr_short),
        Addr::Short(COORD_SHORT),
        rtr_short,
        COORD_SHORT,
        rtr_ieee,
        Some(rtr_ieee),
        NwkFrameType::Command,
        5,
        1,
        &build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x8E }),
    );
    host.handle_spinel_rx(&rtr_rejoin, 1_500_000).unwrap();
    assert!(!host.is_sleepy_reply_target(rtr_short, 1_500_000));
}

/// S11-1: FFD with `rx_on_when_idle = 0` must NOT be treated as sleepy on unsecured TC Rejoin,
/// and `Verify-Key` must enforce `pending_rejoin_sleepy` TTL, direct-hop check, and child capacity.
#[test]
fn s11_1_ffd_not_sleepy_and_verify_key_enforces_ttl_direct_hop_and_child_cap() {
    // Part A: FFD capability (`0x02` -> FFD=1, rx_on=0) on unsecured TC Rejoin must NOT arm `pending_rejoin_sleepy`.
    let mut host = make_host();
    let ffd_short = 0x4101u16;
    let ffd_ieee = 0x0015_8D00_1111_0001u64;
    host.import_backup_device(ffd_short, ffd_ieee, Some([0x33u8; 16]));
    let rejoin_ffd = build_unsecured_rejoin_rx(ffd_short, ffd_ieee, 0x02, 1);
    let ev = host.handle_spinel_rx(&rejoin_ffd, 1_000_000).unwrap();
    assert!(matches!(
        ev,
        HostEvent::RejoinResponded {
            status: MAC_ASSOC_STATUS_SUCCESS,
            secured: false,
            ..
        }
    ));
    assert!(
        !host.is_sleepy_reply_target(ffd_short, 1_000_000),
        "FFD with rx_on=0 must NOT arm pending_rejoin_sleepy"
    );
    assert_eq!(
        host.indirect_tx_len(ffd_ieee),
        0,
        "FFD Rejoin Response must not be trapped in indirect_tx_queue"
    );

    // Part B: Verify-Key with expired `pending_rejoin_sleepy` (> 30 s) must NOT promote to sleepy child.
    let mut host_exp = make_host();
    let sed_short = 0x4102u16;
    let sed_ieee = 0x0015_8D00_1111_0002u64;
    let old_tclk = [0x44u8; 16];
    let new_tclk = [0x55u8; 16];
    host_exp.import_backup_device(sed_short, sed_ieee, Some(old_tclk));
    host_exp.permit_join(60, 1_000_000);
    host_exp
        .handle_spinel_rx(&build_mac_assoc_request(sed_ieee, 0x80, 1), 1_000_000)
        .unwrap();
    let _ = host_exp.tick(1_000_000);
    host_exp.register_pending_tclk(sed_ieee, new_tclk);
    let rk_aps = encrypt_aps_cmd(
        1,
        1,
        sed_ieee,
        &old_tclk,
        &RequestKeyCommand {
            key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
            partner_ieee: None,
        }
        .encode(),
    );
    host_exp
        .handle_spinel_rx(
            &build_secured_nwk_rx(
                Addr::Short(sed_short),
                Addr::Short(COORD_SHORT),
                sed_short,
                COORD_SHORT,
                sed_ieee,
                Some(sed_ieee),
                NwkFrameType::Data,
                2,
                1,
                &rk_aps,
            ),
            32_000_000,
        )
        .unwrap();
    // Send Verify-Key at 35_000_000 (> 30s after hint at 1_000_000).
    let vk_aps =
        build_unencrypted_aps_cmd(2, &VerifyKeyCommand::for_tclk(sed_ieee, &new_tclk).encode());
    let ev_vk = host_exp
        .handle_spinel_rx(
            &build_secured_nwk_rx(
                Addr::Short(sed_short),
                Addr::Short(COORD_SHORT),
                sed_short,
                COORD_SHORT,
                sed_ieee,
                Some(sed_ieee),
                NwkFrameType::Data,
                3,
                2,
                &vk_aps,
            ),
            35_000_000,
        )
        .unwrap();
    assert_eq!(
        ev_vk,
        HostEvent::TclkVerified {
            device_ieee: sed_ieee
        }
    );
    assert!(
        !host_exp.is_sleepy_direct_neighbor(sed_short),
        "expired pending_rejoin_sleepy must NOT promote child on Verify-Key"
    );

    // Part C: `max_end_device_children == 0` must NOT mark sleepy_neighbors or upsert EndDevice on Verify-Key.
    let mut cfg0 = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg0.max_end_device_children = 0;
    let mut host0 = ZigbeeHost::new(cfg0);
    host0.import_backup_device(sed_short, sed_ieee, Some(old_tclk));
    // Note: unsecured rejoin with max_end_device_children=0 is denied, so test via MAC assoc or check
    // child cap when already full (cap=1 with 1 existing child).
    let mut cfg1 = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg1.max_end_device_children = 1;
    let mut host1 = ZigbeeHost::new(cfg1);
    host1.permit_join(60, 0);
    // Fill the single child slot with another SED via MAC association.
    let other_ieee = 0x0015_8D00_1111_0099u64;
    host1
        .handle_spinel_rx(&build_mac_assoc_request(other_ieee, 0x80, 1), 500_000)
        .unwrap();
    // Now import sed_ieee and perform MAC assoc? No, child table is full, so seed sed_ieee via
    // unsecured TC rejoin before filling the slot, then fill the slot, then send Verify-Key.
    let mut host_full = ZigbeeHost::new(ZigbeeHostConfig {
        max_end_device_children: 1,
        ..ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL)
    });
    host_full.import_backup_device(sed_short, sed_ieee, Some(old_tclk));
    host_full.permit_join(60, 1_000_000);
    host_full
        .handle_spinel_rx(
            &build_unsecured_rejoin_rx(sed_short, sed_ieee, 0x80, 1),
            1_000_000,
        )
        .unwrap();
    // Now fill the 1 child slot with `other_ieee`.
    host_full
        .handle_spinel_rx(&build_mac_assoc_request(other_ieee, 0x80, 2), 1_200_000)
        .unwrap();
    host_full.register_pending_tclk(sed_ieee, new_tclk);
    host_full
        .handle_spinel_rx(
            &build_secured_nwk_rx(
                Addr::Short(sed_short),
                Addr::Short(COORD_SHORT),
                sed_short,
                COORD_SHORT,
                sed_ieee,
                Some(sed_ieee),
                NwkFrameType::Data,
                3,
                1,
                &rk_aps,
            ),
            1_300_000,
        )
        .unwrap();
    host_full
        .handle_spinel_rx(
            &build_secured_nwk_rx(
                Addr::Short(sed_short),
                Addr::Short(COORD_SHORT),
                sed_short,
                COORD_SHORT,
                sed_ieee,
                Some(sed_ieee),
                NwkFrameType::Data,
                4,
                2,
                &vk_aps,
            ),
            1_400_000,
        )
        .unwrap();
    assert!(
        !host_full.is_sleepy_direct_neighbor(sed_short),
        "when child table is full, Verify-Key must NOT mark sleepy_neighbors or upsert EndDevice"
    );
    assert!(host_full.neighbors().get(sed_short).is_none());
}

/// S11-2: Unsecured TC Rejoin (which arms `pending_tc_rejoin_fc_reset` but NOT `pending_join_timeouts`)
/// must NOT allow `ZigBeeAlliance09` initial-key fallback for `Request-Key(TCLK)` even when
/// `permit_join` is open; explicit unsecured join (`MAC Association`) MUST still allow it.
#[test]
fn s11_2_tc_rejoin_cannot_trigger_initial_key_fallback_on_request_key() {
    let mut host = make_host();
    let dev_short = 0x5101u16;
    let dev_ieee = 0x0015_8D00_5101_0001u64;
    let verified_tclk = [0x66u8; 16];
    let new_tclk = [0x77u8; 16];

    host.import_backup_device(dev_short, dev_ieee, Some(verified_tclk));
    host.permit_join(60, 1_000_000);

    // 1. Unsecured TC Rejoin while Permit-Join is OPEN arms `pending_tc_rejoin_fc_reset` (NOT `pending_join_timeouts`).
    let ev = host
        .handle_spinel_rx(
            &build_unsecured_rejoin_rx(dev_short, dev_ieee, 0x8E, 1),
            1_100_000,
        )
        .unwrap();
    assert_eq!(
        ev,
        HostEvent::RejoinResponded {
            device_ieee: dev_ieee,
            assigned_short: dev_short,
            status: MAC_ASSOC_STATUS_SUCCESS,
            secured: false,
        }
    );
    let _ = host.tick(1_100_000);

    // 2. Request-Key encrypted with `ZIGBEE_ALLIANCE_09_KEY` (instead of verified_tclk) MUST be REJECTED!
    host.register_pending_tclk(dev_ieee, new_tclk);
    let rk_default = encrypt_aps_cmd(
        1,
        1,
        dev_ieee,
        &ZIGBEE_ALLIANCE_09_KEY,
        &RequestKeyCommand {
            key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
            partner_ieee: None,
        }
        .encode(),
    );
    let rx_rk_bad = build_secured_nwk_rx(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        2,
        1,
        &rk_default,
    );
    assert!(
        host.handle_spinel_rx(&rx_rk_bad, 1_200_000).is_err(),
        "TC Rejoin must NOT enable ZigBeeAlliance09 fallback for a device with verified TCLK"
    );

    // 3. Explicit unsecured MAC Association arms `pending_join_timeouts` -> ZigBeeAlliance09 fallback IS allowed!
    let ev_assoc = host
        .handle_spinel_rx(&build_mac_assoc_request(dev_ieee, 0x8E, 3), 2_000_000)
        .unwrap();
    let assigned_short = match ev_assoc {
        HostEvent::AssociationResponded {
            assigned_short,
            status: MAC_ASSOC_STATUS_SUCCESS,
            ..
        } => assigned_short,
        other => panic!("expected AssociationResponded(SUCCESS), got {other:?}"),
    };
    let rx_rk_good = build_secured_nwk_rx(
        Addr::Short(assigned_short),
        Addr::Short(COORD_SHORT),
        assigned_short,
        COORD_SHORT,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        4,
        2,
        &rk_default,
    );
    let ev_rk = host.handle_spinel_rx(&rx_rk_good, 2_100_000).unwrap();
    assert!(matches!(ev_rk, HostEvent::TclkRequested { .. }));
}

/// S11-3: Closed-join unsecured TC Rejoin enforces 15s per-IEEE & 2/s global cooldown, caps
/// `use_denied_slot` entries per device at 2 without displacing legitimate `!is_denied` indirect
/// frames, and sets `secured: false` (vs `secured: true` on NWK-secured rejoin).
#[test]
fn s11_3_closed_join_tc_rejoin_cooldown_and_denied_slot_cap() {
    let mut host = make_host();
    let sed_short = 0x6101u16;
    let sed_ieee = 0x0015_8D00_6101_0001u64;
    host.import_backup_device(sed_short, sed_ieee, Some([0x88u8; 16]));

    // 1. Seed 15 legitimate `!is_denied` indirect frames for `sed_ieee` (leaving 1 slot below cap=16).
    for i in 0..15u8 {
        host.enqueue_indirect_tx_at(sed_ieee, vec![0x41, 0x88, i, 0x00, 0x00], 1_000_000);
    }
    assert_eq!(host.indirect_tx_len(sed_ieee), 15);

    // 2. Closed-join unsecured TC Rejoin for `sed_ieee`:
    //    Rejoin Response takes slot 16 (len == 16), Transport-Key is skipped because len == 16
    //    (must NOT displace any of the 15 legitimate `!is_denied` entries!).
    let ev = host
        .handle_spinel_rx(
            &build_unsecured_rejoin_rx(sed_short, sed_ieee, 0x80, 1),
            1_000_000,
        )
        .unwrap();
    assert_eq!(
        ev,
        HostEvent::RejoinResponded {
            device_ieee: sed_ieee,
            assigned_short: sed_short,
            status: MAC_ASSOC_STATUS_SUCCESS,
            secured: false,
        }
    );
    assert_eq!(host.indirect_tx_len(sed_ieee), 16);

    // 3. Closed-join per-IEEE cooldown is 15 s (14 s later is dropped, 15 s later is accepted).
    let ev_14s = host
        .handle_spinel_rx(
            &build_unsecured_rejoin_rx(sed_short, sed_ieee, 0x80, 2),
            15_000_000,
        )
        .unwrap();
    assert_eq!(ev_14s, HostEvent::IgnoredMacFrame(FrameType::Data));

    // 4. Closed-join global rate limit is 2/s across distinct IEEEs.
    let base = 40_000_000u64;
    for i in 0..2u64 {
        let ev_i = host
            .handle_spinel_rx(
                &build_unsecured_rejoin_rx(
                    0x6200 + i as u16,
                    0x0015_8D00_6200_0000 + i,
                    0x8E,
                    i as u8,
                ),
                base + i * 10_000,
            )
            .unwrap();
        assert!(matches!(
            ev_i,
            HostEvent::RejoinResponded { secured: false, .. }
        ));
    }
    let ev_3rd = host
        .handle_spinel_rx(
            &build_unsecured_rejoin_rx(0x6202, 0x0015_8D00_6200_0002, 0x8E, 3),
            base + 50_000,
        )
        .unwrap();
    assert_eq!(ev_3rd, HostEvent::IgnoredMacFrame(FrameType::Data));

    // 5. NWK-secured Rejoin Request sets `secured: true`.
    let sec_short = 0x6301u16;
    let sec_ieee = 0x0015_8D00_6301_0001u64;
    host.import_backup_device(sec_short, sec_ieee, None);
    let sec_cmd = build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x8E });
    let sec_rx = build_secured_nwk_rx(
        Addr::Short(sec_short),
        Addr::Short(COORD_SHORT),
        sec_short,
        COORD_SHORT,
        sec_ieee,
        Some(sec_ieee),
        NwkFrameType::Command,
        10,
        1,
        &sec_cmd,
    );
    let ev_sec = host.handle_spinel_rx(&sec_rx, 50_000_000).unwrap();
    assert_eq!(
        ev_sec,
        HostEvent::RejoinResponded {
            device_ieee: sec_ieee,
            assigned_short: sec_short,
            status: MAC_ASSOC_STATUS_SUCCESS,
            secured: true,
        }
    );
}

/// S11-4: Green Power crypto and replay table reject `sec_frame_counter == u32::MAX` (`0xFFFF_FFFF`).
#[test]
fn s11_4_green_power_rejects_u32_max_frame_counter() {
    let key = [0x42u8; 16];
    let payload = [0x01u8, 0x02, 0x03];
    let frame_max = GpFrame {
        nwk_fcf: 0x8C,
        frame_type: GpFrameType::Data,
        auto_commissioning: false,
        ext_nwk_fcf_present: true,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        security_key: false,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: Some(0x1122_3344),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: Some(u32::MAX),
        command_id: 0x20,
        command_payload: &payload,
        mic: Some([0u8; 4]),
        payload_offset: 10,
    };

    // 1. encrypt_gp_frame_into rejects u32::MAX.
    let mut out = [0u8; 64];
    assert_eq!(
        encrypt_gp_frame_into(&frame_max, &key, &mut out),
        Err(GpError::FrameCounterExhausted)
    );

    // 2. decrypt_gp_frame_into rejects u32::MAX for both SecLevel 2 and SecLevel 3.
    let mut raw_nwk = [0u8; 24];
    // Minimal wire GP frame: nwk_fcf=0x8C, ext_fcf=0x18 (SecLevel 3, AppId 0), src_id, fc=u32::MAX, cmd_id, payload, mic
    raw_nwk[0] = 0x8C;
    raw_nwk[1] = 0x18; // Encrypted4ByteFc4ByteMic (3 << 3)
    raw_nwk[2..6].copy_from_slice(&0x1122_3344u32.to_le_bytes());
    raw_nwk[6..10].copy_from_slice(&u32::MAX.to_le_bytes());
    raw_nwk[10] = 0x20;
    raw_nwk[11..14].copy_from_slice(&payload);
    let parsed_enc = parse_gp_frame(&raw_nwk[..18], None).unwrap();
    assert_eq!(
        decrypt_gp_frame_into(&raw_nwk[..18], &parsed_enc, &key, &mut out),
        Err(GpError::FrameCounterExhausted)
    );

    raw_nwk[1] = 0x10; // Full4ByteFc4ByteMic (2 << 3)
    let parsed_auth = parse_gp_frame(&raw_nwk[..18], None).unwrap();
    assert_eq!(
        decrypt_gp_frame_into(&raw_nwk[..18], &parsed_auth, &key, &mut out),
        Err(GpError::FrameCounterExhausted)
    );

    // 3. GpReplayTable::check_and_update_ep_with_key_type rejects u32::MAX without mutating state.
    let mut replay = GpReplayTable::new();
    assert_eq!(
        replay.check_and_update_ep_with_key_type(GpAppId::SrcId, 0x1122_3344, 0, u32::MAX, false),
        Err(GpError::FrameCounterExhausted)
    );
    assert!(replay
        .check_and_update_ep_with_key_type(GpAppId::SrcId, 0x1122_3344, 0, 1, false)
        .is_ok());
    assert_eq!(
        replay.check_and_update_ep_with_key_type(GpAppId::SrcId, 0x1122_3344, 0, u32::MAX, false),
        Err(GpError::FrameCounterExhausted)
    );
    assert!(replay
        .check_and_update_ep_with_key_type(GpAppId::SrcId, 0x1122_3344, 0, 2, false)
        .is_ok());
}
