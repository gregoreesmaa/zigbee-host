//! Targeted regression tests for Round 2 NWK, MAC, Security, Persistence, and W500 Diagnostic
//! blind-audit fixes (S11 #1/#3/#4/#5/#6/#7, B4 #1–#4, B5 #1–#8, B6 #1–#2, B7 #1–#4, B10 #1/#2/#4).

#![forbid(unsafe_code)]

use ieee802154_core::aes_ccm::{Aes128, CcmError};
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    build_transport_key_aps, decrypt_aps_command_payload_with_cipher_into, derive_key_verify_hash,
    ApsDeliveryMode, ApsFrameType, ApsHeader, ApsZclError, TransportKeyCommand,
    UpdateDeviceCommand, UpdateDeviceStatus, VerifyKeyCommand, REQUEST_KEY_TYPE_TC_LINK_KEY,
    ZIGBEE_ALLIANCE_09_KEY,
};
use zigbee_host::nwk::{
    build_leave_cmd, build_link_status_cmd, build_rejoin_request_cmd, build_route_reply_cmd,
    decrypt_nwk_frame, encrypt_nwk_frame, LeaveCmd, LinkStatusEntry, NwkAuxSecHeader,
    NwkDiscoverRoute, NwkError, NwkFrameControl, NwkFrameType, NwkHeader, RejoinRequestCmd,
    RouteReplyCmd, SourceRouteSubframe, ZigbeeKeyType, NWK_BROADCAST_ALL, NWK_BROADCAST_RX_ON_IDLE,
    NWK_CMD_ROUTE_RECORD, NWK_INTERPAN_FCF, NWK_PASSIVE_ACK_TIMEOUT_US,
};
use zigbee_host::persist::{decode_snapshot, encode_snapshot, NvError};
use zigbee_host::{
    build_end_device_timeout_req_cmd, EndDeviceTimeoutReqCmd, HostError, HostEvent, ZigbeeHost,
    ZigbeeHostConfig, MAC_ASSOC_STATUS_SUCCESS, MAC_CMD_ASSOCIATION_REQUEST, MAC_CMD_DATA_REQUEST,
};

const PAN_ID: u16 = 0x1A62;
const CHANNEL: u8 = 15;
const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];
const CUSTOM_TCLK: [u8; 16] = [
    0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0xEE, 0xFF,
];

fn encode_stream_raw_rx(psdu: &[u8]) -> Vec<u8> {
    let mut sp_buf = [0u8; MAX_PSDU_LEN + 32];
    let sp_len = encode_spinel_frame(
        &SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: psdu,
        },
        &mut sp_buf,
    )
    .expect("Spinel encodes");
    sp_buf[..sp_len].to_vec()
}

fn extract_stream_raw_payloads(frames: &[Vec<u8>]) -> Vec<Vec<u8>> {
    frames
        .iter()
        .filter_map(|f| {
            let dec = decode_spinel_frame(f).ok()?;
            (dec.prop == Some(SpinelProp::StreamRaw)).then(|| dec.payload.to_vec())
        })
        .collect()
}

fn wrap_mac_data(mac_src: Addr, mac_dst: Addr, seq: u8, nwk_bytes: &[u8]) -> Vec<u8> {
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
                    Addr::None => AddrMode::None,
                    Addr::Short(_) => AddrMode::Short,
                    Addr::Extended(_) => AddrMode::Extended,
                },
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: match mac_src {
                    Addr::None => AddrMode::None,
                    Addr::Short(_) => AddrMode::Short,
                    Addr::Extended(_) => AddrMode::Extended,
                },
            },
            seq_num: Some(seq),
            dst_pan_id: Some(PAN_ID),
            dst_addr: mac_dst,
            src_pan_id: None,
            src_addr: mac_src,
            aux_security: None,
            header_ies: &[],
            payload: nwk_bytes,
        },
        &mut psdu,
    )
    .expect("MAC data encodes");
    encode_stream_raw_rx(&psdu[..psdu_len])
}

#[allow(clippy::too_many_arguments)]
fn build_secured_nwk_rx_with_key_seq(
    mac_src: Addr,
    nwk_src: u16,
    nwk_dst: u16,
    aux_ieee: u64,
    nwk_src_ieee: Option<u64>,
    frame_type: NwkFrameType,
    frame_counter: u32,
    key_seq_num: u8,
    seq_num: u8,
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
        radius: 5,
        seq_num,
        dst_ieee: None,
        src_ieee: nwk_src_ieee,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(frame_counter, aux_ieee, key_seq_num);
    let nwk_bytes = encrypt_nwk_frame(&hdr, &aux, payload, &NWK_KEY).expect("NWK encrypts");
    wrap_mac_data(mac_src, Addr::Short(COORD_SHORT), seq_num, &nwk_bytes)
}

fn build_unsecured_rejoin_rx(
    mac_src: u16,
    nwk_src: u16,
    src_ieee: u64,
    capability: u8,
    seq: u8,
) -> Vec<u8> {
    let mut fcf = NwkFrameControl::command_secured();
    fcf.security = false;
    fcf.discover_route = NwkDiscoverRoute::Suppress;
    fcf.src_ieee = true;
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: COORD_SHORT,
        src_addr: nwk_src,
        radius: 1,
        seq_num: seq,
        dst_ieee: None,
        src_ieee: Some(src_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let cmd = build_rejoin_request_cmd(&RejoinRequestCmd { capability });
    let mut nwk = hdr.encode();
    nwk.extend_from_slice(&cmd);
    wrap_mac_data(Addr::Short(mac_src), Addr::Short(COORD_SHORT), seq, &nwk)
}

fn build_mac_cmd(src_addr: Addr, seq: u8, payload: &[u8]) -> Vec<u8> {
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let is_assoc = payload.first() == Some(&MAC_CMD_ASSOCIATION_REQUEST);
    let psdu_len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::MacCommand,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: !is_assoc,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: match src_addr {
                    Addr::None => AddrMode::None,
                    Addr::Short(_) => AddrMode::Short,
                    Addr::Extended(_) => AddrMode::Extended,
                },
            },
            seq_num: Some(seq),
            dst_pan_id: Some(PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: is_assoc.then_some(0xFFFF),
            src_addr,
            aux_security: None,
            header_ies: &[],
            payload,
        },
        &mut psdu,
    )
    .expect("MAC cmd encodes");
    encode_stream_raw_rx(&psdu[..psdu_len])
}

fn zcl_report_aps(aps_cnt: u8) -> Vec<u8> {
    let mut buf = ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: false,
        ack_request: false,
        extended_header: false,
        dst_endpoint: Some(1),
        group_id: None,
        cluster_id: Some(0x0006),
        profile_id: Some(0x0104),
        src_endpoint: Some(1),
        aps_counter: aps_cnt,
        ext_hdr: None,
    }
    .encode();
    buf.extend_from_slice(&[0x18, aps_cnt, 0x0A]);
    buf
}

/// S11 #1 [CRITICAL]: With `permit_join` CLOSED, an unauthenticated cleartext `Rejoin Request`
/// MUST NOT arm `pending_tc_rejoin_fc_reset` or allow replaying old NWK frame counters!
#[test]
fn s11_1_closed_permit_join_unsecured_rejoin_cannot_bypass_nwk_replay() {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.max_end_device_children = 4;
    let mut host = ZigbeeHost::new(cfg);

    let victim_short = 0x2301u16;
    let victim_ieee = 0x0015_8D00_BB01_0001u64;
    host.import_backup_device(victim_short, victim_ieee, Some(CUSTOM_TCLK));

    // Establish incoming_nwk_fc = 500.
    let rx500 = build_secured_nwk_rx_with_key_seq(
        Addr::Short(victim_short),
        victim_short,
        COORD_SHORT,
        victim_ieee,
        Some(victim_ieee),
        NwkFrameType::Data,
        500,
        0,
        1,
        &zcl_report_aps(1),
    );
    host.handle_spinel_rx(&rx500, 1_000_000).unwrap();

    // Permit-Join is CLOSED. Zero-key attacker sends unauthenticated cleartext Rejoin Request.
    let spoofed_rejoin =
        build_unsecured_rejoin_rx(victim_short, victim_short, victim_ieee, 0x80, 2);
    host.handle_spinel_rx(&spoofed_rejoin, 2_000_000).unwrap();
    let _ = host.tick(2_000_000);

    // Replaying an old NWK frame (FC = 1 or FC = 500) MUST still be rejected as ReplayDetected!
    let replay_fc1 = build_secured_nwk_rx_with_key_seq(
        Addr::Short(victim_short),
        victim_short,
        COORD_SHORT,
        victim_ieee,
        Some(victim_ieee),
        NwkFrameType::Data,
        1,
        0,
        3,
        &zcl_report_aps(2),
    );
    assert_eq!(
        host.handle_spinel_rx(&replay_fc1, 2_500_000),
        Err(HostError::Nwk(NwkError::ReplayDetected))
    );
    assert_eq!(
        host.handle_spinel_rx(&rx500, 2_600_000),
        Err(HostError::Nwk(NwkError::ReplayDetected))
    );
}

/// S11 #3 + B5 #5: Passive-ACK echo cancellation requires non-coordinator MAC src,
/// non-coordinator authenticated source IEEE, and matching active `network_key_seq_num`.
#[test]
fn s11_3_b5_5_passive_ack_rejects_self_echo_and_wrong_key_seq() {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.passive_ack_retries = 2;
    let mut host = ZigbeeHost::new(cfg);
    host.import_backup_device(0x2222, 0x0015_8D00_BB02_2222, None);
    let ls_rx = build_secured_nwk_rx_with_key_seq(
        Addr::Short(0x2222),
        0x2222,
        0xFFFC,
        0x0015_8D00_BB02_2222,
        Some(0x0015_8D00_BB02_2222),
        NwkFrameType::Command,
        0,
        0,
        1,
        &[0x08, 0x61, 0x00, 0x00, 0x11],
    );
    host.handle_spinel_rx(&ls_rx, 100_000).unwrap();

    assert!(host.enqueue_aps_broadcast(NWK_BROADCAST_RX_ON_IDLE, 10, vec![0x00, 0x01, 0x02]));
    let tx = host.tick(1_000_000);
    let raw = extract_stream_raw_payloads(&tx);
    assert_eq!(raw.len(), 1);
    let dec = decrypt_nwk_frame(
        parse_frame(&raw[0]).unwrap().payload,
        &NWK_KEY,
        Some(COORD_IEEE),
    )
    .unwrap();

    let router_short = 0x2222u16;
    let router_ieee = 0x0015_8D00_BB02_2222u64;

    // 1. Echo with MAC src == coordinator ext_addr -> ignored, does NOT cancel.
    let self_ext_echo = build_secured_nwk_rx_with_key_seq(
        Addr::Extended(COORD_IEEE),
        COORD_SHORT,
        NWK_BROADCAST_RX_ON_IDLE,
        router_ieee,
        None,
        NwkFrameType::Data,
        1,
        0,
        dec.header.seq_num,
        &dec.payload,
    );
    host.handle_spinel_rx(&self_ext_echo, 1_050_000).unwrap();

    // 2. Echo with MAC src == router_short, but aux.source_ieee == COORD_IEEE -> does NOT cancel.
    let self_aux_echo = build_secured_nwk_rx_with_key_seq(
        Addr::Short(router_short),
        COORD_SHORT,
        NWK_BROADCAST_RX_ON_IDLE,
        COORD_IEEE,
        None,
        NwkFrameType::Data,
        2,
        0,
        dec.header.seq_num,
        &dec.payload,
    );
    host.handle_spinel_rx(&self_aux_echo, 1_100_000).unwrap();

    // 3. Echo with wrong key_seq_num (1 != active 0) -> does NOT cancel.
    let wrong_seq_echo = build_secured_nwk_rx_with_key_seq(
        Addr::Short(router_short),
        COORD_SHORT,
        NWK_BROADCAST_RX_ON_IDLE,
        router_ieee,
        None,
        NwkFrameType::Data,
        3,
        1,
        dec.header.seq_num,
        &dec.payload,
    );
    host.handle_spinel_rx(&wrong_seq_echo, 1_150_000).unwrap();

    // Retry MUST still fire!
    let retry1 = host.tick(1_000_000 + NWK_PASSIVE_ACK_TIMEOUT_US);
    assert_eq!(extract_stream_raw_payloads(&retry1).len(), 1);

    // 4. Valid router rebroadcast (non-coord MAC src, non-coord IEEE, key_seq_num == 0) DOES cancel.
    let valid_echo = build_secured_nwk_rx_with_key_seq(
        Addr::Short(router_short),
        COORD_SHORT,
        NWK_BROADCAST_RX_ON_IDLE,
        router_ieee,
        None,
        NwkFrameType::Data,
        4,
        0,
        dec.header.seq_num,
        &dec.payload,
    );
    host.handle_spinel_rx(&valid_echo, 1_000_000 + NWK_PASSIVE_ACK_TIMEOUT_US + 50_000)
        .unwrap();
    let after_cancel = host.tick(1_000_000 + 2 * NWK_PASSIVE_ACK_TIMEOUT_US + 100_000);
    assert!(extract_stream_raw_payloads(&after_cancel).is_empty());
}

/// S11 #4 + B10 #1/#2/#4: Exports are sorted ascending by IEEE, `restore_snapshot()` clears
/// `prev_network_key`, `pending_tclk_keys`, and `tclk_cipher_cache`, and `decode_snapshot()`
/// rejects `TAG_DEVICE_ENTRY` with `len == base_len + 1`.
#[test]
fn s11_4_b10_snapshot_sorted_restore_clears_caches_and_rejects_truncated_meta() {
    let cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    let mut host = ZigbeeHost::new(cfg);

    let ieees = [
        0x0015_8D00_FFFF_0003u64,
        0x0015_8D00_0000_0001u64,
        0x0015_8D00_5555_0002u64,
    ];
    for (idx, &ieee) in ieees.iter().enumerate() {
        host.import_backup_device(0x2100 + idx as u16, ieee, Some(CUSTOM_TCLK));
        host.restore_incoming_frame_counters(&[(ieee, 10 + idx as u32)]);
        host.restore_incoming_aps_frame_counters(&[(ieee, 20 + idx as u32)]);
    }

    let nwk_fcs = host.export_incoming_frame_counters();
    assert!(nwk_fcs.windows(2).all(|w| w[0].0 < w[1].0));
    let aps_fcs = host.export_incoming_aps_frame_counters();
    assert!(aps_fcs.windows(2).all(|w| w[0].0 < w[1].0));
    let snap = host.export_snapshot();
    assert!(snap
        .devices
        .windows(2)
        .all(|w| w[0].ieee_addr < w[1].ieee_addr));

    // Stage a pending TCLK and rotate network key, then restore snapshot.
    let pending_ieee = 0x0015_8D00_CAFE_0009u64;
    let pending_key = [0x77u8; 16];
    host.register_pending_tclk(pending_ieee, pending_key);
    let new_key = [0x99u8; 16];
    host.rotate_network_key(new_key, 1).unwrap();

    host.restore_snapshot(&snap);

    // Pending TCLK must have been cleared by restore_snapshot().
    let verify_cmd = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: pending_ieee,
        initiator_hash: derive_key_verify_hash(&pending_key),
    };
    let (verified, _) = host.handle_tclk_verify_key(0x2199, &verify_cmd).unwrap();
    assert!(!verified, "restore_snapshot must clear pending_tclk_keys");

    // B10 #4: decode_snapshot rejects TAG_DEVICE_ENTRY (0x10) with len == base_len + 1 (20 or 36).
    for (has_key, bad_len) in [(0u8, 20usize), (1u8, 36usize)] {
        let mut raw = encode_snapshot(&snap);
        raw.push(0x10);
        raw.extend_from_slice(&(bad_len as u16).to_le_bytes());
        let mut val = vec![0u8; bad_len];
        val[18] = has_key;
        raw.extend_from_slice(&val);
        let new_payload_len = (raw.len() - 10) as u32;
        raw[6..10].copy_from_slice(&new_payload_len.to_le_bytes());
        assert_eq!(decode_snapshot(&raw), Err(NvError::BackendError));
    }
}

/// S11 #6 + S11 #7: `rotate_network_key` rejects all-zero, active, and previous keys;
/// `decrypt_aps_command_payload_with_cipher_into` enforces `expected_key_type`.
#[test]
fn s11_6_s11_7_rotate_key_validation_and_aps_expected_key_type() {
    let cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    let mut host = ZigbeeHost::new(cfg);

    // S11 #6: Reject zero key and active key.
    assert_eq!(
        host.rotate_network_key([0u8; 16], 1),
        Err(HostError::Nwk(NwkError::Crypto(CcmError::AuthFailed)))
    );
    assert_eq!(
        host.rotate_network_key(NWK_KEY, 1),
        Err(HostError::Nwk(NwkError::Crypto(CcmError::AuthFailed)))
    );

    // Rotate NWK_KEY -> key2 (seq 1), then rotating back to NWK_KEY (prev_network_key) must fail!
    let key2 = [0x42u8; 16];
    host.rotate_network_key(key2, 1).unwrap();
    assert_eq!(
        host.rotate_network_key(NWK_KEY, 2),
        Err(HostError::Nwk(NwkError::Crypto(CcmError::AuthFailed)))
    );

    // S11 #7: APS frame encrypted with KeyTransportKey must be rejected when DataKey is expected.
    let tk_cmd = TransportKeyCommand {
        network_key: NWK_KEY,
        key_seq_num: 0,
        dst_ieee: 0x0015_8D00_1111_2222,
        src_ieee: COORD_IEEE,
    };
    let tk_aps = build_transport_key_aps(&tk_cmd, 1, 1, &ZIGBEE_ALLIANCE_09_KEY).unwrap();
    let (_, hdr_len) = ApsHeader::parse(&tk_aps).unwrap();
    let data_cipher = Aes128::new(&ZIGBEE_ALLIANCE_09_KEY);
    let mut out = [0u8; MAX_PSDU_LEN];
    assert_eq!(
        decrypt_aps_command_payload_with_cipher_into(
            &tk_aps,
            hdr_len,
            &data_cipher,
            ZigbeeKeyType::DataKey,
            Some(COORD_IEEE),
            &mut out,
        ),
        Err(ApsZclError::Nwk(NwkError::InvalidKeyType(
            ZigbeeKeyType::KeyTransportKey as u8
        )))
    );
}

/// B4 #1 + B4 #2 + B4 #3: Route Reply reverses Dest->Coord source route and does not clobber
/// existing multi-hop routes; Route Record updates intermediary relays; LQI matches Table 3-76.
#[test]
fn b4_1_2_3_route_reply_reverse_no_clobber_intermediaries_and_lqi_table() {
    let cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    let mut host = ZigbeeHost::new(cfg);
    host.import_backup_device(0x3001, 0x0015_8D00_3001_0001, None);
    host.import_backup_device(0x3002, 0x0015_8D00_3002_0002, None);
    host.import_backup_device(0x3003, 0x0015_8D00_3003_0003, None);
    host.import_backup_device(0x4001, 0x0015_8D00_4001_0001, None);
    host.import_backup_device(0x4002, 0x0015_8D00_4002_0002, None);
    host.import_backup_device(0x4003, 0x0015_8D00_4003_0003, None);

    // B4 #2: Route Record [0x3002, 0x3001] from 0x3003 seeds intermediary 0x3002 -> [0x3001]
    // and clears stale route for 0x3001.
    host.seed_source_route(0x3001, &[0x3999], 500);
    let rr = [NWK_CMD_ROUTE_RECORD, 2, 0x02, 0x30, 0x01, 0x30];
    let rr_rx = build_secured_nwk_rx_with_key_seq(
        Addr::Short(0x3001),
        0x3003,
        COORD_SHORT,
        0x0015_8D00_3001_0001,
        Some(0x0015_8D00_3003_0003),
        NwkFrameType::Command,
        1,
        0,
        1,
        &rr,
    );
    host.handle_spinel_rx(&rr_rx, 1_000).unwrap();
    assert_eq!(
        host.source_routes().get_relays(0x3003),
        Some(&[0x3002, 0x3001][..])
    );
    assert_eq!(host.source_routes().get_relays(0x3002), Some(&[0x3001][..]));
    assert_eq!(host.source_routes().get_relays(0x3001), None);

    // B4 #1a: Route Reply with source_route = [0x4001, 0x4002] (Dest->Coord) reverses to [0x4002, 0x4001].
    let rrep = build_route_reply_cmd(&RouteReplyCmd {
        options: 0,
        route_req_id: 7,
        originator_addr: COORD_SHORT,
        responder_addr: 0x4003,
        path_cost: 2,
        originator_ieee: None,
        responder_ieee: None,
    });
    let mut fcf = NwkFrameControl::command_secured();
    fcf.source_route = true;
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: COORD_SHORT,
        src_addr: 0x4003,
        radius: 5,
        seq_num: 2,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: Some(SourceRouteSubframe {
            relay_index: 0,
            relays: vec![0x4001, 0x4002],
        }),
    };
    let aux = NwkAuxSecHeader::network_key(1, 0x0015_8D00_4001_0001, 0);
    let nwk_bytes = encrypt_nwk_frame(&hdr, &aux, &rrep, &NWK_KEY).unwrap();
    let rrep_rx = wrap_mac_data(Addr::Short(0x4001), Addr::Short(COORD_SHORT), 2, &nwk_bytes);
    host.handle_spinel_rx(&rrep_rx, 2_000).unwrap();
    assert_eq!(
        host.source_routes().get_relays(0x4003),
        Some(&[0x4002, 0x4001][..])
    );

    // B4 #1b: Route Reply with source_route = None MUST NOT clobber existing multi-hop route!
    let rrep_no_sr = build_secured_nwk_rx_with_key_seq(
        Addr::Short(0x4001),
        0x4003,
        COORD_SHORT,
        0x0015_8D00_4001_0001,
        None,
        NwkFrameType::Command,
        2,
        0,
        3,
        &rrep,
    );
    host.handle_spinel_rx(&rrep_no_sr, 3_000).unwrap();
    assert_eq!(
        host.source_routes().get_relays(0x4003),
        Some(&[0x4002, 0x4001][..]),
        "source_route=None Route Reply must not clobber existing multi-hop route"
    );

    // B4 #3: Exact 05-3474-23 Table 3-76 LQI -> link cost boundaries.
    let cases = [
        (193u8, 1u8),
        (192, 2),
        (129, 2),
        (128, 3),
        (97, 3),
        (96, 4),
        (65, 4),
        (64, 5),
        (33, 5),
        (32, 6),
        (17, 6),
        (16, 7),
        (0, 7),
    ];
    let ls_cmd = build_link_status_cmd(
        &[LinkStatusEntry {
            neighbor_addr: COORD_SHORT,
            incoming_cost: 1,
            outgoing_cost: 1,
        }],
        true,
        true,
    );
    for (idx, &(lqi, expected_cost)) in cases.iter().enumerate() {
        let r_short = 0x5100 + idx as u16;
        let r_ieee = 0x0015_8D00_5100_0000 + idx as u64;
        host.import_backup_device(r_short, r_ieee, None);
        let ls_sp = build_secured_nwk_rx_with_key_seq(
            Addr::Short(r_short),
            r_short,
            NWK_BROADCAST_RX_ON_IDLE,
            r_ieee,
            None,
            NwkFrameType::Command,
            1,
            0,
            (10 + idx) as u8,
            &ls_cmd,
        );
        let psdu = decode_spinel_frame(&ls_sp).unwrap().payload;
        host.handle_mac_psdu_rx_with_meta(psdu, Some(lqi), 10_000 + idx as u64 * 100)
            .unwrap();
        assert_eq!(
            host.neighbors().get(r_short).unwrap().incoming_cost,
            expected_cost,
            "LQI {lqi} should map to Table 3-76 cost {expected_cost}"
        );
    }
}

/// B5 #1/#2/#3/#4/#6: Lost-child eviction, install-code SED poll alias, broadcast `src_ieee` +
/// `0xFFFF` PAN ID Network Update, `NWK Leave(rejoin=1)` cleanup, and non-coord Route Reply drop.
#[test]
fn b5_lost_child_ic_sed_poll_alias_bcast_src_ieee_leave_rejoin_and_rrep_drop() {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.max_end_device_children = 4;
    let mut host = ZigbeeHost::new(cfg);

    // B5 #1: Direct EndDevice child sends frame via router -> evicted + fallback route seeded!
    let child_short = 0x2101u16;
    let child_ieee = 0x0015_8D00_C101_0001u64;
    let router_short = 0x2099u16;
    let router_ieee = 0x0015_8D00_C099_0099u64;
    host.import_backup_device(router_short, router_ieee, None);
    host.import_backup_device(child_short, child_ieee, None);
    assert!(host.mark_backup_end_device(child_short, false));
    assert!(host.neighbors().get(child_short).is_some());

    let routed_rx = build_secured_nwk_rx_with_key_seq(
        Addr::Short(router_short),
        child_short,
        COORD_SHORT,
        router_ieee,
        Some(child_ieee),
        NwkFrameType::Data,
        1,
        0,
        1,
        &zcl_report_aps(1),
    );
    host.handle_spinel_rx(&routed_rx, 1_000_000).unwrap();
    assert!(
        host.neighbors().get(child_short).is_none(),
        "B5 #1: stale direct EndDevice neighbor must be evicted on routed frame"
    );
    assert_eq!(
        host.source_routes().get_relays(child_short),
        Some(&[router_short][..]),
        "B5 #1: fallback source route &[mac_src] must be seeded immediately"
    );

    // B5 #2: Install-code SED not in short_to_ieee gets rejoin_poll_alias on unsecured TC Rejoin.
    let ic_sed_ieee = 0x0015_8D00_1C00_0005u64;
    let ic_sed_short = 0x2205u16;
    host.register_install_code_key(ic_sed_ieee, CUSTOM_TCLK);
    let ic_rejoin = build_unsecured_rejoin_rx(ic_sed_short, ic_sed_short, ic_sed_ieee, 0x80, 2);
    assert_eq!(
        host.handle_spinel_rx(&ic_rejoin, 2_000_000).unwrap(),
        HostEvent::RejoinResponded {
            device_ieee: ic_sed_ieee,
            assigned_short: ic_sed_short,
            status: MAC_ASSOC_STATUS_SUCCESS,
            secured: false,
        }
    );
    let _ = host.tick(2_000_000);
    // Poll with short address ic_sed_short (no short_to_ieee entry!) -> must dequeue Rejoin Response!
    let poll = build_mac_cmd(Addr::Short(ic_sed_short), 3, &[MAC_CMD_DATA_REQUEST]);
    assert_eq!(
        host.handle_spinel_rx(&poll, 2_100_000).unwrap(),
        HostEvent::IndirectPoll {
            device_ieee: ic_sed_ieee,
            frame_sent: true,
        }
    );
    // Second poll dequeues Transport-Key.
    assert_eq!(
        host.handle_spinel_rx(&poll, 2_200_000).unwrap(),
        HostEvent::IndirectPoll {
            device_ieee: ic_sed_ieee,
            frame_sent: true,
        }
    );
    let _ = host.tick(2_200_000);

    // B5 #3: PAN ID Network Update targets 0xFFFF and sets src_ieee; Link Status sets src_ieee.
    let pan_upd = host
        .build_network_update_pan_id_spinel(0x3B74, 3_000_000)
        .unwrap();
    let pan_dec = decrypt_nwk_frame(
        parse_frame(decode_spinel_frame(&pan_upd).unwrap().payload)
            .unwrap()
            .payload,
        &NWK_KEY,
        Some(COORD_IEEE),
    )
    .unwrap();
    assert_eq!(pan_dec.header.dst_addr, NWK_BROADCAST_ALL);
    assert_eq!(pan_dec.header.src_ieee, Some(COORD_IEEE));

    assert!(host.enqueue_link_status());
    let ls_tx = extract_stream_raw_payloads(&host.tick(4_000_000));
    assert_eq!(ls_tx.len(), 1);
    let ls_dec = decrypt_nwk_frame(
        parse_frame(&ls_tx[0]).unwrap().payload,
        &NWK_KEY,
        Some(COORD_IEEE),
    )
    .unwrap();
    assert_eq!(ls_dec.header.src_ieee, Some(COORD_IEEE));

    // B5 #4: NWK Leave(rejoin=1) clears stale neighbor/child state while keeping short_to_ieee.
    let leave_short = 0x2302u16;
    let leave_ieee = 0x0015_8D00_C302_0002u64;
    host.import_backup_device(leave_short, leave_ieee, Some(CUSTOM_TCLK));
    assert!(host.mark_backup_end_device(leave_short, false));
    let leave_cmd = build_leave_cmd(&LeaveCmd {
        remove_children: false,
        request: false,
        rejoin: true,
    });
    let leave_rx = build_secured_nwk_rx_with_key_seq(
        Addr::Short(leave_short),
        leave_short,
        COORD_SHORT,
        leave_ieee,
        Some(leave_ieee),
        NwkFrameType::Command,
        1,
        0,
        4,
        &leave_cmd,
    );
    assert_eq!(
        host.handle_spinel_rx(&leave_rx, 5_000_000).unwrap(),
        HostEvent::DeviceLeft {
            short_addr: leave_short,
            ieee: leave_ieee,
            rejoin: true,
        }
    );
    assert!(host.neighbors().get(leave_short).is_none());
    assert!(!host.is_sleepy_direct_neighbor(leave_short));
    assert_eq!(host.short_to_ieee(leave_short), Some(leave_ieee));

    // B5 #6: Non-coordinator unicast Route Reply is silently discarded (no forwarding/Network Status).
    let rrep = build_route_reply_cmd(&RouteReplyCmd {
        options: 0,
        route_req_id: 5,
        originator_addr: 0x2999,
        responder_addr: 0x2888,
        path_cost: 1,
        originator_ieee: None,
        responder_ieee: None,
    });
    let non_coord_rrep = build_secured_nwk_rx_with_key_seq(
        Addr::Short(router_short),
        0x2888,
        0x2999,
        router_ieee,
        None,
        NwkFrameType::Command,
        2,
        0,
        5,
        &rrep,
    );
    assert_eq!(
        host.handle_spinel_rx(&non_coord_rrep, 6_000_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
    assert!(extract_stream_raw_payloads(&host.tick(6_000_000)).is_empty());
}

/// B6 #1 + B6 #2: `!is_ffd` MAC re-association clears stale `end_device_timeouts`;
/// FFD re-association clears `aged_out_children` and stale `EndDevice` neighbor.
#[test]
fn b6_mac_reassociation_clears_timeout_and_ffd_clears_aged_out_and_ed_neighbor() {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.max_end_device_children = 4;
    let mut host = ZigbeeHost::new(cfg);

    let dev_ieee = 0x0015_8D00_B600_0001u64;
    host.permit_join(120, 1_000_000);
    let assoc_sed = build_mac_cmd(
        Addr::Extended(dev_ieee),
        1,
        &[MAC_CMD_ASSOCIATION_REQUEST, 0x80],
    );
    let short = match host.handle_spinel_rx(&assoc_sed, 1_000_000).unwrap() {
        HostEvent::AssociationResponded { assigned_short, .. } => assigned_short,
        other => panic!("unexpected {other:?}"),
    };
    let _ = host.tick(1_000_000);

    // Negotiate End Device Timeout index 4.
    let ed_req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 4,
        end_device_config: 0,
    });
    let ed_rx = build_secured_nwk_rx_with_key_seq(
        Addr::Short(short),
        short,
        COORD_SHORT,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Command,
        1,
        0,
        2,
        &ed_req,
    );
    host.handle_spinel_rx(&ed_rx, 1_200_000).unwrap();
    assert_eq!(host.end_device_timeout(short), Some(4));

    // B6 #1: Re-associate as !is_ffd -> stale end_device_timeouts cleared.
    let assoc_sed2 = build_mac_cmd(
        Addr::Extended(dev_ieee),
        3,
        &[MAC_CMD_ASSOCIATION_REQUEST, 0x80],
    );
    host.handle_spinel_rx(&assoc_sed2, 2_000_000).unwrap();
    assert_eq!(
        host.end_device_timeout(short),
        None,
        "B6 #1: !is_ffd re-association must clear stale end_device_timeouts"
    );
    assert!(host.neighbors().get(short).is_some());

    // B6 #2: Re-associate as FFD (capability 0x8E) -> stale EndDevice neighbor removed.
    let assoc_ffd = build_mac_cmd(
        Addr::Extended(dev_ieee),
        4,
        &[MAC_CMD_ASSOCIATION_REQUEST, 0x8E],
    );
    host.handle_spinel_rx(&assoc_ffd, 3_000_000).unwrap();
    assert!(
        host.neighbors().get(short).is_none(),
        "B6 #2: FFD re-association must evict stale EndDevice neighbor"
    );
}

/// B7 #1/#2/#3/#4: Invalid `upd.device_short` rejected early, Inter-PAN short broadcast uses
/// `MAC_BROADCAST_ADDR`, TCLK promotion marks `rx_fc_dirty`, and secured/ext Inter-PAN RX rejected.
#[test]
fn b7_update_device_guard_interpan_bcast_sec_reject_and_tclk_dirty() {
    let cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    let mut host = ZigbeeHost::new(cfg);
    host.permit_join(60, 1_000_000);

    // B7 #1: device_short == 0x0000 or >= 0xFFF8 rejected early without sending Transport-Key.
    let dev_ieee = 0x0015_8D00_B700_0001u64;
    for bad_short in [0x0000u16, 0xFFF8, 0xFFFF] {
        let upd = UpdateDeviceCommand {
            device_ieee: dev_ieee,
            device_short: bad_short,
            status: UpdateDeviceStatus::StandardUnsecuredJoin,
        };
        let ev = host.handle_update_device(0x2001, upd, 1_100_000).unwrap();
        assert_eq!(ev, HostEvent::IgnoredMacFrame(FrameType::Data));
        assert!(extract_stream_raw_payloads(&host.tick(1_100_000)).is_empty());
    }

    // B7 #2: Short-mode Inter-PAN broadcast (0xFFFD) uses MAC_BROADCAST_ADDR (0xFFFF).
    let mut out = [0u8; MAX_PSDU_LEN + 8];
    let mut dst = [0u8; 8];
    dst[0..2].copy_from_slice(&0xFFFDu16.to_le_bytes());
    let len = host
        .build_interpan_spinel_into(
            0xFFFF,
            0x02,
            dst,
            0x1000,
            0xC05E,
            &[0x11, 0x01, 0x00],
            &mut out,
        )
        .unwrap();
    let mac = parse_frame(decode_spinel_frame(&out[..len]).unwrap().payload).unwrap();
    assert_eq!(mac.prefix.dst_addr, Addr::Short(0xFFFF));
    assert!(!mac.prefix.fcf.ack_request);

    // B7 #3: handle_tclk_verify_key promotion sets rx_fc_dirty.
    let _ = host.take_rx_fc_dirty();
    host.register_pending_tclk(dev_ieee, CUSTOM_TCLK);
    let verify = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: dev_ieee,
        initiator_hash: derive_key_verify_hash(&CUSTOM_TCLK),
    };
    let (verified, _) = host.handle_tclk_verify_key(0x2701, &verify).unwrap();
    assert!(verified);
    assert!(
        host.take_rx_fc_dirty(),
        "B7 #3: TCLK promotion must mark rx_fc_dirty = true"
    );

    // B7 #4: Inter-PAN RX with APS security or extended_header must be rejected.
    for (aps_sec, aps_ext) in [(true, false), (false, true)] {
        let mut aps_hdr = ApsHeader::interpan(ApsDeliveryMode::Broadcast, None, 0x1000, 0xC05E);
        aps_hdr.security = aps_sec;
        aps_hdr.extended_header = aps_ext;
        let mut mac_payload = Vec::new();
        mac_payload.extend_from_slice(&NWK_INTERPAN_FCF);
        mac_payload.extend_from_slice(&aps_hdr.encode());
        mac_payload.extend_from_slice(&[0x11, 0x01, 0x00]);
        let rx = wrap_mac_data(
            Addr::Extended(0x0015_8D00_9999_0001),
            Addr::Short(0xFFFF),
            9,
            &mac_payload,
        );
        assert_eq!(
            host.handle_spinel_rx(&rx, 2_000_000).unwrap(),
            HostEvent::IgnoredMacFrame(FrameType::Data)
        );
    }
}

/// Live W500 Diagnostic: `DIAG_CONFIRM_KEY_ACK = 10` is recorded in `tclk_diag` when `ApsAck`
/// arrives matching the last `Confirm-Key(SUCCESS)` `(src_short, aps_counter)`.
#[test]
fn w500_diag_records_confirm_key_ack_event() {
    let cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    let mut host = ZigbeeHost::new(cfg);

    let w500_short = 0x3A01u16;
    let w500_ieee = 0x54EF_4410_003A_0001u64;
    host.import_backup_device(w500_short, w500_ieee, None);
    host.register_pending_tclk(w500_ieee, CUSTOM_TCLK);

    let verify = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: w500_ieee,
        initiator_hash: derive_key_verify_hash(&CUSTOM_TCLK),
    };
    let (verified, confirm_spinel) = host.handle_tclk_verify_key(w500_short, &verify).unwrap();
    assert!(verified);

    // Extract the Confirm-Key APS counter from the outbound frame.
    let confirm_mac = parse_frame(decode_spinel_frame(&confirm_spinel).unwrap().payload).unwrap();
    let confirm_dec = decrypt_nwk_frame(confirm_mac.payload, &NWK_KEY, Some(COORD_IEEE)).unwrap();
    let (confirm_aps, _) = ApsHeader::parse(&confirm_dec.payload).unwrap();
    let confirm_cnt = confirm_aps.aps_counter;

    // Simulate W500 sending an APS Command ACK (ack_format = true) for Confirm-Key.
    let ack_aps = ApsHeader {
        frame_type: ApsFrameType::Ack,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: true,
        security: false,
        ack_request: false,
        extended_header: false,
        dst_endpoint: None,
        group_id: None,
        cluster_id: None,
        profile_id: None,
        src_endpoint: None,
        aps_counter: confirm_cnt,
        ext_hdr: None,
    }
    .encode();
    let ack_rx = build_secured_nwk_rx_with_key_seq(
        Addr::Short(w500_short),
        w500_short,
        COORD_SHORT,
        w500_ieee,
        Some(w500_ieee),
        NwkFrameType::Data,
        1,
        0,
        1,
        &ack_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&ack_rx, 5_000_000).unwrap(),
        HostEvent::ApsAck {
            src_addr: w500_short,
            aps_counter: confirm_cnt,
            matched_in_flight: false,
        }
    );

    let mut diag_buf = [0u8; 256];
    let diag_len = host.encode_tclk_diag(&mut diag_buf);
    assert!(diag_len >= 12);
    let count = usize::from(diag_buf[2]);
    assert_eq!(count, 1);
    let kind = diag_buf[4];
    let detail = diag_buf[5];
    let short = u16::from_le_bytes([diag_buf[6], diag_buf[7]]);
    let extra = u16::from_le_bytes([diag_buf[8], diag_buf[9]]);
    assert_eq!(kind, 10, "DIAG_CONFIRM_KEY_ACK must be 10");
    assert_eq!(detail, 1, "ack_format = true recorded in detail");
    assert_eq!(short, w500_short);
    assert_eq!(extra, u16::from(confirm_cnt));

    // A duplicate ACK with higher NWK FC must NOT record a second DIAG_CONFIRM_KEY_ACK.
    let ack_rx2 = build_secured_nwk_rx_with_key_seq(
        Addr::Short(w500_short),
        w500_short,
        COORD_SHORT,
        w500_ieee,
        Some(w500_ieee),
        NwkFrameType::Data,
        2,
        0,
        2,
        &ack_aps,
    );
    host.handle_spinel_rx(&ack_rx2, 5_100_000).unwrap();
    let _ = host.encode_tclk_diag(&mut diag_buf);
    assert_eq!(diag_buf[2], 1, "last_confirm_key must be one-shot");
}
