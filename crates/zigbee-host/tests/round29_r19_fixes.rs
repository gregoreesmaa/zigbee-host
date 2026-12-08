//! Targeted regression tests for Round 19 consolidated audit fixes
//! (`X3-1`, `X3-2`, `X4-3`, `X2-1`, `X2-2`, `X2-3`, `X1-1`,
//!  `X11-1` part 2, `X11-2`, `X11-3`, `X11-4`, `X11-5`, `X11-6`).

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
    ApsDeliveryMode, DeviceAnnce, UpdateDeviceCommand, UpdateDeviceStatus, VerifyKeyCommand,
    REQUEST_KEY_TYPE_TC_LINK_KEY, ZDO_DEVICE_ANNCE, ZDO_NODE_DESC_REQ,
};
use zigbee_host::nwk::{
    build_link_status_cmd, build_rejoin_request_cmd, build_zigbee_nonce, DeviceType,
    LinkStatusEntry, RejoinRequestCmd, ZigbeeKeyType, NWK_BROADCAST_RX_ON_IDLE,
    NWK_CMD_ROUTE_RECORD, NWK_PASSIVE_ACK_TIMEOUT_US,
};
use zigbee_host::{
    decrypt_nwk_frame, encrypt_nwk_frame, ApsHeader, ApsZclError, HostError, HostEvent,
    NwkAuxSecHeader, NwkError, NwkFrameControl, NwkFrameType, NwkHeader, ZigbeeHost,
    ZigbeeHostConfig, MAC_ASSOC_STATUS_PAN_ACCESS_DENIED, MAC_ASSOC_STATUS_SUCCESS,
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

fn build_unsecured_rejoin_rx(src_short: u16, src_ieee: u64, capability: u8, seq: u8) -> Vec<u8> {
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
        src_ieee: Some(src_ieee),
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

fn build_assoc_req_rx(device_ieee: u64, capability: u8, seq: u8) -> Vec<u8> {
    let payload = [MAC_CMD_ASSOC_REQ, capability];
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
            payload: &payload,
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_spinel(&psdu[..len])
}

fn encrypt_aps_cmd(
    aps_counter: u8,
    ack_request: bool,
    aps_fc: u32,
    src_ieee: u64,
    key: &[u8; 16],
    plaintext: &[u8],
) -> Vec<u8> {
    let aps_hdr = ApsHeader::command(aps_counter, true, ack_request).encode();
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
    let nonce = build_zigbee_nonce(src_ieee, aps_fc, aux.sec_ctrl_crypto());
    let mut ct = plaintext.to_vec();
    let mut tag = [0u8; 4];
    ccm_star_encrypt(
        key,
        &nonce,
        &aad,
        &mut ct,
        SecurityLevel::EncMic32,
        &mut tag,
    )
    .unwrap();
    let mut frame = Vec::with_capacity(aps_hdr.len() + aux.encoded_len() + ct.len() + 4);
    frame.extend_from_slice(&aps_hdr);
    frame.extend_from_slice(&aux.encode_wire());
    frame.extend_from_slice(&ct);
    frame.extend_from_slice(&tag);
    frame
}

fn make_node_desc_req_aps(aps_counter: u8, tsn: u8, nwk_addr: u16) -> Vec<u8> {
    let mut aps = ApsHeader::zdo(
        ApsDeliveryMode::Unicast,
        ZDO_NODE_DESC_REQ,
        aps_counter,
        false,
    )
    .encode();
    aps.push(tsn);
    aps.extend_from_slice(&nwk_addr.to_le_bytes());
    aps
}

fn register_router(host: &mut ZigbeeHost, short: u16, ieee: u64, tclk: Option<[u8; 16]>, ts: u64) {
    host.import_backup_device(short, ieee, tclk);
    let ls = build_link_status_cmd(
        &[LinkStatusEntry {
            neighbor_addr: COORD_SHORT,
            incoming_cost: 1,
            outgoing_cost: 1,
        }],
        true,
        true,
    );
    let rx = build_secured_nwk_rx(
        Addr::Short(short),
        Addr::Short(0xFFFF),
        short,
        NWK_BROADCAST_RX_ON_IDLE,
        ieee,
        Some(ieee),
        NwkFrameType::Command,
        1,
        1,
        1,
        &ls,
    );
    host.handle_spinel_rx(&rx, ts).unwrap();
    let _ = host.tick(ts);
}

/// X3-1 + X3-2 + X4-3: Delayed broadcast relays, passive-ACK retries, and coalesced APS
/// Groupcasts must allocate fresh NWK frame counters at emission time (never frozen pre-encrypted
/// bytes) and Groupcasts must enroll in §3.6.6 passive-ACK retries.
#[test]
fn r19_x3_1_x3_2_x4_3_delayed_relay_passive_ack_and_groupcast_fresh_nwk_fc() {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.passive_ack_retries = 2;
    let mut host = ZigbeeHost::new(cfg);

    let r1_short = 0x2001u16;
    let r1_ieee = 0x0015_8D00_2001_0001u64;
    let r2_short = 0x2002u16;
    let r2_ieee = 0x0015_8D00_2002_0002u64;
    register_router(&mut host, r1_short, r1_ieee, None, 100_000);
    register_router(&mut host, r2_short, r2_ieee, None, 110_000);

    // X3-1: Router R1 originates a multi-hop broadcast at t=1_000_000 -> queued in
    // `delayed_broadcast_relays` with jitter.
    let mut bcast_aps =
        ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_NODE_DESC_REQ, 1, false).encode();
    bcast_aps.extend_from_slice(&[0x01, 0x00, 0x00]);
    let rx_bcast = build_secured_nwk_rx(
        Addr::Short(r1_short),
        Addr::Short(0xFFFF),
        r1_short,
        NWK_BROADCAST_RX_ON_IDLE,
        r1_ieee,
        None,
        NwkFrameType::Data,
        5,
        0x44,
        2,
        &bcast_aps,
    );
    host.handle_spinel_rx(&rx_bcast, 1_000_000).unwrap();

    // Emit an intervening coordinator unicast at t=1_000_000 BEFORE the jittered relay fires!
    assert!(host.enqueue_unicast(r2_short, 1, 1, 0x0006, 0x0104, vec![0x01, 0x01, 0x01]));
    let tx_intervening = extract_stream_raw_tx(&host.tick(1_000_000));
    let mut intervening_fc = 0u32;
    for psdu in &tx_intervening {
        let mac = parse_frame(psdu).unwrap();
        let nwk = decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE)).unwrap();
        if nwk.header.dst_addr == r2_short {
            intervening_fc = nwk.aux_sec.unwrap().frame_counter;
        }
    }
    assert!(intervening_fc > 0, "expected intervening unicast TX");

    // Advance past max broadcast jitter (64 ms): delayed relay MUST have fresh NWK FC > intervening_fc!
    let tx_relay = extract_stream_raw_tx(&host.tick(1_065_000));
    let relay_nwk = tx_relay
        .iter()
        .find_map(|psdu| {
            let mac = parse_frame(psdu).ok()?;
            let nwk = decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE)).ok()?;
            (nwk.header.src_addr == r1_short && nwk.header.seq_num == 0x44).then_some(nwk)
        })
        .expect("X3-1: expected delayed broadcast relay");
    let relay_fc = relay_nwk.aux_sec.unwrap().frame_counter;
    assert!(
        relay_fc > intervening_fc,
        "X3-1: delayed relay NWK FC ({relay_fc}) must be strictly greater than intervening unicast FC ({intervening_fc})"
    );
    assert_eq!(relay_nwk.header.radius, 4);

    // X3-2: Send another intervening unicast before the passive-ACK retry fires at +500 ms.
    assert!(host.enqueue_unicast(r2_short, 1, 1, 0x0006, 0x0104, vec![0x01, 0x02, 0x00]));
    let tx_mid = extract_stream_raw_tx(&host.tick(1_100_000));
    let mid_fc = tx_mid
        .iter()
        .filter_map(|psdu| {
            let mac = parse_frame(psdu).ok()?;
            let nwk = decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE)).ok()?;
            (nwk.header.dst_addr == r2_short).then_some(nwk.aux_sec.unwrap().frame_counter)
        })
        .max()
        .expect("expected mid unicast");

    let tx_retry = extract_stream_raw_tx(&host.tick(1_065_000 + NWK_PASSIVE_ACK_TIMEOUT_US));
    let retry_nwk = tx_retry
        .iter()
        .find_map(|psdu| {
            let mac = parse_frame(psdu).ok()?;
            let nwk = decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE)).ok()?;
            (nwk.header.src_addr == r1_short && nwk.header.seq_num == 0x44).then_some(nwk)
        })
        .expect("X3-2: expected passive-ACK retry");
    let retry_fc = retry_nwk.aux_sec.unwrap().frame_counter;
    assert!(
        retry_fc > mid_fc,
        "X3-2: passive-ACK retry NWK FC ({retry_fc}) must be strictly greater than intervening unicast FC ({mid_fc})"
    );

    // X4-3: StormShaper-coalesced APS Groupcast must enroll in passive-ACK retries with fresh NWK FC.
    let t_grp = 5_000_000u64;
    host.register_group(0x0010, [r1_short, r2_short]);
    host.command_light_on_off(r1_short, true, t_grp);
    host.command_light_on_off(r2_short, true, t_grp);
    let tx_grp0 = extract_stream_raw_tx(&host.tick(t_grp + 100_000));
    let grp0_nwk = tx_grp0
        .iter()
        .find_map(|psdu| {
            let mac = parse_frame(psdu).ok()?;
            let nwk = decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE)).ok()?;
            (nwk.header.dst_addr == NWK_BROADCAST_RX_ON_IDLE && nwk.header.src_addr == COORD_SHORT)
                .then_some(nwk)
        })
        .expect("X4-3: expected coalesced APS groupcast");
    let grp0_seq = grp0_nwk.header.seq_num;
    let grp0_fc = grp0_nwk.aux_sec.unwrap().frame_counter;

    let tx_grp_retry =
        extract_stream_raw_tx(&host.tick(t_grp + 100_000 + NWK_PASSIVE_ACK_TIMEOUT_US));
    let grp_retry_nwk = tx_grp_retry
        .iter()
        .find_map(|psdu| {
            let mac = parse_frame(psdu).ok()?;
            let nwk = decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE)).ok()?;
            (nwk.header.src_addr == COORD_SHORT && nwk.header.seq_num == grp0_seq).then_some(nwk)
        })
        .expect("X4-3: coalesced APS Groupcast must fire §3.6.6 passive-ACK retry");
    assert!(
        grp_retry_nwk.aux_sec.unwrap().frame_counter > grp0_fc,
        "X4-3: groupcast passive-ACK retry must allocate fresh NWK FC"
    );
}

/// X2-1 + X2-3: Closed-PJ well-known-key SED TC Rejoin records `(ts, false)` so stale NWK FCs
/// are still rejected, while a strictly-increasing-FC direct `Device_annce` re-admits the SED
/// into `end_device_children` even when a stale source route existed (clearing it).
#[test]
fn r19_x2_1_x2_3_closed_pj_well_known_key_sed_rejoin_and_roam_from_router() {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.max_end_device_children = 8;
    cfg.allow_rejoins_with_well_known_key = true;
    let mut host = ZigbeeHost::new(cfg);
    let router_short = 0x2001u16;
    let router_ieee = 0x0015_8D00_2001_0001u64;
    let sed_short = 0x3001u16;
    let sed_ieee = 0x0015_8D00_3001_0001u64;

    register_router(&mut host, router_short, router_ieee, None, 100_000);
    // Known HA 1.2 / non-TCLK SED that previously routed via `router_short` with NWK FC = 50.
    host.import_backup_device(sed_short, sed_ieee, None);
    let rr_rx = build_secured_nwk_rx(
        Addr::Short(router_short),
        Addr::Short(COORD_SHORT),
        sed_short,
        COORD_SHORT,
        router_ieee,
        Some(sed_ieee),
        NwkFrameType::Command,
        5,
        1,
        2,
        &[
            NWK_CMD_ROUTE_RECORD,
            1,
            router_short as u8,
            (router_short >> 8) as u8,
        ],
    );
    host.handle_spinel_rx(&rr_rx, 120_000).unwrap();
    assert!(
        host.source_routes().get(sed_short).is_some(),
        "precondition: SED has stale source route via router"
    );

    // Seed SED's incoming_nwk_fc = 50.
    let seed_aps = make_node_desc_req_aps(1, 1, COORD_SHORT);
    let seed_rx = build_secured_nwk_rx(
        Addr::Short(sed_short),
        Addr::Short(COORD_SHORT),
        sed_short,
        COORD_SHORT,
        sed_ieee,
        None,
        NwkFrameType::Data,
        1,
        2,
        50,
        &seed_aps,
    );
    host.handle_spinel_rx(&seed_rx, 130_000).unwrap();
    assert!(host.neighbors().get(sed_short).is_none());

    // Permit-join is CLOSED. SED sends unsecured TC Rejoin (RFD, sleepy).
    let rejoin_rx = build_unsecured_rejoin_rx(sed_short, sed_ieee, 0x80, 3);
    let ev = host.handle_spinel_rx(&rejoin_rx, 1_000_000).unwrap();
    assert_eq!(
        ev,
        HostEvent::RejoinResponded {
            device_ieee: sed_ieee,
            assigned_short: sed_short,
            status: MAC_ASSOC_STATUS_SUCCESS,
            secured: false,
        }
    );

    // X2-1: Stale FC <= 50 MUST still be rejected (`allow_fc_reset == false`).
    let stale_rx = build_secured_nwk_rx(
        Addr::Short(sed_short),
        Addr::Short(COORD_SHORT),
        sed_short,
        COORD_SHORT,
        sed_ieee,
        None,
        NwkFrameType::Data,
        1,
        4,
        10,
        &seed_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&stale_rx, 1_050_000).unwrap_err(),
        HostError::Nwk(NwkError::ReplayDetected),
        "X2-1: closed-PJ well-known-key rejoin must not permit NWK FC rollback"
    );

    // X2-1 + X2-3: Strictly-increasing FC (51 > 50) direct `Device_annce` re-admits SED into
    // `end_device_children` even with the stale source route, and clears the stale source route!
    let annce = DeviceAnnce {
        tsn: 1,
        nwk_addr: sed_short,
        ieee_addr: sed_ieee,
        capability: 0x80, // RFD, sleepy
    };
    let mut annce_aps =
        ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 2, false).encode();
    annce_aps.extend_from_slice(&annce.encode());
    let annce_rx = build_secured_nwk_rx(
        Addr::Short(sed_short),
        Addr::Short(0xFFFF),
        sed_short,
        NWK_BROADCAST_RX_ON_IDLE,
        sed_ieee,
        None,
        NwkFrameType::Data,
        1,
        5,
        51,
        &annce_aps,
    );
    host.handle_spinel_rx(&annce_rx, 1_100_000).unwrap();
    assert_eq!(
        host.neighbors().get(sed_short).map(|n| n.device_type),
        Some(DeviceType::EndDevice),
        "X2-1/X2-3: SED must be re-admitted into end_device_children on direct Device_annce"
    );
    assert!(
        host.source_routes().get(sed_short).is_none(),
        "X2-3: stale source route must be cleared after direct-hop EndDevice admission"
    );
}

/// X2-2: Closed-PJ unsecured TC Rejoin retry for a sleepy SED must evict stale `is_denied`
/// entries so BOTH `Rejoin Response` AND `Transport-Key(NWK)` are enqueued.
#[test]
fn r19_x2_2_closed_pj_rejoin_evicts_stale_denied_indirect_tx_for_transport_key() {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.max_end_device_children = 8;
    cfg.allow_rejoins_with_well_known_key = true;
    let mut host = ZigbeeHost::new(cfg);
    let sed_short = 0x3101u16;
    let sed_ieee = 0x0015_8D00_3101_0001u64;
    host.import_backup_device(sed_short, sed_ieee, None);

    // 1st closed-PJ TC rejoin at t=1_000_000 -> queues RejoinRsp + TransportKey (2 `is_denied` slots).
    let r1 = build_unsecured_rejoin_rx(sed_short, sed_ieee, 0x80, 1);
    let ev1 = host.handle_spinel_rx(&r1, 1_000_000).unwrap();
    assert_eq!(
        ev1,
        HostEvent::RejoinResponded {
            device_ieee: sed_ieee,
            assigned_short: sed_short,
            status: MAC_ASSOC_STATUS_SUCCESS,
            secured: false,
        }
    );
    assert_eq!(host.indirect_tx_len(sed_ieee), 2);

    // 2nd closed-PJ TC rejoin after closed-PJ cooldown without tick()/polling:
    // expired/stale `is_denied` entries must be pruned/evicted so the fresh RejoinRsp +
    // TransportKey pair BOTH fit!
    let r2 = build_unsecured_rejoin_rx(sed_short, sed_ieee, 0x80, 2);
    let ev2 = host.handle_spinel_rx(&r2, 35_000_000).unwrap();
    assert_eq!(
        ev2,
        HostEvent::RejoinResponded {
            device_ieee: sed_ieee,
            assigned_short: sed_short,
            status: MAC_ASSOC_STATUS_SUCCESS,
            secured: false,
        }
    );
    assert_eq!(
        host.indirect_tx_len(sed_ieee),
        2,
        "X2-2: fresh Rejoin Response + Transport-Key(NWK) pair must both be queued"
    );
}

/// X1-1: Multi-hop `Verify-Key` (where `deferred_nwk_fc` belongs to the relaying router, not the
/// joining/rejoining device) must reset the device's `incoming_nwk_fc` via `pending_tc_rejoin_fc_reset`.
#[test]
fn r19_x1_1_multihop_tclk_verify_key_resets_nwk_fc() {
    let mut host = make_host();
    let router_short = 0x2001u16;
    let router_ieee = 0x0015_8D00_2001_0001u64;
    let router_tclk = [0x11u8; 16];
    let dev_short = 0x4001u16;
    let dev_ieee = 0x0015_8D00_4001_0001u64;
    let dev_tclk = [0x22u8; 16];

    register_router(
        &mut host,
        router_short,
        router_ieee,
        Some(router_tclk),
        100_000,
    );
    host.import_backup_device(dev_short, dev_ieee, Some(dev_tclk));

    // Advance dev's incoming_nwk_fc to 500.
    let ping_aps = make_node_desc_req_aps(1, 1, COORD_SHORT);
    let seed_rx = build_secured_nwk_rx(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        None,
        NwkFrameType::Data,
        1,
        1,
        500,
        &ping_aps,
    );
    host.handle_spinel_rx(&seed_rx, 150_000).unwrap();

    // Router reports Update-Device(TrustCenterRejoin) for verified-TCLK `dev` -> defers FC reset.
    let upd = UpdateDeviceCommand {
        device_ieee: dev_ieee,
        device_short: dev_short,
        status: UpdateDeviceStatus::TrustCenterRejoin,
    };
    let upd_aps = encrypt_aps_cmd(1, true, 1, router_ieee, &router_tclk, &upd.encode());
    let upd_rx = build_secured_nwk_rx(
        Addr::Short(router_short),
        Addr::Short(COORD_SHORT),
        router_short,
        COORD_SHORT,
        router_ieee,
        Some(router_ieee),
        NwkFrameType::Data,
        1,
        2,
        2,
        &upd_aps,
    );
    host.handle_spinel_rx(&upd_rx, 200_000).unwrap();

    // Multi-hop APS-secured Verify-Key from `dev` relayed by `router` (aux_src_ieee == router_ieee).
    let verify = VerifyKeyCommand::for_tclk(dev_ieee, &dev_tclk);
    let verify_aps = encrypt_aps_cmd(2, true, 1, dev_ieee, &dev_tclk, &verify.encode());
    let verify_rx = build_secured_nwk_rx(
        Addr::Short(router_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        router_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        5,
        3,
        3,
        &verify_aps,
    );
    let ev = host.handle_spinel_rx(&verify_rx, 250_000).unwrap();
    assert_eq!(
        ev,
        HostEvent::TclkVerified {
            device_ieee: dev_ieee
        }
    );

    // Now `dev`'s low-FC direct frame (FC = 1 < 500) MUST succeed!
    let post_rx = build_secured_nwk_rx(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        None,
        NwkFrameType::Data,
        1,
        4,
        1,
        &ping_aps,
    );
    assert!(
        host.handle_spinel_rx(&post_rx, 300_000).is_ok(),
        "X1-1: multi-hop Verify-Key must reset device incoming_nwk_fc"
    );
}

/// X11-1 part 2 + X11-2: A unique-key router cannot wipe an existing verified TCLK via
/// `Update-Device(StandardUnsecuredJoin/TrustCenterRejoin)` or spoof `DeviceLeft` for a Router
/// or for a verified-TCLK child routed through a different parent.
#[test]
fn r19_x11_1_x11_2_third_party_router_cannot_wipe_verified_tclk_or_spoof_device_left() {
    let mut host = make_host();
    host.permit_join(60, 100_000);

    let rogue_short = 0x2001u16;
    let rogue_ieee = 0x0015_8D00_2001_0001u64;
    let rogue_tclk = [0xAAu8; 16];
    let good_router_short = 0x2002u16;
    let good_router_ieee = 0x0015_8D00_2002_0002u64;
    let good_router_tclk = [0xBBu8; 16];
    let victim_short = 0x4002u16;
    let victim_ieee = 0x0015_8D00_4002_0002u64;
    let victim_tclk = [0xCCu8; 16];

    register_router(
        &mut host,
        rogue_short,
        rogue_ieee,
        Some(rogue_tclk),
        100_000,
    );
    register_router(
        &mut host,
        good_router_short,
        good_router_ieee,
        Some(good_router_tclk),
        110_000,
    );
    host.import_backup_device(victim_short, victim_ieee, Some(victim_tclk));

    // Seed victim's source route through `good_router_short`.
    let rr_rx = build_secured_nwk_rx(
        Addr::Short(good_router_short),
        Addr::Short(COORD_SHORT),
        victim_short,
        COORD_SHORT,
        good_router_ieee,
        Some(victim_ieee),
        NwkFrameType::Command,
        5,
        1,
        2,
        &[
            NWK_CMD_ROUTE_RECORD,
            1,
            good_router_short as u8,
            (good_router_short >> 8) as u8,
        ],
    );
    host.handle_spinel_rx(&rr_rx, 120_000).unwrap();

    // 1. Rogue unique-key router sends Update-Device(DeviceLeft) for `good_router` -> IGNORED!
    let left_router = UpdateDeviceCommand {
        device_ieee: good_router_ieee,
        device_short: good_router_short,
        status: UpdateDeviceStatus::DeviceLeft,
    };
    let aps1 = encrypt_aps_cmd(1, true, 1, rogue_ieee, &rogue_tclk, &left_router.encode());
    let rx1 = build_secured_nwk_rx(
        Addr::Short(rogue_short),
        Addr::Short(COORD_SHORT),
        rogue_short,
        COORD_SHORT,
        rogue_ieee,
        Some(rogue_ieee),
        NwkFrameType::Data,
        1,
        2,
        2,
        &aps1,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx1, 200_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
    assert_eq!(host.device_link_key(good_router_ieee), good_router_tclk);

    // 2. Rogue unique-key router sends Update-Device(DeviceLeft) for `victim` (not its child!) -> IGNORED!
    let left_victim = UpdateDeviceCommand {
        device_ieee: victim_ieee,
        device_short: victim_short,
        status: UpdateDeviceStatus::DeviceLeft,
    };
    let aps2 = encrypt_aps_cmd(2, true, 2, rogue_ieee, &rogue_tclk, &left_victim.encode());
    let rx2 = build_secured_nwk_rx(
        Addr::Short(rogue_short),
        Addr::Short(COORD_SHORT),
        rogue_short,
        COORD_SHORT,
        rogue_ieee,
        Some(rogue_ieee),
        NwkFrameType::Data,
        1,
        3,
        3,
        &aps2,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx2, 210_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
    assert_eq!(host.device_link_key(victim_ieee), victim_tclk);

    // 3. Rogue unique-key router sends Update-Device(TrustCenterRejoin) with new short 0x4999 ->
    //    victim's TCLK and short binding MUST NOT be clobbered!
    let tc_rejoin = UpdateDeviceCommand {
        device_ieee: victim_ieee,
        device_short: 0x4999,
        status: UpdateDeviceStatus::TrustCenterRejoin,
    };
    let aps3 = encrypt_aps_cmd(3, true, 3, rogue_ieee, &rogue_tclk, &tc_rejoin.encode());
    let rx3 = build_secured_nwk_rx(
        Addr::Short(rogue_short),
        Addr::Short(COORD_SHORT),
        rogue_short,
        COORD_SHORT,
        rogue_ieee,
        Some(rogue_ieee),
        NwkFrameType::Data,
        1,
        4,
        4,
        &aps3,
    );
    host.handle_spinel_rx(&rx3, 220_000).unwrap();
    assert_eq!(host.device_link_key(victim_ieee), victim_tclk);
    assert_eq!(host.short_to_ieee(victim_short), Some(victim_ieee));
    assert_eq!(host.short_to_ieee(0x4999), None);
}

/// X11-3: Read-only `Node_Desc_req` during factory-reset re-pairing window must enforce strict
/// NWK FC monotonicity via `PendingJoinTimeout.last_read_only_nwk_fc`.
#[test]
fn r19_x11_3_read_only_node_desc_enforces_monotonic_nwk_fc() {
    let mut host = make_host();
    host.permit_join(60, 100_000);

    let dev_short = 0x3501u16;
    let dev_ieee = 0x0015_8D00_3501_0001u64;
    let dev_tclk = [0x55u8; 16];
    host.import_backup_device(dev_short, dev_ieee, Some(dev_tclk));

    // Seed incoming_nwk_fc = 200.
    let node_desc_aps = make_node_desc_req_aps(1, 1, COORD_SHORT);
    let seed_rx = build_secured_nwk_rx(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        None,
        NwkFrameType::Data,
        1,
        1,
        200,
        &node_desc_aps,
    );
    host.handle_spinel_rx(&seed_rx, 110_000).unwrap();

    // Factory-reset MAC Association Request arms `pending_join_timeouts` + `pending_tc_rejoin_fc_reset`.
    let assoc_rx = build_assoc_req_rx(dev_ieee, 0x8E, 2);
    host.handle_spinel_rx(&assoc_rx, 120_000).unwrap();

    // First low-FC Node_Desc_req (FC = 5) is allowed.
    let nd1 = build_secured_nwk_rx(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        None,
        NwkFrameType::Data,
        1,
        3,
        5,
        &node_desc_aps,
    );
    assert!(host.handle_spinel_rx(&nd1, 130_000).is_ok());

    // Replaying FC = 5 MUST be rejected with ReplayDetected!
    let nd_replay = build_secured_nwk_rx(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        None,
        NwkFrameType::Data,
        1,
        4,
        5,
        &node_desc_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&nd_replay, 140_000).unwrap_err(),
        HostError::Nwk(NwkError::ReplayDetected)
    );

    // Strictly higher low-FC (FC = 6) succeeds.
    let nd2 = build_secured_nwk_rx(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        None,
        NwkFrameType::Data,
        1,
        5,
        6,
        &node_desc_aps,
    );
    assert!(host.handle_spinel_rx(&nd2, 150_000).is_ok());
}

/// X11-4: Global association rate limits apply both when `permit_join` is open (16/s) and for
/// `join_uses_install_code_key` denials (4/s).
#[test]
fn r19_x11_4_open_and_install_code_denied_assoc_rate_limits() {
    let mut host = make_host();
    host.permit_join(60, 1_000_000);

    let mut accepted = 0usize;
    for i in 0..20u64 {
        let rx = build_assoc_req_rx(0x0015_8D00_AA00_0001 + i, 0x8E, (i + 1) as u8);
        match host.handle_spinel_rx(&rx, 1_000_000 + i * 1_000).unwrap() {
            HostEvent::AssociationResponded { .. } => accepted += 1,
            HostEvent::IgnoredMacFrame(FrameType::MacCommand) => {}
            other => panic!("unexpected event: {other:?}"),
        }
    }
    assert_eq!(
        accepted, 16,
        "X11-4: open permit_join must cap associations at 16 per 1-second window"
    );

    // Install-code-only mode denials must also obey the 4/s denied cap.
    let mut ic_host = make_host();
    ic_host.permit_join(60, 2_000_000);
    ic_host.set_join_uses_install_code_key(true);
    let mut denied_replies = 0usize;
    for i in 0..8u64 {
        let rx = build_assoc_req_rx(0x0015_8D00_BB00_0001 + i, 0x8E, (i + 1) as u8);
        match ic_host
            .handle_spinel_rx(&rx, 2_000_000 + i * 1_000)
            .unwrap()
        {
            HostEvent::AssociationResponded { status, .. } => {
                assert_eq!(status, MAC_ASSOC_STATUS_PAN_ACCESS_DENIED);
                denied_replies += 1;
            }
            HostEvent::IgnoredMacFrame(FrameType::MacCommand) => {}
            other => panic!("unexpected event: {other:?}"),
        }
    }
    assert_eq!(
        denied_replies, 4,
        "X11-4: install-code-only denied associations must cap at 4 per 1-second window"
    );
}

/// X11-5: Unsecured (`aps.security == false`) `Verify-Key` with no pending key and no active
/// grace window must be rejected without burning `aps_frame_counter`.
#[test]
fn r19_x11_5_unsecured_verify_key_gated_and_no_aps_fc_burn() {
    let mut host = make_host();
    let dev_short = 0x3601u16;
    let dev_ieee = 0x0015_8D00_3601_0001u64;
    let dev_tclk = [0x66u8; 16];
    host.import_backup_device(dev_short, dev_ieee, Some(dev_tclk));

    let fc_before = host.aps_frame_counter();
    let verify = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: dev_ieee,
        initiator_hash: [0x00u8; 16],
    };
    let mut aps = ApsHeader::command(1, false, false).encode();
    aps.extend_from_slice(&verify.encode());
    let rx = build_secured_nwk_rx(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        None,
        NwkFrameType::Data,
        1,
        1,
        1,
        &aps,
    );
    let err = host.handle_spinel_rx(&rx, 100_000).unwrap_err();
    assert_eq!(
        err,
        HostError::ApsZcl(ApsZclError::SecurityNotEnabled),
        "X11-5: unsolicited NWK-only Verify-Key must be rejected"
    );
    assert_eq!(
        host.aps_frame_counter(),
        fc_before,
        "X11-5: rejected unsecured Verify-Key must not burn aps_frame_counter"
    );
}

/// X11-6: Secured NWK Rejoin Request must reject router-to-sleepy-ED downgrade and reject
/// unknown devices while `permit_join` is closed without binding or queueing indirect TX.
#[test]
fn r19_x11_6_secured_rejoin_rejects_router_downgrade_and_unknown_closed_pj() {
    let mut host = make_host();
    let router_short = 0x2001u16;
    let router_ieee = 0x0015_8D00_2001_0001u64;
    register_router(&mut host, router_short, router_ieee, None, 100_000);

    // 1. Known Router sends secured Rejoin Request claiming `!is_ffd` (sleepy RFD) -> DENIED!
    let downgrade_cmd = build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x80 });
    let rx_down = build_secured_nwk_rx(
        Addr::Short(router_short),
        Addr::Short(COORD_SHORT),
        router_short,
        COORD_SHORT,
        router_ieee,
        Some(router_ieee),
        NwkFrameType::Command,
        1,
        2,
        2,
        &downgrade_cmd,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_down, 200_000).unwrap(),
        HostEvent::RejoinResponded {
            device_ieee: router_ieee,
            assigned_short: 0xFFFF,
            status: MAC_ASSOC_STATUS_PAN_ACCESS_DENIED,
            secured: true,
        }
    );
    assert_eq!(
        host.neighbors().get(router_short).unwrap().device_type,
        DeviceType::Router,
        "X11-6: router must not be downgraded to EndDevice"
    );

    // 2. Unknown device sends secured Rejoin Request while permit_join is closed -> DENIED,
    //    not bound in `short_to_ieee`, and 0 indirect TX queued!
    let unk_short = 0x7777u16;
    let unk_ieee = 0x0015_8D00_7777_0001u64;
    let rx_unk = build_secured_nwk_rx(
        Addr::Short(unk_short),
        Addr::Short(COORD_SHORT),
        unk_short,
        COORD_SHORT,
        unk_ieee,
        Some(unk_ieee),
        NwkFrameType::Command,
        1,
        3,
        1,
        &downgrade_cmd,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_unk, 300_000).unwrap(),
        HostEvent::RejoinResponded {
            device_ieee: unk_ieee,
            assigned_short: 0xFFFF,
            status: MAC_ASSOC_STATUS_PAN_ACCESS_DENIED,
            secured: true,
        }
    );
    assert_eq!(host.short_to_ieee(unk_short), None);
    assert_eq!(host.indirect_tx_len(unk_ieee), 0);
}
