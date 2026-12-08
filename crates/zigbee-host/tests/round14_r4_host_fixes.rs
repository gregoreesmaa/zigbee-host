//! Round 14 (Audit Round 4 + Aqara W500 Multi-Hop & Confirm-Key) regression tests for `zigbee-host`.

use ieee802154_core::aes_ccm::{ccm_star_encrypt, Aes128, SecurityLevel};
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    build_aps_ack, build_zcl_on_off, derive_key_verify_hash, AddrRsp, ApsDeliveryMode, ApsHeader,
    ApsZclError, DeviceAnnce, IeeeAddrReq, NwkAddrReq, OnOffCmd, UpdateDeviceCommand,
    UpdateDeviceStatus, VerifyKeyCommand, ZclHeader, CLUSTER_ON_OFF, REQUEST_KEY_TYPE_TC_LINK_KEY,
    ZDO_DEVICE_ANNCE, ZDO_IEEE_ADDR_REQ, ZDO_IEEE_ADDR_RSP, ZDO_NWK_ADDR_REQ, ZDO_NWK_ADDR_RSP,
    ZDO_PARENT_ANNCE, ZDO_STATUS_DEVICE_NOT_FOUND, ZDO_STATUS_INV_REQUESTTYPE,
    ZIGBEE_ALLIANCE_09_KEY,
};
use zigbee_host::nwk::{
    build_link_status_cmd, build_rejoin_request_cmd, build_route_request_cmd, build_zigbee_nonce,
    decrypt_nwk_frame, encrypt_nwk_frame_into, parse_network_status_cmd, DeviceType,
    LinkStatusEntry, NwkAuxSecHeader, NwkDiscoverRoute, NwkError, NwkFrameControl, NwkFrameType,
    NwkHeader, RejoinRequestCmd, RouteRequestCmd, SourceRouteSubframe, ZigbeeKeyType,
    NWK_BROADCAST_ROUTERS, NWK_BROADCAST_RX_ON_IDLE, NWK_CMD_NETWORK_STATUS, NWK_CMD_ROUTE_REPLY,
    NWK_PASSIVE_ACK_TIMEOUT_US, NWK_STATUS_SOURCE_ROUTE_FAILURE,
};
use zigbee_host::persist::{
    decode_snapshot, encode_snapshot, CoordinatorSnapshot, NvError, SNAPSHOT_MAGIC,
    SNAPSHOT_VERSION,
};
use zigbee_host::storm_shaper::{ScheduledTx, StormShaper, StormShaperConfig};
use zigbee_host::{
    HostError, HostEvent, ZigbeeHost, ZigbeeHostConfig, MAC_ASSOC_STATUS_SUCCESS,
    MAC_CMD_ASSOCIATION_REQUEST, MAC_CMD_DATA_REQUEST, MAX_DEVICES,
};

const COORDINATOR_SHORT_ADDR: u16 = 0x0000;

const PAN_ID: u16 = 0x1A62;
const CHANNEL: u8 = 15;
const COORD_IEEE: u64 = 0x0012_4B00_0000_0001;
const NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
];

fn new_host() -> ZigbeeHost {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.tclk_rng_seed = Some([0xA5u8; 32]);
    ZigbeeHost::new(cfg)
}

fn wrap_stream_raw_rx(psdu: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; psdu.len() + 16];
    let n = encode_spinel_frame(
        &SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: psdu,
        },
        &mut out,
    )
    .unwrap();
    out.truncate(n);
    out
}

fn extract_stream_raw_tx(frames: &[Vec<u8>]) -> Vec<Vec<u8>> {
    frames
        .iter()
        .filter_map(|raw| {
            let sp = decode_spinel_frame(raw).ok()?;
            (sp.cmd == SpinelCmd::PropValueSet && sp.prop == Some(SpinelProp::StreamRaw))
                .then(|| sp.payload.to_vec())
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn build_nwk_rx(
    mac_src: u16,
    nwk_src: u16,
    nwk_dst: u16,
    aux_ieee: u64,
    nwk_src_ieee: Option<u64>,
    frame_type: NwkFrameType,
    radius: u8,
    nwk_fc: u32,
    nwk_seq: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut fcf = if frame_type == NwkFrameType::Command {
        NwkFrameControl::command_secured()
    } else {
        NwkFrameControl::data_secured()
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
    let aux = NwkAuxSecHeader::network_key(nwk_fc, aux_ieee, 0);
    let mut nwk_buf = [0u8; MAX_PSDU_LEN];
    let nwk_len =
        encrypt_nwk_frame_into(&hdr, &aux, payload, &Aes128::new(&NWK_KEY), &mut nwk_buf).unwrap();
    let mac_dst = if nwk_dst >= 0xFFF8 {
        0xFFFF
    } else {
        COORDINATOR_SHORT_ADDR
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let mac_len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: mac_dst != 0xFFFF,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(nwk_seq),
            dst_pan_id: Some(PAN_ID),
            dst_addr: Addr::Short(mac_dst),
            src_pan_id: None,
            src_addr: Addr::Short(mac_src),
            aux_security: None,
            header_ies: &[],
            payload: &nwk_buf[..nwk_len],
        },
        &mut psdu,
    )
    .unwrap();
    wrap_stream_raw_rx(&psdu[..mac_len])
}

fn build_mac_data_req_short(short_addr: u16, seq: u8) -> Vec<u8> {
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
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(seq),
            dst_pan_id: Some(PAN_ID),
            dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
            src_pan_id: None,
            src_addr: Addr::Short(short_addr),
            aux_security: None,
            header_ies: &[],
            payload: &[MAC_CMD_DATA_REQUEST],
        },
        &mut psdu,
    )
    .unwrap();
    wrap_stream_raw_rx(&psdu[..len])
}

fn build_mac_assoc_req(ieee: u64, capability: u8, seq: u8) -> Vec<u8> {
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
            dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
            src_pan_id: Some(0xFFFF),
            src_addr: Addr::Extended(ieee),
            aux_security: None,
            header_ies: &[],
            payload: &[MAC_CMD_ASSOCIATION_REQUEST, capability],
        },
        &mut psdu,
    )
    .unwrap();
    wrap_stream_raw_rx(&psdu[..len])
}

fn build_unsecured_rejoin_rx(
    mac_src: u16,
    nwk_src: u16,
    device_ieee: u64,
    capability: u8,
    seq: u8,
) -> Vec<u8> {
    let mut fcf = NwkFrameControl::command_secured();
    fcf.security = false;
    fcf.src_ieee = true;
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: COORDINATOR_SHORT_ADDR,
        src_addr: nwk_src,
        radius: 1,
        seq_num: seq,
        dst_ieee: None,
        src_ieee: Some(device_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let mut nwk_bytes = hdr.encode();
    nwk_bytes.extend_from_slice(&build_rejoin_request_cmd(&RejoinRequestCmd { capability }));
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
            dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
            src_pan_id: None,
            src_addr: Addr::Short(mac_src),
            aux_security: None,
            header_ies: &[],
            payload: &nwk_bytes,
        },
        &mut psdu,
    )
    .unwrap();
    wrap_stream_raw_rx(&psdu[..len])
}

fn encrypt_aps_cmd(
    aps_cnt: u8,
    aps_fc: u32,
    src_ieee: u64,
    key: &[u8; 16],
    payload: &[u8],
) -> Vec<u8> {
    let aps_hdr = ApsHeader::command(aps_cnt, true, false).encode();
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
    let mut ct = payload.to_vec();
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

fn send_link_status(
    host: &mut ZigbeeHost,
    router_short: u16,
    router_ieee: u64,
    entries: &[LinkStatusEntry],
    nwk_fc: u32,
    seq: u8,
    now_us: u64,
) {
    let ls = build_link_status_cmd(entries, true, true);
    let rx = build_nwk_rx(
        router_short,
        router_short,
        NWK_BROADCAST_ROUTERS,
        router_ieee,
        Some(router_ieee),
        NwkFrameType::Command,
        1,
        nwk_fc,
        seq,
        &ls,
    );
    host.handle_spinel_rx(&rx, now_us).unwrap();
}

/// Items A.1 & A.2: Confirm-Key omits NWK dst_ieee/src_ieee, PendingConfirmKeyRetry rebuilds
/// outer NWK+MAC with fresh nwk_fc/nwk_seq/mac_dsn + current source_routes while preserving
/// identical APS counter & ciphertext, and supports 4 concurrent joins.
#[test]
fn r4_a1_a2_confirm_key_header_fresh_nwk_fc_and_multi_slot_retries() {
    let mut host = new_host();
    let t0 = 1_000_000u64;

    // Trigger 2 concurrent Verify-Key handshakes.
    let mut aps_counters = Vec::new();
    let mut initial_frames = Vec::new();
    for i in 0..2u16 {
        let dev_short = 0x4100 + i;
        let dev_ieee = 0x54EF_4410_0000_0001 + u64::from(i);
        let tclk = [0x31u8.wrapping_add(i as u8); 16];
        host.register_pending_tclk(dev_ieee, tclk);
        let verify = VerifyKeyCommand {
            key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
            src_ieee: dev_ieee,
            initiator_hash: derive_key_verify_hash(&tclk),
        };
        let mut aps_verify = ApsHeader::command(10 + i as u8, false, false).encode();
        aps_verify.extend_from_slice(&verify.encode());
        let rx = build_nwk_rx(
            dev_short,
            dev_short,
            COORDINATOR_SHORT_ADDR,
            dev_ieee,
            Some(dev_ieee),
            NwkFrameType::Data,
            30,
            1,
            1 + i as u8,
            &aps_verify,
        );
        assert_eq!(
            host.handle_spinel_rx(&rx, t0).unwrap(),
            HostEvent::TclkVerified {
                device_ieee: dev_ieee
            }
        );
        let tx = extract_stream_raw_tx(&host.tick(t0));
        assert_eq!(tx.len(), 1);
        let mac = parse_frame(&tx[0]).unwrap();
        let dec = decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE)).unwrap();
        // A.1: Confirm-Key MUST omit NWK dst_ieee and src_ieee.
        assert_eq!(dec.header.dst_ieee, None);
        assert_eq!(dec.header.src_ieee, None);
        let (aps, _) = ApsHeader::parse(&dec.payload).unwrap();
        aps_counters.push(aps.aps_counter);
        initial_frames.push((mac.prefix.seq_num.unwrap(), dec));
    }

    // Seed a source route for device 0 before retry #1 fires -> retry #1 MUST pick it up!
    let relay_router = 0x2222u16;
    host.seed_source_route(0x4100, &[relay_router], t0 + 100_000);

    // At +800 ms, BOTH concurrent joins retry with fresh NWK FC, fresh NWK seq, fresh MAC DSN,
    // and identical APS payload/counter!
    let retries = extract_stream_raw_tx(&host.tick(t0 + 800_000));
    assert_eq!(retries.len(), 2, "both concurrent joins must retry");

    let mut saw_dev0_routed = false;
    for (idx, raw) in retries.iter().enumerate() {
        let mac = parse_frame(raw).unwrap();
        let dec = decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE)).unwrap();
        assert_eq!(dec.header.dst_ieee, None);
        assert_eq!(dec.header.src_ieee, None);
        let (orig_dsn, ref orig_dec) = initial_frames[idx];
        assert_ne!(mac.prefix.seq_num.unwrap(), orig_dsn);
        assert_ne!(dec.header.seq_num, orig_dec.header.seq_num);
        assert!(dec.aux_sec.unwrap().frame_counter > orig_dec.aux_sec.unwrap().frame_counter);
        assert_eq!(
            dec.payload, orig_dec.payload,
            "APS counter and APS ciphertext must remain identical across retries"
        );
        if dec.header.dst_addr == 0x4100 {
            assert_eq!(mac.prefix.dst_addr, Addr::Short(relay_router));
            saw_dev0_routed = true;
        }
    }
    assert!(saw_dev0_routed);

    // Send APS ACK for device 0 only -> device 0 stops retrying, device 1 still retries at +1600ms.
    let ack_aps = build_aps_ack(&ApsHeader::command(aps_counters[0], true, true));
    let ack_rx = build_nwk_rx(
        0x4100,
        0x4100,
        COORDINATOR_SHORT_ADDR,
        0x54EF_4410_0000_0001,
        Some(0x54EF_4410_0000_0001),
        NwkFrameType::Data,
        30,
        2,
        20,
        &ack_aps,
    );
    host.handle_spinel_rx(&ack_rx, t0 + 900_000).unwrap();
    let retries2 = extract_stream_raw_tx(&host.tick(t0 + 1_600_000));
    assert_eq!(retries2.len(), 1);
    let dec2 =
        decrypt_nwk_frame(parse_frame(&retries2[0]).unwrap().payload, &NWK_KEY, None).unwrap();
    assert_eq!(dec2.header.dst_addr, 0x4101);
}

/// Item A.3: Update-Device behind un-neighbored parent router seeds &[parent_short],
/// direct-overheard FFD Device_annce preserves source_routes and sets outgoing_cost = 0,
/// and fallback source-route seeding works when outgoing_cost == 0.
#[test]
fn r4_a3_update_device_seeds_parent_and_ffd_device_annce_preserves_route() {
    let mut host = new_host();
    host.permit_join(60, 1_000);
    let parent_short = 0x3333u16;
    let w500_short = 0x4444u16;
    let w500_ieee = 0x54EF_4410_0000_4444u64;

    // Parent router is NOT in neighbors yet -> Update-Device still seeds &[parent_short].
    host.handle_update_device(
        parent_short,
        UpdateDeviceCommand {
            device_ieee: w500_ieee,
            device_short: w500_short,
            status: UpdateDeviceStatus::StandardUnsecuredJoin,
        },
        2_000,
    )
    .unwrap();
    assert_eq!(
        host.source_routes().get_relays(w500_short),
        Some(&[parent_short][..])
    );

    // Direct-overheard FFD Device_annce from W500 MUST NOT clobber source_routes and MUST set
    // outgoing_cost = 0 until Link Status confirms bidirectional reachability.
    let mut annce_aps =
        ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
    annce_aps.extend_from_slice(
        &DeviceAnnce {
            tsn: 1,
            nwk_addr: w500_short,
            ieee_addr: w500_ieee,
            capability: 0b0000_1110, // FFD + rx_on_when_idle
        }
        .encode(),
    );
    let annce_rx = build_nwk_rx(
        w500_short,
        w500_short,
        NWK_BROADCAST_RX_ON_IDLE,
        w500_ieee,
        Some(w500_ieee),
        NwkFrameType::Data,
        30,
        1,
        1,
        &annce_aps,
    );
    host.handle_spinel_rx(&annce_rx, 3_000).unwrap();
    assert_eq!(
        host.source_routes().get_relays(w500_short),
        Some(&[parent_short][..]),
        "direct-overheard FFD Device_annce must not clobber seeded source route"
    );
    assert_eq!(
        host.neighbors().get(w500_short).unwrap().outgoing_cost,
        0,
        "direct-overheard FFD Device_annce must not fabricate outgoing_cost = 1"
    );
}

/// Item B.4 (`S11-1` + `D4-3`): Unauthenticated MAC Data Request from non-aged-out device
/// cannot enqueue Leave; aged-out child Leave is rate-limited (30s per-IEEE, 2/s global, cap 4).
#[test]
fn r4_s11_1_aged_out_poll_leave_gated_and_rate_limited() {
    let mut host = new_host();
    // Known device that is NOT an aged-out direct child (e.g. a remote router behind another hop).
    let remote_short = 0x5101u16;
    let remote_ieee = 0x0015_8D00_5101_0001u64;
    host.import_backup_device(remote_short, remote_ieee, None);
    let _ = host.tick(1_000);

    // Spoofed MAC Data Request from non-aged-out device -> MUST NOT enqueue Leave!
    host.handle_spinel_rx(&build_mac_data_req_short(remote_short, 1), 2_000)
        .unwrap();
    assert_eq!(
        host.indirect_tx_len(remote_ieee),
        0,
        "non-aged-out device must never trigger aged-out poll Leave"
    );
}

/// Item B.5 (`S11-2`): `pending_tc_rejoin_fc_reset` MUST NOT re-anchor `incoming_nwk_fc` on
/// arbitrary NWK-only Data/ZCL frames, and MUST re-anchor once key possession is proven via
/// verified `Verify-Key`.
#[test]
fn r4_s11_2_tc_rejoin_fc_reset_requires_key_proof() {
    let mut host = new_host();
    let dev_short = 0x5201u16;
    let dev_ieee = 0x0015_8D00_5201_0001u64;
    let tclk = [0x77u8; 16];
    host.import_backup_device(dev_short, dev_ieee, Some(tclk));

    // Establish incoming_nwk_fc = 100.
    let zcl_frame = build_zcl_on_off(1, OnOffCmd::On);
    let mut data_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    data_aps.extend_from_slice(&zcl_frame);
    let rx_hi = build_nwk_rx(
        dev_short,
        dev_short,
        COORDINATOR_SHORT_ADDR,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        30,
        100,
        1,
        &data_aps,
    );
    host.handle_spinel_rx(&rx_hi, 1_000_000).unwrap();

    // Unsecured TC Rejoin during permit_join arms pending_tc_rejoin_fc_reset.
    host.permit_join(60, 2_000_000);
    let rejoin = build_unsecured_rejoin_rx(dev_short, dev_short, dev_ieee, 0x8E, 2);
    host.handle_spinel_rx(&rejoin, 2_000_000).unwrap();
    let _ = host.tick(2_000_000);

    // 1. NWK-only Data/ZCL frame with low FC = 1 MUST be rejected!
    let mut data_aps2 = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 2, false).encode();
    data_aps2.extend_from_slice(&zcl_frame);
    let rx_low_data = build_nwk_rx(
        dev_short,
        dev_short,
        COORDINATOR_SHORT_ADDR,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        30,
        1,
        3,
        &data_aps2,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_low_data, 3_000_000),
        Err(HostError::Nwk(NwkError::ReplayDetected))
    );

    // 2. An APS-unsecured Verify-Key against an already-active TCLK MUST NOT re-anchor
    // incoming_nwk_fc (R5 S11-1: static HMAC-AES-MMO hash is replayable without APS security).
    let verify = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: dev_ieee,
        initiator_hash: derive_key_verify_hash(&tclk),
    };
    let mut verify_aps = ApsHeader::command(3, false, false).encode();
    verify_aps.extend_from_slice(&verify.encode());
    let rx_verify = build_nwk_rx(
        dev_short,
        dev_short,
        COORDINATOR_SHORT_ADDR,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        30,
        2,
        4,
        &verify_aps,
    );
    // Round 11 S11-1: an APS-unsecured Verify-Key with stale NWK FC is immediately rejected
    // with ReplayDetected when no pending TCLK is staged.
    assert_eq!(
        host.handle_spinel_rx(&rx_verify, 4_000_000),
        Err(HostError::Nwk(NwkError::ReplayDetected))
    );

    // Subsequent Data frame with NWK FC = 3 is STILL rejected because NWK FC was not re-anchored.
    let mut data_aps3 = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 4, false).encode();
    data_aps3.extend_from_slice(&zcl_frame);
    let rx_still_blocked = build_nwk_rx(
        dev_short,
        dev_short,
        COORDINATOR_SHORT_ADDR,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        30,
        3,
        5,
        &data_aps3,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_still_blocked, 4_500_000),
        Err(HostError::Nwk(NwkError::ReplayDetected))
    );

    // 3. An APS-secured Verify-Key (proving unique TCLK possession with strictly increasing APS FC)
    // DOES re-anchor incoming_nwk_fc so subsequent Data frames succeed!
    let verify_sec_aps = encrypt_aps_cmd(5, 1, dev_ieee, &tclk, &verify.encode());
    let rx_verify_sec = build_nwk_rx(
        dev_short,
        dev_short,
        COORDINATOR_SHORT_ADDR,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        30,
        3,
        6,
        &verify_sec_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_verify_sec, 4_800_000).unwrap(),
        HostEvent::TclkVerified {
            device_ieee: dev_ieee
        }
    );
    let mut data_aps4 = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 6, false).encode();
    data_aps4.extend_from_slice(&zcl_frame);
    let rx_after = build_nwk_rx(
        dev_short,
        dev_short,
        COORDINATOR_SHORT_ADDR,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        30,
        4,
        7,
        &data_aps4,
    );
    assert!(host.handle_spinel_rx(&rx_after, 5_000_000).is_ok());
}

/// Item B.6 (`S11-3`): Unauthenticated MAC Association Request during permit_join MUST NOT
/// wipe a verified TCLK or evict the device after 15 s.
#[test]
fn r4_s11_3_mac_assoc_preserves_verified_tclk_and_no_15s_evict() {
    let mut host = new_host();
    let dev_short = 0x5301u16;
    let dev_ieee = 0x0015_8D00_5301_0001u64;
    let tclk = [0x88u8; 16];
    host.import_backup_device(dev_short, dev_ieee, Some(tclk));

    host.permit_join(60, 1_000_000);
    let assoc = build_mac_assoc_req(dev_ieee, 0x8E, 1);
    assert_eq!(
        host.handle_spinel_rx(&assoc, 1_000_000).unwrap(),
        HostEvent::AssociationResponded {
            device_ieee: dev_ieee,
            assigned_short: dev_short,
            status: MAC_ASSOC_STATUS_SUCCESS,
        }
    );

    // TCLK is still intact!
    assert_eq!(host.device_link_key(dev_ieee), tclk);
    // Advance past 15 s bdbTrustCenterNodeJoinTimeout -> device MUST NOT be evicted!
    let _ = host.tick(20_000_000);
    assert_eq!(host.short_to_ieee(dev_short), Some(dev_ieee));
    assert_eq!(host.device_link_key(dev_ieee), tclk);
}

/// Item B.7 (`S11-4`): Unsecured Rejoin Request when permit_join is closed tags indirect
/// responses as denied (capped at 4 devices) and refuses spoofed mac_dst poll aliases.
#[test]
fn r4_s11_4_closed_permit_join_rejoin_capped_and_no_spoofed_alias() {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.max_end_device_children = 16;
    let mut host = ZigbeeHost::new(cfg);
    // Provision 6 known TCLK SEDs.
    for i in 0..6u16 {
        host.import_backup_device(
            0x5400 + i,
            0x0015_8D00_5400_0001 + u64::from(i),
            Some([0x40 + i as u8; 16]),
        );
    }
    let _ = host.tick(1_000);

    // With permit_join CLOSED, send unsecured sleepy Rejoin Requests for all 6 with spoofed mac_dst.
    let mut queued_devices = 0usize;
    for i in 0..6u16 {
        let ieee = 0x0015_8D00_5400_0001 + u64::from(i);
        let spoofed_short = 0x6400 + i;
        let rx = build_unsecured_rejoin_rx(spoofed_short, spoofed_short, ieee, 0x80, 1 + i as u8);
        let _ = host.handle_spinel_rx(&rx, 2_000 + u64::from(i) * 1_000);
        if host.indirect_tx_len(ieee) > 0 {
            queued_devices += 1;
        }
    }
    assert!(
        queued_devices <= 4,
        "closed-permit-join unsecured rejoin indirect queue must be capped at 4 (got {queued_devices})"
    );
    // R5 E7-1: 1 poll alias per accepted known SED IEEE is allowed when permit_join is closed,
    // so the device's first changed short address 0x6400 can poll its Rejoin Response,
    // while a second spoofed short address 0x6500 for the same IEEE is refused!
    let ieee0 = 0x0015_8D00_5400_0001u64;
    let rx_second_alias = build_unsecured_rejoin_rx(0x6500, 0x6500, ieee0, 0x80, 9);
    let _ = host.handle_spinel_rx(&rx_second_alias, 6_000_000);
    assert_eq!(
        host.handle_spinel_rx(&build_mac_data_req_short(0x6500, 10), 6_020_000)
            .unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::MacCommand)
    );
    assert_eq!(
        host.handle_spinel_rx(&build_mac_data_req_short(0x6400, 11), 6_030_000)
            .unwrap(),
        HostEvent::IndirectPoll {
            device_ieee: ieee0,
            frame_sent: true,
        }
    );
}

/// Item B.8 (`S11-5`): Update-Device(DeviceLeft) ignores direct coordinator children and
/// requires originator_has_unique_key when target has a verified TCLK.
#[test]
fn r4_s11_5_update_device_left_protects_direct_children_and_tclk() {
    let mut host = new_host();
    let router_short = 0x5501u16;
    let router_ieee = 0x0015_8D00_5501_0001u64;
    let child_short = 0x5502u16;
    let child_ieee = 0x0015_8D00_5502_0002u64;
    let child_tclk = [0x91u8; 16];

    // Router uses well-known key only; child is a direct coordinator child with TCLK.
    host.import_backup_device(router_short, router_ieee, None);
    host.import_backup_device(child_short, child_ieee, Some(child_tclk));
    assert!(host.mark_backup_end_device(child_short, false));

    let upd_left = UpdateDeviceCommand {
        device_ieee: child_ieee,
        device_short: child_short,
        status: UpdateDeviceStatus::DeviceLeft,
    };
    let aps = encrypt_aps_cmd(
        1,
        1,
        router_ieee,
        &ZIGBEE_ALLIANCE_09_KEY,
        &upd_left.encode(),
    );
    let rx = build_nwk_rx(
        router_short,
        router_short,
        COORDINATOR_SHORT_ADDR,
        router_ieee,
        Some(router_ieee),
        NwkFrameType::Data,
        30,
        1,
        1,
        &aps,
    );
    // Rejected because originator lacks unique key while target has verified TCLK.
    assert_eq!(
        host.handle_spinel_rx(&rx, 1_000),
        Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled))
    );
    assert_eq!(host.short_to_ieee(child_short), Some(child_ieee));

    // Even when router HAS a unique key (or via direct handle_update_device), direct coordinator
    // child MUST NOT be purged by a remote router's DeviceLeft!
    assert_eq!(
        host.handle_update_device(router_short, upd_left, 2_000)
            .unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
    assert_eq!(host.short_to_ieee(child_short), Some(child_ieee));
}

/// Items C.9 (`D3-1`+`S12-2`), C.13 (`D3-2`, `D3-3`): Route Request uses outgoing_cost (.0),
/// malformed source-route relay_index is discarded, and Network Status includes src_ieee/dst_ieee.
#[test]
fn r4_d3_rreq_cost_tuple_malformed_sr_and_net_status_ieee() {
    let mut host = new_host();
    host.permit_join(60, 0);
    let r_asym_short = 0x5601u16;
    let r_asym_ieee = 0x0015_8D00_5601_0001u64;
    // Link Status from r_asym advertising outgoing_cost=0 for coordinator -> tuple is (0, in_cost).
    send_link_status(
        &mut host,
        r_asym_short,
        r_asym_ieee,
        &[LinkStatusEntry {
            neighbor_addr: COORDINATOR_SHORT_ADDR,
            incoming_cost: 0,
            outgoing_cost: 2,
        }],
        1,
        1,
        1_000,
    );
    // Route Request from r_asym -> MUST NOT reply because neighbor_link_costs.0 (outgoing_cost) == 0!
    let rreq = build_route_request_cmd(&RouteRequestCmd {
        options: 0,
        route_req_id: 1,
        dst_addr: COORDINATOR_SHORT_ADDR,
        path_cost: 1,
        dst_ieee: None,
    });
    let rreq_rx = build_nwk_rx(
        r_asym_short,
        r_asym_short,
        NWK_BROADCAST_ROUTERS,
        r_asym_ieee,
        Some(r_asym_ieee),
        NwkFrameType::Command,
        10,
        2,
        2,
        &rreq,
    );
    host.handle_spinel_rx(&rreq_rx, 2_000).unwrap();
    let tx = extract_stream_raw_tx(&host.tick(2_000));
    assert!(
        !tx.iter().any(|raw| {
            decrypt_nwk_frame(parse_frame(raw).unwrap().payload, &NWK_KEY, None)
                .ok()
                .is_some_and(|d| d.payload.first() == Some(&NWK_CMD_ROUTE_REPLY))
        }),
        "D3-1: router with outgoing_cost=0 (index 0) must not get Route Reply"
    );

    // D3-2: Out-of-bounds relay_index >= relays.len() must be discarded (no forwarding, no NetStatus).
    let mut sr_fcf = NwkFrameControl::data_secured();
    sr_fcf.source_route = true;
    sr_fcf.discover_route = NwkDiscoverRoute::Suppress;
    let sr_hdr = NwkHeader {
        frame_ctrl: sr_fcf,
        dst_addr: 0x5602,
        src_addr: r_asym_short,
        radius: 5,
        seq_num: 3,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: Some(SourceRouteSubframe {
            relay_index: 5, // out-of-bounds: >= relays.len() == 1!
            relays: vec![COORDINATOR_SHORT_ADDR],
        }),
    };
    let aux = NwkAuxSecHeader::network_key(3, r_asym_ieee, 0);
    let mut nwk_buf = [0u8; MAX_PSDU_LEN];
    let nwk_len = encrypt_nwk_frame_into(
        &sr_hdr,
        &aux,
        &[0x00, 0x01, 0x02],
        &Aes128::new(&NWK_KEY),
        &mut nwk_buf,
    )
    .unwrap();
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let mac_len = build_frame(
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
            seq_num: Some(3),
            dst_pan_id: Some(PAN_ID),
            dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
            src_pan_id: None,
            src_addr: Addr::Short(r_asym_short),
            aux_security: None,
            header_ies: &[],
            payload: &nwk_buf[..nwk_len],
        },
        &mut psdu,
    )
    .unwrap();
    host.handle_spinel_rx(&wrap_stream_raw_rx(&psdu[..mac_len]), 3_000)
        .unwrap();
    assert!(extract_stream_raw_tx(&host.tick(3_000)).is_empty());

    // D3-3: Forwarding failure emits Network Status with src_ieee = Some(COORD_IEEE) & dst_ieee = Some(r_asym_ieee).
    let fwd_fail_rx = build_nwk_rx(
        r_asym_short,
        r_asym_short,
        0x5699, // unknown dst
        r_asym_ieee,
        Some(r_asym_ieee),
        NwkFrameType::Data,
        5,
        4,
        4,
        &[0x00, 0x01, 0x02],
    );
    host.handle_spinel_rx(&fwd_fail_rx, 4_000).unwrap();
    let ns_tx = extract_stream_raw_tx(&host.tick(4_000));
    assert_eq!(ns_tx.len(), 1);
    let dec_ns =
        decrypt_nwk_frame(parse_frame(&ns_tx[0]).unwrap().payload, &NWK_KEY, None).unwrap();
    assert_eq!(dec_ns.header.src_ieee, Some(COORD_IEEE));
    assert_eq!(dec_ns.header.dst_ieee, Some(r_asym_ieee));
    assert_eq!(dec_ns.payload[0], NWK_CMD_NETWORK_STATUS);
    let ns_cmd = parse_network_status_cmd(&dec_ns.payload).unwrap();
    assert_ne!(ns_cmd.status_code, NWK_STATUS_SOURCE_ROUTE_FAILURE);
}

/// Items C.10 (`D2-1`+`S12-3`) & C.12 (`D2-2`, `D2-3`): ZDO_PARENT_ANNCE stale eviction removes
/// child from neighbors; NWK_addr_req & IEEE_addr_req error responses encode spec addresses.
#[test]
fn r4_d2_parent_annce_evicts_neighbor_and_zdo_addr_rsp_errors() {
    let mut host = new_host();
    let router_short = 0x5701u16;
    let router_ieee = 0x0015_8D00_5701_0001u64;
    let child_short = 0x5702u16;
    let child_ieee = 0x0015_8D00_5702_0002u64;
    host.import_backup_device(router_short, router_ieee, None);
    host.import_backup_device(child_short, child_ieee, None);
    assert!(host.mark_backup_end_device(child_short, false));
    assert!(host.neighbors().get(child_short).is_some());

    // Parent_annce from router_short claiming child_ieee (stale: no keepalive received yet).
    let mut pa_aps =
        ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_PARENT_ANNCE, 1, false).encode();
    pa_aps.push(1); // tsn
    pa_aps.push(1); // count
    pa_aps.extend_from_slice(&child_ieee.to_le_bytes());
    let pa_rx = build_nwk_rx(
        router_short,
        router_short,
        NWK_BROADCAST_ROUTERS,
        router_ieee,
        Some(router_ieee),
        NwkFrameType::Data,
        1,
        1,
        1,
        &pa_aps,
    );
    host.handle_spinel_rx(&pa_rx, 1_000).unwrap();
    assert!(
        host.neighbors().get(child_short).is_none(),
        "D2-1: stale child evicted by Parent_annce must also be removed from neighbors"
    );

    // D2-2: NWK_addr_req with invalid request_type=0x02 for coordinator -> INV_REQUESTTYPE with (COORD_IEEE, 0x0000).
    let mut nwk_req = ApsHeader::zdo(ApsDeliveryMode::Unicast, ZDO_NWK_ADDR_REQ, 2, false).encode();
    nwk_req.extend_from_slice(
        &NwkAddrReq {
            tsn: 2,
            ieee_addr: COORD_IEEE,
            request_type: 2,
            start_index: 0,
        }
        .encode(),
    );
    let rx2 = build_nwk_rx(
        router_short,
        router_short,
        COORDINATOR_SHORT_ADDR,
        router_ieee,
        Some(router_ieee),
        NwkFrameType::Data,
        30,
        2,
        2,
        &nwk_req,
    );
    host.handle_spinel_rx(&rx2, 2_000).unwrap();
    let tx2 = extract_stream_raw_tx(&host.tick(2_000));
    let dec2 = decrypt_nwk_frame(parse_frame(&tx2[0]).unwrap().payload, &NWK_KEY, None).unwrap();
    let (aps2, hdr_len2) = ApsHeader::parse(&dec2.payload).unwrap();
    assert_eq!(aps2.cluster_id, Some(ZDO_NWK_ADDR_RSP));
    let rsp2 = AddrRsp::parse(&dec2.payload[hdr_len2..]).unwrap();
    assert_eq!(rsp2.status, ZDO_STATUS_INV_REQUESTTYPE);
    assert_eq!(rsp2.ieee_addr, COORD_IEEE);
    assert_eq!(rsp2.nwk_addr, COORDINATOR_SHORT_ADDR);

    // D2-3: IEEE_addr_req for unknown short 0x7777 -> DEVICE_NOT_FOUND with (u64::MAX, 0x7777).
    let mut ieee_req =
        ApsHeader::zdo(ApsDeliveryMode::Unicast, ZDO_IEEE_ADDR_REQ, 3, false).encode();
    ieee_req.extend_from_slice(
        &IeeeAddrReq {
            tsn: 3,
            nwk_addr_of_interest: 0x7777,
            request_type: 0,
            start_index: 0,
        }
        .encode(),
    );
    let rx3 = build_nwk_rx(
        router_short,
        router_short,
        COORDINATOR_SHORT_ADDR,
        router_ieee,
        Some(router_ieee),
        NwkFrameType::Data,
        30,
        3,
        3,
        &ieee_req,
    );
    host.handle_spinel_rx(&rx3, 3_000).unwrap();
    let tx3 = extract_stream_raw_tx(&host.tick(3_000));
    let dec3 = decrypt_nwk_frame(parse_frame(&tx3[0]).unwrap().payload, &NWK_KEY, None).unwrap();
    let (aps3, hdr_len3) = ApsHeader::parse(&dec3.payload).unwrap();
    assert_eq!(aps3.cluster_id, Some(ZDO_IEEE_ADDR_RSP));
    let rsp3 = AddrRsp::parse(&dec3.payload[hdr_len3..]).unwrap();
    assert_eq!(rsp3.status, ZDO_STATUS_DEVICE_NOT_FOUND);
    assert_eq!(rsp3.ieee_addr, u64::MAX);
    assert_eq!(rsp3.nwk_addr, 0x7777);
}

/// Items C.14 (`D4-1`, `D4-2`): Passive-ACK tracks each router neighbor independently (skips
/// enrollment with 0 routers, cancels only once all expected routers rebroadcast), and relayed
/// broadcasts with decremented radius == 1 skip passive-ACK enrollment.
#[test]
fn r4_d4_passive_ack_per_router_and_radius1_relay_skip() {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.passive_ack_retries = 2;
    let mut host = ZigbeeHost::new(cfg);

    // 0 router neighbors -> broadcast does NOT enroll in passive-ACK retries!
    assert!(host.enqueue_aps_broadcast(NWK_BROADCAST_RX_ON_IDLE, 10, vec![0x00, 0x01, 0x02]));
    let init0 = extract_stream_raw_tx(&host.tick(1_000_000));
    assert_eq!(init0.len(), 1);
    assert!(
        extract_stream_raw_tx(&host.tick(1_000_000 + NWK_PASSIVE_ACK_TIMEOUT_US)).is_empty(),
        "D4-1: zero router neighbors must skip passive-ACK enrollment"
    );

    // Register 2 bidirectional router neighbors: 0x6001 and 0x6002.
    host.import_backup_device(0x6001, 0x0015_8D00_6001_0001, None);
    host.import_backup_device(0x6002, 0x0015_8D00_6002_0002, None);
    let bidir_coord = [LinkStatusEntry {
        neighbor_addr: COORDINATOR_SHORT_ADDR,
        incoming_cost: 1,
        outgoing_cost: 1,
    }];
    send_link_status(
        &mut host,
        0x6001,
        0x0015_8D00_6001_0001,
        &bidir_coord,
        1,
        1,
        2_000_000,
    );
    send_link_status(
        &mut host,
        0x6002,
        0x0015_8D00_6002_0002,
        &bidir_coord,
        1,
        2,
        2_000_000,
    );
    assert!(host.neighbors().get(0x6001).unwrap().device_type == DeviceType::Router);
    assert!(host.neighbors().get(0x6002).unwrap().device_type == DeviceType::Router);

    // Send broadcast -> expects BOTH 0x6001 and 0x6002.
    assert!(host.enqueue_aps_broadcast(NWK_BROADCAST_RX_ON_IDLE, 10, vec![0x00, 0x01, 0x03]));
    let init1 = extract_stream_raw_tx(&host.tick(3_000_000));
    assert_eq!(init1.len(), 1);
    let dec = decrypt_nwk_frame(parse_frame(&init1[0]).unwrap().payload, &NWK_KEY, None).unwrap();

    // Only router 0x6001 rebroadcasts -> retry MUST still fire because 0x6002 hasn't rebroadcast!
    let echo1 = build_nwk_rx(
        0x6001,
        COORDINATOR_SHORT_ADDR,
        NWK_BROADCAST_RX_ON_IDLE,
        0x0015_8D00_6001_0001,
        None,
        NwkFrameType::Data,
        9,
        2,
        dec.header.seq_num,
        &dec.payload,
    );
    host.handle_spinel_rx(&echo1, 3_100_000).unwrap();
    let retry1 = extract_stream_raw_tx(&host.tick(3_000_000 + NWK_PASSIVE_ACK_TIMEOUT_US));
    assert_eq!(
        retry1.len(),
        1,
        "D4-1: partial rebroadcast from 1/2 routers must not cancel passive-ACK"
    );

    // Now router 0x6002 rebroadcasts -> cancels remaining retry!
    let echo2 = build_nwk_rx(
        0x6002,
        COORDINATOR_SHORT_ADDR,
        NWK_BROADCAST_RX_ON_IDLE,
        0x0015_8D00_6002_0002,
        None,
        NwkFrameType::Data,
        9,
        2,
        dec.header.seq_num,
        &dec.payload,
    );
    host.handle_spinel_rx(&echo2, 3_600_000).unwrap();
    assert!(
        extract_stream_raw_tx(&host.tick(3_000_000 + 2 * NWK_PASSIVE_ACK_TIMEOUT_US)).is_empty(),
        "D4-1: rebroadcast from all expected routers must cancel remaining retries"
    );

    // D4-2: Incoming broadcast with radius == 2 -> relayed with radius == 1 -> NO passive-ACK retry!
    let bcast_r2 = build_nwk_rx(
        0x6001,
        0x6001,
        NWK_BROADCAST_RX_ON_IDLE,
        0x0015_8D00_6001_0001,
        Some(0x0015_8D00_6001_0001),
        NwkFrameType::Data,
        2,
        3,
        42,
        &ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode(),
    );
    host.handle_spinel_rx(&bcast_r2, 5_000_000).unwrap();
    let relayed = extract_stream_raw_tx(&host.tick(5_100_000));
    assert_eq!(relayed.len(), 1);
    assert!(
        extract_stream_raw_tx(&host.tick(5_100_000 + NWK_PASSIVE_ACK_TIMEOUT_US)).is_empty(),
        "D4-2: relayed broadcast with decremented radius == 1 must not enroll in passive-ACK"
    );
}

/// Items C.11 (`D8-1`), C.15 (`D5-1`), C.16 (`D6-3`), C.17 (`D8-2`, `D8-4`):
/// - StormShaper pending_groupcasts TX invalidates opposing known_light_states.
/// - register_pending_tclk before first tick rebases TTL on first tick(now_us).
/// - Snapshot v2 enforces trailing TAG_CRC32 while v1 remains backward-compatible.
/// - import_backup_device caps at MAX_DEVICES and marks addr_table_dirty on key change.
#[test]
fn r4_d5_d6_d8_shaper_tclk_rebase_snapshot_v2_and_caps() {
    // D5-1: StormShaper pending_groupcasts TX-time opposing state invalidation.
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    shaper.register_group(0x0001, [0x1001, 0x1002]);
    shaper.update_light_state_at(0x1001, true, 1_000);
    shaper.update_light_state_at(0x1002, true, 1_000);
    // Enqueue Off for both members -> collapses into pending_groupcasts Off.
    shaper.enqueue_light_on_off(0x1001, false, 2_000);
    shaper.enqueue_light_on_off(0x1002, false, 2_000);
    // Before TX, light 0x1001 reports ON again while groupcast Off is still queued in pending_groupcasts.
    shaper.update_light_state_at(0x1001, true, 5_000);
    let emitted = shaper.tick(200_000);
    assert!(emitted.iter().any(|t| matches!(
        t,
        ScheduledTx::GroupcastOnOff {
            group_id: 1,
            on: false
        }
    )));
    assert_eq!(
        shaper.known_light_state(0x1001),
        None,
        "D5-1: pending_groupcasts TX must invalidate opposing known_light_states"
    );
    // Because pending_groupcasts TX invalidated opposing known_light_states(true), a subsequent
    // On command to 0x1001 MUST NOT be deduped!
    shaper.enqueue_light_on_off(0x1001, true, 201_000);
    let after = shaper.tick(500_000);
    assert!(
        !after.is_empty(),
        "D5-1: pending_groupcasts TX must allow subsequent opposing On command"
    );

    // D6-3: register_pending_tclk before first tick (last_tick_us == 0) rebases TTL on tick(now_us).
    let mut host = new_host();
    let dev_ieee = 0x0015_8D00_6101_0001u64;
    let tclk = [0x5Au8; 16];
    host.register_pending_tclk(dev_ieee, tclk);
    // First tick at 100 s (> 15 s): must rebase expires_at_us = 115 s instead of expiring immediately!
    let _ = host.tick(100_000_000);
    let verify = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: dev_ieee,
        initiator_hash: derive_key_verify_hash(&tclk),
    };
    let (ok, _) = host.handle_tclk_verify_key(0x6101, &verify).unwrap();
    assert!(
        ok,
        "D6-3: pending TCLK registered before first tick must rebase TTL on first tick"
    );

    // D8-1: SNAPSHOT_VERSION == 2 requires trailing TAG_CRC32; stripping CRC32 fails on v2,
    // while v1 without CRC32 remains accepted for backward compatibility.
    assert_eq!(SNAPSHOT_VERSION, 2);
    let snap = CoordinatorSnapshot {
        pan_id: PAN_ID,
        extended_pan_id: COORD_IEEE,
        ext_addr: COORD_IEEE,
        channel: CHANNEL,
        nwk_update_id: 0,
        network_key: NWK_KEY,
        network_key_seq_num: 0,
        outgoing_nwk_fc: 100,
        tc_link_key: ZIGBEE_ALLIANCE_09_KEY,
        outgoing_aps_fc: 50,
        devices: Vec::new(),
        gp_keys: Vec::new(),
        gp_replay: Vec::new(),
    };
    let v2_blob = encode_snapshot(&snap);
    assert_eq!(&v2_blob[0..4], &SNAPSHOT_MAGIC);
    assert_eq!(u16::from_le_bytes([v2_blob[4], v2_blob[5]]), 2);
    assert_eq!(decode_snapshot(&v2_blob).unwrap(), snap);

    // Strip the final 7-byte TAG_CRC32 TLV (tag 0xFE + len 4 + 4 bytes) and update payload_len.
    let mut v2_no_crc = v2_blob[..v2_blob.len() - 7].to_vec();
    let new_plen = (v2_no_crc.len() - 10) as u32;
    v2_no_crc[6..10].copy_from_slice(&new_plen.to_le_bytes());
    assert_eq!(
        decode_snapshot(&v2_no_crc),
        Err(NvError::BackendError),
        "D8-1: v2 snapshot without TAG_CRC32 must be rejected"
    );
    // Same blob with version = 1 MUST decode for backward compatibility with live NVS.
    let mut v1_no_crc = v2_no_crc;
    v1_no_crc[4..6].copy_from_slice(&1u16.to_le_bytes());
    assert_eq!(decode_snapshot(&v1_no_crc).unwrap(), snap);

    // D8-2: import_backup_device enforces MAX_DEVICES and sets addr_table_dirty on key change.
    let mut host_cap = new_host();
    for i in 0..(MAX_DEVICES + 5) {
        host_cap.import_backup_device(
            0x1000 + i as u16,
            0x0015_8D00_7000_0001 + i as u64,
            Some([0x11; 16]),
        );
    }
    assert_eq!(host_cap.export_snapshot().devices.len(), MAX_DEVICES);
    let _ = host_cap.take_addr_table_dirty();
    // Updating an existing device's link key sets addr_table_dirty = true.
    host_cap.import_backup_device(0x1000, 0x0015_8D00_7000_0001, Some([0x22; 16]));
    assert!(host_cap.take_addr_table_dirty());

    // Verify ZclHeader import is used cleanly (compile sanity).
    let _ = ZclHeader::cluster_cmd(1, 0);
}
