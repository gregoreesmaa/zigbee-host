//! Targeted regression tests for Round 29 consolidated audit fixes in `zigbee-host`
//! (`HH1-1`, `HH1-2`, `HH2-1`, `HH2-2`, `HH2-3`, `HH5-1`, `HH7-2`, `HH11-1`, `HH11-2`).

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
    ApsDeliveryMode, ApsFrameType, RequestKeyCommand, UpdateDeviceCommand, UpdateDeviceStatus,
    CLUSTER_COLOR_CONTROL, CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF, PROFILE_HA,
};
use zigbee_host::green_power::{
    GpAppId, GpDirection, GpFrame, GpFrameType, GpReplayTable, GpSecurityLevel,
};
use zigbee_host::nwk::{
    build_end_device_timeout_req_cmd, build_rejoin_request_cmd, build_zigbee_nonce,
    decrypt_nwk_frame, EndDeviceTimeoutReqCmd, NwkDiscoverRoute, NwkFrameType, RejoinRequestCmd,
    NWK_BROADCAST_ALL, NWK_BROADCAST_RX_ON_IDLE, NWK_CMD_END_DEVICE_TIMEOUT_RSP,
};
use zigbee_host::security::ZIGBEE_ALLIANCE_09_KEY;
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
    host.set_tclk_rng_seed([0x29; 32]);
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
fn build_secured_nwk_rx(
    mac_src: Addr,
    mac_dst: Addr,
    nwk_src: u16,
    nwk_dst: u16,
    aux_ieee: u64,
    nwk_src_ieee: Option<u64>,
    frame_type: NwkFrameType,
    multicast: bool,
    radius: u8,
    nwk_fc: u32,
    nwk_seq: u8,
    nwk_payload: &[u8],
) -> Vec<u8> {
    let mut fcf = match frame_type {
        NwkFrameType::Data => NwkFrameControl::data_secured(),
        NwkFrameType::Command => NwkFrameControl::command_secured(),
    };
    fcf.discover_route = NwkDiscoverRoute::Suppress;
    fcf.src_ieee = nwk_src_ieee.is_some();
    fcf.multicast = multicast;
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: nwk_dst,
        src_addr: nwk_src,
        radius,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: nwk_src_ieee,
        multicast_ctrl: multicast.then_some(0x00),
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, aux_ieee, 0);
    let nwk_bytes = encrypt_nwk_frame(&hdr, &aux, nwk_payload, &NWK_KEY).unwrap();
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
                ack_request: matches!(mac_dst, Addr::Short(s) if s < 0xFFF8),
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

fn build_unsecured_rejoin_req(
    mac_src: Addr,
    old_short: u16,
    device_ieee: u64,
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
        src_addr: old_short,
        radius: 1,
        seq_num: seq,
        dst_ieee: None,
        src_ieee: Some(device_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let mut nwk_bytes = hdr.encode();
    nwk_bytes.extend_from_slice(&build_rejoin_request_cmd(&RejoinRequestCmd { capability }));
    let src_addr_mode = match mac_src {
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
    link_key: &[u8; 16],
    cmd_plaintext: &[u8],
) -> Vec<u8> {
    let aps_hdr = ApsHeader {
        frame_type: ApsFrameType::Command,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: true,
        ack_request,
        extended_header: false,
        dst_endpoint: None,
        group_id: None,
        cluster_id: None,
        profile_id: None,
        src_endpoint: None,
        aps_counter,
        ext_hdr: None,
    }
    .encode();
    // APS Aux: sec_ctrl (0x28 = DataKey + ExtNonce) + fc(4) + src_ieee(8).
    let mut aux = Vec::with_capacity(13);
    let sec_ctrl_wire = 0x20u8; // KeyId=0 (DataKey), ExtNonce=1, SecLvl=0 on wire
    let sec_ctrl_ccm = sec_ctrl_wire | 0x05;
    aux.push(sec_ctrl_wire);
    aux.extend_from_slice(&aps_fc.to_le_bytes());
    aux.extend_from_slice(&src_ieee.to_le_bytes());
    let mut aad = Vec::with_capacity(aps_hdr.len() + aux.len());
    aad.extend_from_slice(&aps_hdr);
    aad.push(sec_ctrl_ccm);
    aad.extend_from_slice(&aps_fc.to_le_bytes());
    aad.extend_from_slice(&src_ieee.to_le_bytes());
    let nonce = build_zigbee_nonce(src_ieee, aps_fc, sec_ctrl_ccm);
    let mut enc = cmd_plaintext.to_vec();
    let mut mic = [0u8; 4];
    ccm_star_encrypt(
        link_key,
        &nonce,
        &aad,
        &mut enc,
        SecurityLevel::EncMic32,
        &mut mic,
    )
    .unwrap();
    let mut out = aps_hdr;
    out.extend_from_slice(&aux);
    out.extend_from_slice(&enc);
    out.extend_from_slice(&mic);
    out
}

fn extract_stream_raw_psdus(frames: &[Vec<u8>]) -> Vec<Vec<u8>> {
    frames
        .iter()
        .filter_map(|f| {
            let sp = decode_spinel_frame(f).ok()?;
            if sp.prop == Some(SpinelProp::StreamRaw) {
                Some(sp.payload.to_vec())
            } else {
                None
            }
        })
        .collect()
}

/// HH1-1: Factory-reset direct awake End Device (`preserve_verified_existing == true`,
/// `rx_on_when_idle == true`) keeps `PendingJoinTimeout.is_direct_end_device == true` so its
/// read-only `End_Device_Timeout_Req` with reset NWK FC is accepted, while a known Router still
/// gets `is_direct_end_device == false`.
#[test]
fn hh1_1_factory_reset_direct_awake_ed_preserves_is_direct_end_device() {
    let mut host = make_host();
    let ed_short = 0x3101u16;
    let ed_ieee = 0x0015_8D00_2901_0001u64;
    let tclk = [0xA1u8; 16];

    // Import verified-TCLK direct awake end device with high incoming NWK FC.
    host.import_backup_device(ed_short, ed_ieee, Some(tclk));
    assert!(host.mark_backup_end_device(ed_short, true));
    // Establish a high incoming NWK FC (500) so a factory-reset FC=1 takes the read-only path.
    let ping = build_secured_nwk_rx(
        Addr::Short(ed_short),
        Addr::Short(COORD_SHORT),
        ed_short,
        COORD_SHORT,
        ed_ieee,
        None,
        NwkFrameType::Data,
        false,
        1,
        500,
        1,
        &ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode(),
    );
    let _ = host.handle_spinel_rx(&ping, 100_000).unwrap();
    let _ = host.tick(100_000);

    // Open permit-join and send a direct awake End Device MAC Association Request (0x88 = RFD + rx_on_when_idle).
    host.permit_join(60, 200_000);
    let _ = host.tick(200_000);
    let assoc = build_mac_assoc_req(ed_ieee, 0x88, 2);
    let _ = host.handle_spinel_rx(&assoc, 250_000).unwrap();
    let _ = host.tick(250_000);

    // Factory-reset ED sends End_Device_Timeout_Req with NWK FC = 1 (< 500).
    let timeout_req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 8,
        end_device_config: 0,
    });
    let rx_timeout = build_secured_nwk_rx(
        Addr::Short(ed_short),
        Addr::Short(COORD_SHORT),
        ed_short,
        COORD_SHORT,
        ed_ieee,
        None,
        NwkFrameType::Command,
        false,
        1,
        1,
        3,
        &timeout_req,
    );
    host.handle_spinel_rx(&rx_timeout, 300_000)
        .expect("HH1-1: factory-reset direct awake ED must keep is_direct_end_device=true");
    let tx = extract_stream_raw_psdus(&host.tick(300_000));
    let has_timeout_rsp = tx.iter().any(|psdu| {
        let Ok(mac) = parse_frame(psdu) else {
            return false;
        };
        let Ok(nwk) = decrypt_nwk_frame(mac.payload, &NWK_KEY, None) else {
            return false;
        };
        nwk.header.frame_ctrl.frame_type == NwkFrameType::Command
            && nwk.payload.first() == Some(&NWK_CMD_END_DEVICE_TIMEOUT_RSP)
    });
    assert!(
        has_timeout_rsp,
        "HH1-1: coordinator must emit End_Device_Timeout_Rsp for factory-reset direct awake ED"
    );
}

/// HH1-2: Factory-reset previously multi-hop SED associating directly with coordinator gets its
/// read-only `End_Device_Timeout_Rsp` queued into `indirect_tx_queue` (delivered on MAC Data Poll),
/// NOT dropped into `immediate_tx` while the SED is asleep.
#[test]
fn hh1_2_read_only_end_device_timeout_rsp_uses_indirect_tx_for_factory_reset_multihop_sed() {
    let mut host = make_host();
    let sed_short = 0x3102u16;
    let sed_ieee = 0x0015_8D00_2902_0002u64;
    let router_short = 0x2001u16;
    let router_ieee = 0x0015_8D00_2902_9999u64;
    let tclk = [0xA2u8; 16];

    // Import router & verified-TCLK SED (previously multi-hop, NOT a direct end_device_child).
    host.import_backup_device(router_short, router_ieee, Some([0xB1; 16]));
    host.import_backup_device(sed_short, sed_ieee, Some(tclk));
    // Establish high incoming NWK FC (500) via router relay.
    let ping = build_secured_nwk_rx(
        Addr::Short(sed_short),
        Addr::Short(COORD_SHORT),
        sed_short,
        COORD_SHORT,
        sed_ieee,
        None,
        NwkFrameType::Data,
        false,
        5,
        500,
        1,
        &ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode(),
    );
    let _ = host.handle_spinel_rx(&ping, 100_000).unwrap();
    let _ = host.tick(100_000);

    // Open permit-join and have factory-reset SED associate directly as sleepy RFD (0x80).
    host.permit_join(60, 200_000);
    let _ = host.tick(200_000);
    let assoc = build_mac_assoc_req(sed_ieee, 0x80, 2);
    let _ = host.handle_spinel_rx(&assoc, 250_000).unwrap();
    let _ = host.tick(250_000);

    // Poll out the Association Response so indirect_tx_queue is empty.
    let poll1 = build_mac_data_req(Addr::Extended(sed_ieee), 3);
    let _ = host.handle_spinel_rx(&poll1, 260_000).unwrap();
    let _ = host.tick(260_000);
    assert_eq!(host.indirect_tx_len(sed_ieee), 0);

    // SED sends read-only End_Device_Timeout_Req with reset NWK FC = 1 (< 500).
    let timeout_req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 8,
        end_device_config: 0,
    });
    let rx_timeout = build_secured_nwk_rx(
        Addr::Short(sed_short),
        Addr::Short(COORD_SHORT),
        sed_short,
        COORD_SHORT,
        sed_ieee,
        None,
        NwkFrameType::Command,
        false,
        1,
        1,
        4,
        &timeout_req,
    );
    host.handle_spinel_rx(&rx_timeout, 300_000).unwrap();

    // Must NOT be emitted immediately over RF; must be queued in indirect_tx_queue!
    let immediate_tx = extract_stream_raw_psdus(&host.tick(300_000));
    assert!(
        immediate_tx.is_empty(),
        "HH1-2: read-only End_Device_Timeout_Rsp must not be sent immediately to sleepy direct PJT"
    );
    assert_eq!(
        host.indirect_tx_len(sed_ieee),
        1,
        "HH1-2: read-only End_Device_Timeout_Rsp must be buffered in indirect_tx_queue"
    );

    // MAC Data Request poll delivers the End_Device_Timeout_Rsp.
    let poll2 = build_mac_data_req(Addr::Short(sed_short), 5);
    let _ = host.handle_spinel_rx(&poll2, 350_000).unwrap();
    let polled_tx = extract_stream_raw_psdus(&host.tick(350_000));
    let has_timeout_rsp = polled_tx.iter().any(|psdu| {
        let Ok(mac) = parse_frame(psdu) else {
            return false;
        };
        let Ok(nwk) = decrypt_nwk_frame(mac.payload, &NWK_KEY, None) else {
            return false;
        };
        nwk.header.frame_ctrl.frame_type == NwkFrameType::Command
            && nwk.payload.first() == Some(&NWK_CMD_END_DEVICE_TIMEOUT_RSP)
    });
    assert!(
        has_timeout_rsp,
        "HH1-2: MAC Data Poll must deliver the buffered End_Device_Timeout_Rsp"
    );
}

/// HH2-1: Displaced multi-hop `Request-Key` (where `src_addr` is currently held by a sleepy direct
/// child) must emit its APS ACK, `Transport-Key` response, and `PendingTclkCmdRetry` retries via
/// `immediate_tx` using `relay_override` — never into the displaced sleepy holder's indirect queue.
#[test]
fn hh2_1_displaced_multihop_request_key_preserves_relay_override_on_tx_ack_and_retry() {
    let mut host = make_host();
    let displaced_short = 0x4444u16;
    let holder_ieee = 0x0015_8D00_2921_0001u64;
    let parent_short = 0x2222u16;
    let parent_ieee = 0x0015_8D00_2921_0002u64;
    let parent_tclk = [0xC1u8; 16];
    let joiner_ieee = 0x0015_8D00_2921_0003u64;

    // Bind sleepy direct child `holder` at 0x4444 (no TCLK so pending_cmd_joiner_ieee triggers).
    host.import_backup_device(displaced_short, holder_ieee, None);
    assert!(host.mark_backup_end_device(displaced_short, false));
    // Register parent router 0x2222 with TCLK.
    host.import_backup_device(parent_short, parent_ieee, Some(parent_tclk));
    host.permit_join(60, 100_000);
    let _ = host.tick(100_000);

    // Parent router sends Update-Device(StandardUnsecuredJoin) for `joiner_ieee` with displaced short 0x4444.
    let upd = UpdateDeviceCommand {
        device_ieee: joiner_ieee,
        device_short: displaced_short,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let upd_aps = build_aps_secured_cmd(1, true, 1, parent_ieee, &parent_tclk, &upd.encode());
    let upd_rx = build_secured_nwk_rx(
        Addr::Short(parent_short),
        Addr::Short(COORD_SHORT),
        parent_short,
        COORD_SHORT,
        parent_ieee,
        Some(parent_ieee),
        NwkFrameType::Data,
        false,
        5,
        1,
        1,
        &upd_aps,
    );
    let _ = host.handle_spinel_rx(&upd_rx, 200_000).unwrap();
    let _ = host.tick(200_000);

    // Joiner sends relayed Request-Key (ack_request = true) from 0x4444 via parent 0x2222.
    let req_key = RequestKeyCommand {
        key_type: 0x04, // TCLK
        partner_ieee: None,
    };
    let req_aps = build_aps_secured_cmd(
        2,
        true,
        1,
        joiner_ieee,
        &ZIGBEE_ALLIANCE_09_KEY,
        &req_key.encode(),
    );
    let req_rx = build_secured_nwk_rx(
        Addr::Short(parent_short),
        Addr::Short(COORD_SHORT),
        displaced_short,
        COORD_SHORT,
        parent_ieee,
        Some(joiner_ieee),
        NwkFrameType::Data,
        false,
        5,
        2,
        2,
        &req_aps,
    );
    let ev = host.handle_spinel_rx(&req_rx, 300_000).unwrap();
    assert!(matches!(
        ev,
        HostEvent::TclkRequested {
            src_addr: 0x4444,
            device_ieee
        } if device_ieee == joiner_ieee
    ));

    // Displaced sleepy holder's indirect_tx_queue MUST remain empty!
    assert_eq!(
        host.indirect_tx_len(holder_ieee),
        0,
        "HH2-1: displaced sleepy holder must never receive joiner's Transport-Key or APS ACK"
    );

    // Both Request-Key APS ACK and Transport-Key must emit immediately via parent_short (0x2222).
    let tx = extract_stream_raw_psdus(&host.tick(300_000));
    assert!(
        tx.len() >= 2,
        "HH2-1: expected APS ACK + Transport-Key via immediate_tx, got {}",
        tx.len()
    );
    for psdu in &tx {
        let mac = parse_frame(psdu).unwrap();
        assert_eq!(
            mac.prefix.dst_addr,
            Addr::Short(parent_short),
            "HH2-1: initial APS ACK and Transport-Key must route via parent_short relay_override"
        );
        let nwk = decrypt_nwk_frame(mac.payload, &NWK_KEY, None).unwrap();
        assert_eq!(nwk.header.dst_addr, displaced_short);
        assert_eq!(
            nwk.header.source_route.as_ref().map(|sr| sr.relays.as_slice()),
            Some([parent_short].as_slice()),
            "HH2-1: source route must contain [parent_short]"
        );
    }

    // Advance past TCLK_CMD_RETRY_INTERVAL_US (1.5 s) -> retry must ALSO emit via parent_short!
    let retry_tx = extract_stream_raw_psdus(&host.tick(300_000 + 2_000_000));
    assert_eq!(
        retry_tx.len(),
        1,
        "HH2-1: PendingTclkCmdRetry must emit retry via immediate_tx"
    );
    assert_eq!(host.indirect_tx_len(holder_ieee), 0);
    let retry_mac = parse_frame(&retry_tx[0]).unwrap();
    assert_eq!(retry_mac.prefix.dst_addr, Addr::Short(parent_short));
    let retry_nwk = decrypt_nwk_frame(retry_mac.payload, &NWK_KEY, None).unwrap();
    assert_eq!(
        retry_nwk
            .header
            .source_route
            .as_ref()
            .map(|sr| sr.relays.as_slice()),
        Some([parent_short].as_slice())
    );
}

/// HH2-2: TCLK-authenticated `Update-Device(TrustCenterRejoin)` uses a dedicated rate-limiter
/// bucket — direct RF unsecured rejoins cannot starve it (preserving GG11-1), yet flooding
/// router-mediated TC rejoins is still bounded by the per-second global cap and per-IEEE cooldown.
#[test]
fn hh2_2_router_tc_rejoin_has_dedicated_rate_limit_bucket() {
    let mut host = make_host();
    let router_short = 0x2220u16;
    let router_ieee = 0x0015_8D00_2922_0001u64;
    let router_tclk = [0xD1u8; 16];
    host.import_backup_device(router_short, router_ieee, Some(router_tclk));

    // Import 4 known devices for TC rejoin tests (permit-join closed).
    let devs: [(u16, u64); 4] = [
        (0x3201, 0x0015_8D00_2922_1001),
        (0x3202, 0x0015_8D00_2922_1002),
        (0x3203, 0x0015_8D00_2922_1003),
        (0x3204, 0x0015_8D00_2922_1004),
    ];
    for &(s, i) in &devs {
        host.import_backup_device(s, i, Some([0xD2; 16]));
    }

    // 1. Saturate the unsecured rejoin bucket (2/s while closed) with direct RF unsecured rejoins.
    let now = 1_000_000u64;
    for idx in 0..2u16 {
        let rj = build_unsecured_rejoin_req(
            Addr::Short(0x5000 + idx),
            0x5000 + idx,
            0x0015_8D00_DEAD_0001 + u64::from(idx),
            0x88,
            (idx + 1) as u8,
        );
        let _ = host.handle_spinel_rx(&rj, now + u64::from(idx) * 1_000);
    }

    // 2. TCLK-authenticated router Update-Device(TrustCenterRejoin) in the SAME second still succeeds!
    let mut send_router_tc_rejoin = |dev_short: u16, dev_ieee: u64, fc: u32, ts: u64| {
        let upd = UpdateDeviceCommand {
            device_ieee: dev_ieee,
            device_short: dev_short,
            status: UpdateDeviceStatus::TrustCenterRejoin,
        };
        let aps = build_aps_secured_cmd(fc as u8, false, fc, router_ieee, &router_tclk, &upd.encode());
        let rx = build_secured_nwk_rx(
            Addr::Short(router_short),
            Addr::Short(COORD_SHORT),
            router_short,
            COORD_SHORT,
            router_ieee,
            Some(router_ieee),
            NwkFrameType::Data,
            false,
            5,
            fc,
            fc as u8,
            &aps,
        );
        host.handle_spinel_rx(&rx, ts).unwrap()
    };

    assert!(
        matches!(
            send_router_tc_rejoin(devs[0].0, devs[0].1, 1, now + 10_000),
            HostEvent::UpdateDevice { .. }
        ),
        "HH2-2 / GG11-1: saturated unsecured-rejoin bucket must not starve TCLK-authenticated router"
    );
    // Same IEEE within 15s cooldown is throttled.
    assert_eq!(
        send_router_tc_rejoin(devs[0].0, devs[0].1, 2, now + 20_000),
        HostEvent::IgnoredMacFrame(FrameType::Data),
        "HH2-2: repeat router TC rejoin for same IEEE within 15s cooldown must be throttled"
    );
    // Second distinct IEEE within same 1s window succeeds (closed cap = 2/s).
    assert!(matches!(
        send_router_tc_rejoin(devs[1].0, devs[1].1, 3, now + 30_000),
        HostEvent::UpdateDevice { .. }
    ));
    // Third distinct IEEE within same 1s window is throttled by the dedicated router bucket!
    assert_eq!(
        send_router_tc_rejoin(devs[2].0, devs[2].1, 4, now + 40_000),
        HostEvent::IgnoredMacFrame(FrameType::Data),
        "HH2-2: >2/s router TC rejoins while closed must be throttled"
    );
    // After 1s window expires, next distinct IEEE succeeds again.
    assert!(matches!(
        send_router_tc_rejoin(devs[3].0, devs[3].1, 5, now + 1_100_000),
        HostEvent::UpdateDevice { .. }
    ));
}

/// HH2-3: A relayed APS Command whose `mac_src` is `Addr::Extended(router_ieee)` (where
/// `router_ieee` is bound to `router_short != nwk.src_addr`) must NOT be treated as a direct hop
/// from `router_ieee`; it resolves to the pending joiner at `nwk.src_addr`.
#[test]
fn hh2_3_relayed_extended_mac_src_not_treated_as_direct_hop() {
    let mut host = make_host();
    let router_short = 0x2223u16;
    let router_ieee = 0x0015_8D00_2923_0001u64;
    let router_tclk = [0xE1u8; 16];
    let joiner_short = 0x3333u16;
    let joiner_ieee = 0x0015_8D00_2923_0002u64;

    host.import_backup_device(router_short, router_ieee, Some(router_tclk));
    host.permit_join(60, 100_000);
    let _ = host.tick(100_000);

    // Router announces joiner_ieee at joiner_short via Update-Device(StandardUnsecuredJoin).
    let upd = UpdateDeviceCommand {
        device_ieee: joiner_ieee,
        device_short: joiner_short,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let upd_aps = build_aps_secured_cmd(1, false, 1, router_ieee, &router_tclk, &upd.encode());
    let upd_rx = build_secured_nwk_rx(
        Addr::Short(router_short),
        Addr::Short(COORD_SHORT),
        router_short,
        COORD_SHORT,
        router_ieee,
        Some(router_ieee),
        NwkFrameType::Data,
        false,
        5,
        1,
        1,
        &upd_aps,
    );
    let _ = host.handle_spinel_rx(&upd_rx, 200_000).unwrap();
    let _ = host.tick(200_000);

    // Joiner sends APS-secured Request-Key with ExtNonce=0 (no nwk_src_ieee, no aps_aux_source_ieee)
    // relayed by router using Addr::Extended(router_ieee) as mac_src!
    let req_key = RequestKeyCommand {
        key_type: 0x04,
        partner_ieee: None,
    };
    let aps_hdr = ApsHeader {
        frame_type: ApsFrameType::Command,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: true,
        ack_request: false,
        extended_header: false,
        dst_endpoint: None,
        group_id: None,
        cluster_id: None,
        profile_id: None,
        src_endpoint: None,
        aps_counter: 2,
        ext_hdr: None,
    }
    .encode();
    let aps_fc = 1u32;
    let sec_ctrl_wire = 0x00u8; // DataKey, ExtNonce = 0
    let sec_ctrl_ccm = sec_ctrl_wire | 0x05;
    let mut aad = Vec::with_capacity(aps_hdr.len() + 5);
    aad.extend_from_slice(&aps_hdr);
    aad.push(sec_ctrl_ccm);
    aad.extend_from_slice(&aps_fc.to_le_bytes());
    let nonce = build_zigbee_nonce(joiner_ieee, aps_fc, sec_ctrl_ccm);
    let mut enc = req_key.encode();
    let mut mic = [0u8; 4];
    ccm_star_encrypt(
        &ZIGBEE_ALLIANCE_09_KEY,
        &nonce,
        &aad,
        &mut enc,
        SecurityLevel::EncMic32,
        &mut mic,
    )
    .unwrap();
    let mut aps = aps_hdr;
    aps.push(sec_ctrl_wire);
    aps.extend_from_slice(&aps_fc.to_le_bytes());
    aps.extend_from_slice(&enc);
    aps.extend_from_slice(&mic);
    let rx = build_secured_nwk_rx(
        Addr::Extended(router_ieee),
        Addr::Short(COORD_SHORT),
        joiner_short,
        COORD_SHORT,
        router_ieee,
        None,
        NwkFrameType::Data,
        false,
        5,
        2,
        2,
        &aps,
    );
    let ev = host.handle_spinel_rx(&rx, 300_000).unwrap();
    assert_eq!(
        ev,
        HostEvent::TclkRequested {
            src_addr: joiner_short,
            device_ieee: joiner_ieee,
        },
        "HH2-3: relayed Addr::Extended(router_ieee) must resolve to pending joiner_ieee, not router_ieee"
    );
}

/// HH5-1: A cluster-specific `ColorControl` command in the unicast queue acts as an ordering
/// barrier for `LevelControl` coalescing so a later `MoveToLevel` never overwrites an earlier one
/// across an intervening `MoveToColorTemperature`.
#[test]
fn hh5_1_color_control_cluster_specific_is_barrier_for_level_control() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let dst = 0x2001u16;
    // 1. MoveToLevel(50) on LevelControl (cluster 0x0008, cmd 0x00).
    shaper
        .enqueue_unicast_with_options(
            dst,
            1,
            1,
            CLUSTER_LEVEL_CONTROL,
            PROFILE_HA,
            false,
            30,
            vec![0x01, 1, 0x00, 50, 0x0A, 0x00],
        )
        .unwrap();
    // 2. MoveToColorTemperature on ColorControl (cluster 0x0300, cmd 0x0A).
    shaper
        .enqueue_unicast_with_options(
            dst,
            1,
            1,
            CLUSTER_COLOR_CONTROL,
            PROFILE_HA,
            false,
            30,
            vec![0x01, 2, 0x0A, 0xFA, 0x00, 0x0A, 0x00],
        )
        .unwrap();
    // 3. MoveToLevel(200) on LevelControl — must NOT coalesce into #1 across #2!
    shaper
        .enqueue_unicast_with_options(
            dst,
            1,
            1,
            CLUSTER_LEVEL_CONTROL,
            PROFILE_HA,
            false,
            30,
            vec![0x01, 3, 0x00, 200, 0x0A, 0x00],
        )
        .unwrap();

    let mut emitted = Vec::new();
    let mut t = 1_000_000u64;
    for _ in 0..10 {
        for tx in shaper.tick(t) {
            if let ScheduledTx::Unicast(u) = tx {
                emitted.push((u.cluster_id, u.payload));
            }
        }
        t += 100_000;
    }
    assert_eq!(
        emitted.len(),
        3,
        "HH5-1: all 3 commands (Level -> Color -> Level) must emit without coalescing across ColorControl"
    );
    assert_eq!(emitted[0].0, CLUSTER_LEVEL_CONTROL);
    assert_eq!(emitted[0].1[3], 50);
    assert_eq!(emitted[1].0, CLUSTER_COLOR_CONTROL);
    assert_eq!(emitted[2].0, CLUSTER_LEVEL_CONTROL);
    assert_eq!(emitted[2].1[3], 200);
}

/// HH7-2: `GpReplayTable::seed_last_fc_ep_with_key_type` upgrading a shared-key entry to an
/// individual-key entry resets `last_fc` to the authentic lower individual FC instead of keeping
/// a stale/spoofed higher shared-key FC.
#[test]
fn hh7_2_gp_replay_seed_upgrades_shared_to_individual_without_stale_fc() {
    let mut table = GpReplayTable::new();
    let src_id = 0x1234_5678u32;
    // Attacker or stale shared-key entry seeded at high FC = 5000.
    table.seed_last_fc_ep_with_key_type(GpAppId::SrcId, u64::from(src_id), 0, 5000, false);
    assert_eq!(table.get_last_fc(GpAppId::SrcId, u64::from(src_id)), Some(5000));
    assert!(!table.has_individual_ep(GpAppId::SrcId, u64::from(src_id), 0));

    // Authentic individual-key provisioning seeds lower FC = 10 -> must replace stale shared FC!
    table.seed_last_fc_ep_with_key_type(GpAppId::SrcId, u64::from(src_id), 0, 10, true);
    assert_eq!(
        table.get_last_fc(GpAppId::SrcId, u64::from(src_id)),
        Some(10),
        "HH7-2: shared->individual upgrade must replace stale shared-key last_fc"
    );
    assert!(table.has_individual_ep(GpAppId::SrcId, u64::from(src_id), 0));

    // Subsequent individual-key frame at FC = 11 must be accepted.
    let frame = GpFrame {
        nwk_fcf: 0,
        frame_type: GpFrameType::Data,
        ext_nwk_fcf_present: true,
        auto_commissioning: false,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        security_key: true,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: Some(src_id),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: Some(11),
        command_id: 0x20,
        command_payload: &[],
        mic: None,
        payload_offset: 0,
    };
    table
        .check_frame_with_key_type(&frame, true)
        .expect("HH7-2: individual-key frame with FC=11 must pass after shared->individual upgrade");
}

/// HH11-1: `rejoin_poll_aliases` enforces a strict 1-per-IEEE limit (even when `permit_open` or
/// `is_denied`), and when full a known/non-denied device evicts a denied-only alias.
#[test]
fn hh11_1_rejoin_poll_aliases_strict_1_per_ieee_and_denied_eviction() {
    let mut host = make_host();
    // 1. Strict 1-per-IEEE limit even with permit_join open (while first alias is still active).
    host.permit_join(60, 100_000);
    let _ = host.tick(100_000);
    let ieee_dup = 0x0015_8D00_2911_0001u64;
    host.import_backup_device(0x3000, ieee_dup, Some([0x44; 16]));
    let mut inserted_shorts = Vec::new();
    for (idx, &old_short) in [0x4101u16, 0x4102u16].iter().enumerate() {
        let rx = build_unsecured_rejoin_req(
            Addr::Short(old_short),
            old_short,
            ieee_dup,
            0x80, // sleepy RFD
            (idx + 1) as u8,
        );
        // 5.1s apart: > 5s open cooldown, < 7.68s indirect persistence time so 0x4101 is still active.
        let ts = 200_000 + (idx as u64) * 5_100_000;
        let _ = host.handle_spinel_rx(&rx, ts);
        for f in host.tick(ts) {
            if let Ok(sp) = decode_spinel_frame(&f) {
                if sp.cmd == SpinelCmd::PropValueInsert
                    && sp.prop == Some(SpinelProp::MacSrcMatchShortEntries)
                    && sp.payload.len() == 2
                {
                    let s = u16::from_le_bytes([sp.payload[0], sp.payload[1]]);
                    if matches!(s, 0x4101 | 0x4102) {
                        inserted_shorts.push(s);
                    }
                }
            }
        }
    }
    assert_eq!(
        inserted_shorts,
        vec![0x4101],
        "HH11-1: single device_ieee must hold at most 1 active rejoin_poll_alias"
    );

    // 2. Denied-alias eviction when MAX_REJOIN_POLL_ALIASES (8) is full and a known device rejoins.
    let mut host2 = make_host();
    let known_short = 0x3500u16;
    let known_ieee = 0x0015_8D00_2911_9999u64;
    host2.import_backup_device(known_short, known_ieee, Some([0x55; 16]));
    assert!(host2.mark_backup_end_device(known_short, false));

    // Fill all 8 alias slots with denied unknown sleepy devices (permit_join closed).
    // Space by 1s every 2 devices to stay within the 2/s closed global rejoin rate limit,
    // and within the 7.68s indirect TX persistence window (8 devices -> 4s total).
    for idx in 0..8u16 {
        let old_short = 0x5100 + idx;
        let unknown_ieee = 0x0015_8D00_2911_1000 + u64::from(idx);
        let ts = 1_000_000 + u64::from(idx / 2) * 1_100_000 + u64::from(idx % 2) * 10_000;
        let rx = build_unsecured_rejoin_req(
            Addr::Short(old_short),
            old_short,
            unknown_ieee,
            0x80,
            (idx + 1) as u8,
        );
        let _ = host2.handle_spinel_rx(&rx, ts);
        let _ = host2.tick(ts);
    }

    // Now the known sleepy device rejoins using a different old_short (0x5200) at t = 5.5s.
    let ts_known = 5_500_000u64;
    let known_old_short = 0x5200u16;
    let rx_known = build_unsecured_rejoin_req(
        Addr::Short(known_old_short),
        known_old_short,
        known_ieee,
        0x80,
        20,
    );
    let _ = host2.handle_spinel_rx(&rx_known, ts_known).unwrap();
    let emitted = host2.tick(ts_known);
    let removed_denied = emitted.iter().any(|f| {
        decode_spinel_frame(f).ok().is_some_and(|sp| {
            sp.cmd == SpinelCmd::PropValueRemove
                && sp.prop == Some(SpinelProp::MacSrcMatchShortEntries)
                && sp.payload.len() == 2
                && (0x5100..0x5108).contains(&u16::from_le_bytes([sp.payload[0], sp.payload[1]]))
        })
    });
    let inserted_known = emitted.iter().any(|f| {
        decode_spinel_frame(f).ok().is_some_and(|sp| {
            sp.cmd == SpinelCmd::PropValueInsert
                && sp.prop == Some(SpinelProp::MacSrcMatchShortEntries)
                && sp.payload == known_old_short.to_le_bytes()
        })
    });
    assert!(
        removed_denied && inserted_known,
        "HH11-1: known device rejoin must evict a denied-only poll alias and insert its own alias"
    );
}

/// HH11-2: Untrusted (unknown & unbound `aux.source_ieee`) broadcasts/multicasts are dropped when
/// `permit_join` is closed, capped at 4 BTT entries without relay/sleepy buffering when open, and
/// evictable by trusted senders.
#[test]
fn hh11_2_incoming_btt_drops_untrusted_when_closed_and_caps_when_open() {
    let mut host = make_host();
    let trusted_short = 0x2601u16;
    let trusted_ieee = 0x0015_8D00_2912_0001u64;
    host.import_backup_device(trusted_short, trusted_ieee, None);

    let aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();

    // 1. Permit-join CLOSED: untrusted broadcast and multicast are dropped immediately.
    let untrusted_bcast = build_secured_nwk_rx(
        Addr::Short(0x6001),
        Addr::Short(0xFFFF),
        0x6001,
        NWK_BROADCAST_ALL,
        0x0015_8D00_BAD0_0001,
        None,
        NwkFrameType::Data,
        false,
        5,
        1,
        1,
        &aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&untrusted_bcast, 100_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data),
        "HH11-2: untrusted broadcast must be dropped when permit_join is closed"
    );
    let untrusted_mcast = build_secured_nwk_rx(
        Addr::Short(0x6002),
        Addr::Short(0xFFFF),
        0x6002,
        0x1234,
        0x0015_8D00_BAD0_0002,
        None,
        NwkFrameType::Data,
        true,
        5,
        1,
        2,
        &aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&untrusted_mcast, 110_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data),
        "HH11-2: untrusted multicast must be dropped when permit_join is closed"
    );
    assert!(extract_stream_raw_psdus(&host.tick(100_000 + 64_000)).is_empty());

    // 2. Permit-join OPEN: untrusted broadcasts are capped at 4 BTT slots and NEVER relayed.
    host.permit_join(60, 200_000);
    let _ = host.tick(200_000);
    let mut accepted_untrusted = 0usize;
    for i in 0..8u16 {
        let rx = build_secured_nwk_rx(
            Addr::Short(0x6100 + i),
            Addr::Short(0xFFFF),
            0x6100 + i,
            NWK_BROADCAST_RX_ON_IDLE,
            0x0015_8D00_BAD1_0000 + u64::from(i),
            None,
            NwkFrameType::Data,
            false,
            5,
            1,
            (10 + i) as u8,
            &aps,
        );
        if !matches!(
            host.handle_spinel_rx(&rx, 250_000 + u64::from(i) * 1_000)
                .unwrap(),
            HostEvent::IgnoredMacFrame(_)
        ) {
            accepted_untrusted += 1;
        }
    }
    assert_eq!(
        accepted_untrusted, 4,
        "HH11-2: untrusted broadcasts while permit_join is open must be capped at 4"
    );
    assert!(
        extract_stream_raw_psdus(&host.tick(250_000 + 100_000)).is_empty(),
        "HH11-2: untrusted broadcasts must not enqueue delayed_broadcast_relays"
    );

    // Trusted sender broadcast still succeeds and IS relayed!
    let trusted_rx = build_secured_nwk_rx(
        Addr::Short(trusted_short),
        Addr::Short(0xFFFF),
        trusted_short,
        NWK_BROADCAST_RX_ON_IDLE,
        trusted_ieee,
        None,
        NwkFrameType::Data,
        false,
        5,
        1,
        99,
        &aps,
    );
    assert!(matches!(
        host.handle_spinel_rx(&trusted_rx, 400_000).unwrap(),
        HostEvent::ZclFrame { src_addr, .. } if src_addr == trusted_short
    ));
    assert_eq!(
        extract_stream_raw_psdus(&host.tick(400_000 + 64_000)).len(),
        1,
        "HH11-2: trusted sender broadcast must still be relayed"
    );
}
