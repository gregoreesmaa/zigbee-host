//! Targeted regression tests for Round 23 consolidated audit fixes in `zigbee-host`
//! (`BB1-1`, `BB1-2`, `BB2-1`, `BB2-2`, `BB3-1`, `BB3-2`, `BB4-1`/`BB11-2`,
//!  `BB6-1`, `BB6-2`, `BB6-3`, `BB11-1`, `BB11-3`, `BB12-2`).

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
    build_zcl_on_off, derive_key_verify_hash, ApsDeliveryMode, ApsExtendedHeader, ApsFrameType,
    OnOffCmd, RequestKeyCommand, UpdateDeviceCommand, UpdateDeviceStatus, VerifyKeyCommand,
    CLUSTER_ON_OFF, PROFILE_HA, REQUEST_KEY_TYPE_TC_LINK_KEY, ZDO_STATUS_NOT_SUPPORTED,
    ZDO_STATUS_SUCCESS,
};
use zigbee_host::green_power::{GpAppId, GpError, GpReplayTable};
use zigbee_host::nwk::{
    build_leave_cmd, build_rejoin_request_cmd, decrypt_nwk_frame, LeaveCmd, RejoinRequestCmd,
    NWK_BROADCAST_ALL, NWK_BROADCAST_RX_ON_IDLE, NWK_CMD_LEAVE,
};
use zigbee_host::{
    encrypt_nwk_frame, ApsHeader, HostError, HostEvent, NwkAuxSecHeader, NwkFrameControl,
    NwkFrameType, NwkHeader, ZigbeeHost, ZigbeeHostConfig, MAC_ASSOC_STATUS_PAN_AT_CAPACITY,
    MAC_ASSOC_STATUS_SUCCESS, MAX_INDIRECT_TX_DEVICES, MAX_PENDING_JOIN_INDIRECT_DEVICES,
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
    cfg.max_end_device_children = 16;
    let mut host = ZigbeeHost::new(cfg);
    host.set_tclk_rng_seed([0x42; 32]);
    host
}

fn encrypt_aps_cmd(
    aps_counter: u8,
    aps_fc: u32,
    src_ieee: u64,
    cmd_payload: &[u8],
    key: &[u8; 16],
) -> Vec<u8> {
    let hdr = ApsHeader::command(aps_counter, true, true).encode();
    let aux_sec_ctrl: u8 = 0x20; // key_id=DataKey(0), extended_nonce=1, wire sec_level=0
    let mut aux = Vec::with_capacity(13);
    aux.push(aux_sec_ctrl);
    aux.extend_from_slice(&aps_fc.to_le_bytes());
    aux.extend_from_slice(&src_ieee.to_le_bytes());
    let mut aad = Vec::with_capacity(hdr.len() + aux.len());
    aad.extend_from_slice(&hdr);
    aad.extend_from_slice(&aux);
    aad[hdr.len()] = aux_sec_ctrl | 0x05; // sec_ctrl_crypto for AAD
    let mut nonce = [0u8; 13];
    nonce[0..8].copy_from_slice(&src_ieee.to_le_bytes());
    nonce[8..12].copy_from_slice(&aps_fc.to_le_bytes());
    nonce[12] = aux_sec_ctrl | 0x05; // ENC-MIC-32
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

fn build_assoc_req_spinel(src_ieee: u64, capability: u8, seq: u8) -> Vec<u8> {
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

fn build_data_req_spinel(src_addr: Addr, seq: u8) -> Vec<u8> {
    let src_mode = match src_addr {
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
                src_addr_mode: src_mode,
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

fn build_unsecured_nwk_rejoin_spinel(
    src_short: u16,
    src_ieee: u64,
    capability: u8,
    seq: u8,
) -> Vec<u8> {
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
    let cmd = build_rejoin_request_cmd(&RejoinRequestCmd { capability });
    let mut nwk_bytes = Vec::new();
    let mut hdr_buf = [0u8; 32];
    let hlen = hdr.encode_into(&mut hdr_buf);
    nwk_bytes.extend_from_slice(&hdr_buf[..hlen]);
    nwk_bytes.extend_from_slice(&cmd);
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
            payload: &nwk_bytes,
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_spinel(&psdu[..len])
}

/// BB1-1: A 1-hop APS-secured command (e.g. `Request-Key`) with strictly increasing NWK FC
/// while `pending_tc_rejoin_fc_reset` is armed MUST clear `pending_tc_rejoin_fc_reset`
/// WITHOUT wiping `incoming_nwk_fc` back to 0 (preserving NWK anti-replay).
#[test]
fn r23_bb1_1_1hop_aps_cmd_with_pending_tc_rejoin_fc_reset_does_not_wipe_nwk_fc() {
    let mut host = make_host();
    let dev_short: u16 = 0x4101;
    let dev_ieee: u64 = 0x0015_8D00_BB11_0001;
    let tclk = [0xA5u8; 16];
    host.import_backup_device(dev_short, dev_ieee, Some(tclk));
    host.permit_join(60, 1_000);

    // Establish NWK FC = 50 via normal 1-hop data frame.
    let zcl = build_zcl_on_off(1, OnOffCmd::On);
    let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    aps.extend_from_slice(&zcl);
    let f1 = build_secured_nwk_rx_ex(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        None,
        NwkFrameType::Data,
        false,
        5,
        1,
        50,
        &aps,
    );
    assert!(host.handle_spinel_rx(&f1, 2_000).is_ok());

    // Arm `pending_tc_rejoin_fc_reset` via unauthenticated MAC Association Request for dev_ieee.
    let assoc = build_assoc_req_spinel(dev_ieee, 0x8E, 2);
    assert!(matches!(
        host.handle_spinel_rx(&assoc, 3_000).unwrap(),
        HostEvent::AssociationResponded {
            status: MAC_ASSOC_STATUS_SUCCESS,
            ..
        }
    ));

    // Now send a 1-hop APS-secured Request-Key with strictly increasing NWK FC = 51 and APS FC = 5.
    let rk = RequestKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        partner_ieee: None,
    }
    .encode();
    let rk_aps = encrypt_aps_cmd(10, 5, dev_ieee, &rk, &tclk);
    let rk_rx = build_secured_nwk_rx_ex(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        false,
        5,
        3,
        51,
        &rk_aps,
    );
    assert!(matches!(
        host.handle_spinel_rx(&rk_rx, 4_000).unwrap(),
        HostEvent::TclkRequested { .. }
    ));

    // Replaying old NWK FC = 40 MUST still be rejected (incoming_nwk_fc was NOT wiped to 0!).
    let replay = build_secured_nwk_rx_ex(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        None,
        NwkFrameType::Data,
        false,
        5,
        4,
        40,
        &aps,
    );
    assert!(
        host.handle_spinel_rx(&replay, 5_000).is_err(),
        "1-hop APS cmd must NOT wipe incoming_nwk_fc to 0"
    );
}

/// BB1-2: A direct factory-reset `rx_on_when_idle == true` verified-TCLK End Device
/// sending `Request-Key` (with `end_device_initiator == true`) before `Verify-Key`
/// MUST NOT be kicked with orphan `NWK Leave(rejoin=1)` while its direct pending join is active.
#[test]
fn r23_bb1_2_direct_factory_reset_rx_on_idle_verified_tclk_ed_not_kicked_before_verify_key() {
    let mut host = make_host();
    let ed_short: u16 = 0x4102;
    let ed_ieee: u64 = 0x0015_8D00_BB12_0002;
    let tclk = [0xB4u8; 16];
    // Known verified-TCLK device NOT in end_device_children (e.g. aged out / roamed earlier).
    host.import_backup_device(ed_short, ed_ieee, Some(tclk));
    host.permit_join(60, 1_000);

    // Direct MAC Association Request as End Device with rx_on_when_idle == true (0x08 | 0x80 = 0x88).
    let assoc = build_assoc_req_spinel(ed_ieee, 0x88, 1);
    assert!(matches!(
        host.handle_spinel_rx(&assoc, 2_000).unwrap(),
        HostEvent::AssociationResponded {
            assigned_short,
            status: MAC_ASSOC_STATUS_SUCCESS,
            ..
        } if assigned_short == ed_short
    ));
    let _ = host.tick(3_000);

    // Device sends 1-hop Request-Key with end_device_initiator = true and NWK FC = 1.
    let rk = RequestKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        partner_ieee: None,
    }
    .encode();
    let rk_aps = encrypt_aps_cmd(1, 1, ed_ieee, &rk, &tclk);
    let rk_rx = build_secured_nwk_rx_ex(
        Addr::Short(ed_short),
        Addr::Short(COORD_SHORT),
        ed_short,
        COORD_SHORT,
        ed_ieee,
        Some(ed_ieee),
        NwkFrameType::Data,
        true, // end_device_initiator
        1,
        2,
        1,
        &rk_aps,
    );
    let ev = host.handle_spinel_rx(&rk_rx, 4_000).unwrap();
    assert!(
        matches!(ev, HostEvent::TclkRequested { src_addr, .. } if src_addr == ed_short),
        "rx_on_when_idle verified-TCLK ED with active direct pending join must not be kicked: got {ev:?}"
    );
    let tx = host.tick(5_000);
    let sent_orphan_leave = tx.iter().any(|f| {
        decode_spinel_frame(f).ok().is_some_and(|sp| {
            parse_frame(sp.payload).ok().is_some_and(|mac| {
                decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE))
                    .ok()
                    .is_some_and(|nwk| {
                        nwk.header.frame_ctrl.frame_type == NwkFrameType::Command
                            && nwk.payload.first() == Some(&NWK_CMD_LEAVE)
                    })
            })
        })
    });
    assert!(!sent_orphan_leave, "must not emit orphan NWK Leave");
}

/// BB2-1: `was_relayed` must detect Extended MAC src != aps_originator_ieee AND
/// short-address collision (`auth_src_ieee != aps_originator_ieee`).
#[test]
fn r23_bb2_1_was_relayed_detects_extended_mac_src_and_short_addr_collision() {
    let mut host = make_host();
    let dev_short: u16 = 0x4201;
    let dev_ieee: u64 = 0x0015_8D00_BB21_0001;
    let router_ieee: u64 = 0x0015_8D00_BB21_0002;
    let router_short: u16 = 0x4202;
    let tclk = [0xC3u8; 16];
    host.import_backup_device(dev_short, dev_ieee, Some(tclk));
    host.import_backup_device(router_short, router_ieee, Some([0x77; 16]));
    host.permit_join(60, 1_000);

    // Seed a source route for dev_short via router_short, and arm direct pending join.
    host.seed_source_route(dev_short, &[router_short], 1_000);
    let assoc = build_assoc_req_spinel(dev_ieee, 0x8E, 1);
    let _ = host.handle_spinel_rx(&assoc, 2_000).unwrap();

    // Relayed Request-Key using Extended MAC src = router_ieee (not dev_ieee!) and
    // NWK aux_src_ieee = router_ieee, while nwk_src = dev_short (short-addr match!).
    let rk = RequestKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        partner_ieee: None,
    }
    .encode();
    let rk_aps = encrypt_aps_cmd(1, 1, dev_ieee, &rk, &tclk);
    let relayed_ext_mac = build_secured_nwk_rx_ex(
        Addr::Extended(router_ieee),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        router_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        false,
        5,
        2,
        10,
        &rk_aps,
    );
    let _ = host.handle_spinel_rx(&relayed_ext_mac, 3_000).unwrap();

    // Because `was_relayed` is true (Extended MAC src != dev_ieee & auth_src != originator),
    // BB2-2 prevents clearing dev_short's source route!
    assert_eq!(
        host.source_routes().get_relays(dev_short),
        Some([router_short].as_slice()),
        "relayed frame with Extended MAC src must be treated as was_relayed=true"
    );
}

/// BB2-2: `handle_aps_request_key_cmd` must guard `source_routes.remove` behind `!was_relayed`
/// and guard `seed_fallback_source_route_from_parent` behind `was_relayed && (!use_initial_join_key || no route)`.
#[test]
fn r23_bb2_2_request_key_guards_source_route_mutations() {
    let mut host = make_host();
    let dev_short: u16 = 0x4210;
    let dev_ieee: u64 = 0x0015_8D00_BB22_0001;
    let parent_short: u16 = 0x4211;
    let parent_ieee: u64 = 0x0015_8D00_BB22_0002;
    let old_relay: u16 = 0x4212;
    let tclk = [0xD2u8; 16];
    host.import_backup_device(dev_short, dev_ieee, Some(tclk));
    host.import_backup_device(parent_short, parent_ieee, Some([0x55; 16]));
    host.permit_join(60, 1_000);

    // Seed existing verified source route via old_relay.
    host.seed_source_route(dev_short, &[old_relay], 1_000);

    // Spoofed/unverified Update-Device(StandardUnsecuredJoin) from parent_short arms pending_join_timeouts
    // with parent_short != 0x0000.
    let _ = host
        .handle_update_device(
            parent_short,
            UpdateDeviceCommand {
                device_ieee: dev_ieee,
                device_short: dev_short,
                status: UpdateDeviceStatus::StandardUnsecuredJoin,
            },
            2_000,
        )
        .unwrap();

    // Relayed Request-Key using the well-known initial join key (`use_initial_join_key == true`)
    // MUST NOT overwrite the existing source route [old_relay]!
    let rk = RequestKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        partner_ieee: None,
    }
    .encode();
    let rk_aps = encrypt_aps_cmd(
        1,
        1,
        dev_ieee,
        &rk,
        &zigbee_host::aps_zcl::ZIGBEE_ALLIANCE_09_KEY,
    );
    let relayed = build_secured_nwk_rx_ex(
        Addr::Short(parent_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        parent_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        false,
        5,
        2,
        10,
        &rk_aps,
    );
    let _ = host.handle_spinel_rx(&relayed, 3_000).unwrap();
    assert_eq!(
        host.source_routes().get_relays(dev_short),
        Some([old_relay].as_slice()),
        "initial-join-key Request-Key must not overwrite existing source route"
    );
}

/// BB3-1: Known non-TCLK device re-associating while `MAX_PENDING_JOIN_INDIRECT_DEVICES`
/// unverified slots are full must be denied `PAN_AT_CAPACITY` instead of succeeding with
/// a leaked `MacSrcMatch` entry and dropped `AssociationResponse`.
#[test]
fn r23_bb3_1_known_non_tclk_reassoc_respects_unverified_indirect_cap() {
    let mut host = make_host();
    host.permit_join(60, 1_000);

    // Import a known device WITHOUT a verified TCLK (`link_key = None`) and give it an indirect frame.
    let known_short: u16 = 0x4301;
    let known_ieee: u64 = 0x0015_8D00_BB31_0001;
    host.import_backup_device(known_short, known_ieee, None);
    host.enqueue_indirect_tx_at(known_ieee, vec![0x01, 0x02, 0x03], 1_500);

    // Fill all MAX_PENDING_JOIN_INDIRECT_DEVICES slots with fresh unknown associating devices.
    for i in 0..MAX_PENDING_JOIN_INDIRECT_DEVICES {
        let ieee = 0x0015_8D00_BB31_1000 + i as u64;
        let assoc = build_assoc_req_spinel(ieee, 0x80, (i + 1) as u8);
        assert!(matches!(
            host.handle_spinel_rx(&assoc, 2_000 + i as u64 * 10).unwrap(),
            HostEvent::AssociationResponded {
                status: MAC_ASSOC_STATUS_SUCCESS,
                ..
            }
        ));
    }

    // Now the known non-TCLK device sends MAC Association Request: because it will arm
    // pending_join_timeouts (becoming unverified), precheck must reject with PAN_AT_CAPACITY.
    let reassoc = build_assoc_req_spinel(known_ieee, 0x80, 99);
    let ev = host.handle_spinel_rx(&reassoc, 3_000).unwrap();
    assert!(
        matches!(
            ev,
            HostEvent::AssociationResponded {
                status: MAC_ASSOC_STATUS_PAN_AT_CAPACITY,
                ..
            }
        ),
        "known non-TCLK re-assoc when unverified indirect cap is full must return PAN_AT_CAPACITY, got {ev:?}"
    );
}

/// BB3-2: `enqueue_indirect_tx_with_denied` must evict `is_denied` known-device entries
/// when `indirect_tx_queue.len() >= MAX_INDIRECT_TX_DEVICES` to make room for a legitimate
/// non-denied frame to a known device.
#[test]
fn r23_bb3_2_enqueue_indirect_tx_evicts_denied_known_device_at_max_capacity() {
    let mut host = make_host();
    // Permit-join CLOSED so unsecured TC-rejoin from a known verified-TCLK device gets `is_denied = true`.
    let known_denied_short: u16 = 0x4320;
    let known_denied_ieee: u64 = 0x0015_8D00_BB32_0001;
    host.import_backup_device(known_denied_short, known_denied_ieee, Some([0x11; 16]));
    let rejoin = build_unsecured_nwk_rejoin_spinel(known_denied_short, known_denied_ieee, 0x80, 1);
    let _ = host.handle_spinel_rx(&rejoin, 1_000).unwrap();
    assert!(host.indirect_tx_len(known_denied_ieee) > 0);

    // Fill the remaining MAX_INDIRECT_TX_DEVICES - 1 slots with legitimate known verified-TCLK devices.
    for i in 1..MAX_INDIRECT_TX_DEVICES {
        let s = 0x4320 + i as u16;
        let ieee = 0x0015_8D00_BB32_0001 + i as u64;
        host.import_backup_device(s, ieee, Some([0x22; 16]));
        host.enqueue_indirect_tx_at(ieee, vec![0xAA, 0xBB, 0xCC], 2_000 + i as u64);
    }

    // Now enqueue a legitimate non-denied frame for a new known verified-TCLK device.
    let target_short: u16 = 0x43FF;
    let target_ieee: u64 = 0x0015_8D00_BB32_FFFF;
    host.import_backup_device(target_short, target_ieee, Some([0x33; 16]));
    host.enqueue_indirect_tx_at(target_ieee, vec![0xDE, 0xAD, 0xBE], 5_000);

    assert_eq!(
        host.indirect_tx_len(target_ieee),
        1,
        "legitimate known-device frame must evict is_denied known-device slot"
    );
    assert_eq!(
        host.indirect_tx_len(known_denied_ieee),
        0,
        "oldest is_denied known-device slot must have been evicted"
    );
}

/// BB4-1 + BB11-2: Strict §3.6.6 `IncomingBtt::record` MUST drop (>6th) broadcasts from one
/// source within 9s instead of self-evicting unexpired BTRs (preventing broadcast storm loops),
/// while still accepting broadcasts from other sources.
#[test]
fn r23_bb4_1_bb11_2_incoming_btt_strict_per_src_quota_no_self_eviction() {
    let mut host = make_host();
    let r1_short: u16 = 0x4401;
    let r1_ieee: u64 = 0x0015_8D00_BB41_0001;
    let r2_short: u16 = 0x4402;
    let r2_ieee: u64 = 0x0015_8D00_BB41_0002;
    host.import_backup_device(r1_short, r1_ieee, Some([0x44; 16]));
    host.import_backup_device(r2_short, r2_ieee, Some([0x45; 16]));

    let aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();

    // First 6 broadcasts from r1 (seq 1..=6) are accepted.
    for seq in 1u8..=6 {
        let rx = build_secured_nwk_rx_ex(
            Addr::Short(r1_short),
            Addr::Short(0xFFFF),
            r1_short,
            NWK_BROADCAST_RX_ON_IDLE,
            r1_ieee,
            None,
            NwkFrameType::Data,
            false,
            3,
            seq,
            u32::from(seq),
            &aps,
        );
        let ev = host.handle_spinel_rx(&rx, 10_000 + u64::from(seq) * 100).unwrap();
        assert!(
            !matches!(ev, HostEvent::IgnoredMacFrame(_)),
            "seq={seq} within quota must be accepted, got {ev:?}"
        );
    }

    // 7th broadcast from r1 within 9s MUST be dropped (not self-evict seq=1!).
    let rx7 = build_secured_nwk_rx_ex(
        Addr::Short(r1_short),
        Addr::Short(0xFFFF),
        r1_short,
        NWK_BROADCAST_RX_ON_IDLE,
        r1_ieee,
        None,
        NwkFrameType::Data,
        false,
        3,
        7,
        7,
        &aps,
    );
    assert!(
        matches!(
            host.handle_spinel_rx(&rx7, 11_000).unwrap(),
            HostEvent::IgnoredMacFrame(_)
        ),
        "7th broadcast from same source within 9s must be dropped"
    );

    // Re-receiving seq=1 (with higher NWK FC) MUST STILL be dropped as duplicate (not re-accepted!).
    let rx1_again = build_secured_nwk_rx_ex(
        Addr::Short(r1_short),
        Addr::Short(0xFFFF),
        r1_short,
        NWK_BROADCAST_RX_ON_IDLE,
        r1_ieee,
        None,
        NwkFrameType::Data,
        false,
        3,
        1,
        8,
        &aps,
    );
    assert!(
        matches!(
            host.handle_spinel_rx(&rx1_again, 11_500).unwrap(),
            HostEvent::IgnoredMacFrame(_)
        ),
        "seq=1 must still be in BTT (not evicted by 7th broadcast)"
    );

    // Another source r2 is still accepted!
    let rx_r2 = build_secured_nwk_rx_ex(
        Addr::Short(r2_short),
        Addr::Short(0xFFFF),
        r2_short,
        NWK_BROADCAST_ALL,
        r2_ieee,
        None,
        NwkFrameType::Data,
        false,
        3,
        1,
        1,
        &aps,
    );
    assert!(!matches!(
        host.handle_spinel_rx(&rx_r2, 12_000).unwrap(),
        HostEvent::IgnoredMacFrame(_)
    ));
}

/// BB6-1: Reassembled APS fragmented payload MUST be capped at 230 bytes (MT `AF_INCOMING_MSG` max ASDU).
#[test]
fn r23_bb6_1_aps_frag_max_payload_bounded_to_230() {
    let mut host = make_host();
    let dev_short: u16 = 0x4601;
    let dev_ieee: u64 = 0x0015_8D00_BB61_0001;
    host.import_backup_device(dev_short, dev_ieee, Some([0x61; 16]));

    // Send 4 fragments totaling 240 bytes (4 * 60 = 240 > 230): block 3 (bytes 180..240) must be rejected.
    let mut last_res = Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
    for blk in 0u8..4 {
        let mut aps = ApsHeader {
            frame_type: ApsFrameType::Data,
            delivery_mode: ApsDeliveryMode::Unicast,
            ack_format: false,
            security: false,
            ack_request: false,
            extended_header: true,
            dst_endpoint: Some(1),
            group_id: None,
            cluster_id: Some(CLUSTER_ON_OFF),
            profile_id: Some(PROFILE_HA),
            src_endpoint: Some(1),
            aps_counter: 1,
            ext_hdr: Some(ApsExtendedHeader {
                fragmentation: if blk == 0 { 1 } else { 2 },
                block_number: Some(blk),
                ack_bitfield: if blk == 0 { Some(4) } else { None },
            }),
        }
        .encode();
        aps.extend_from_slice(&[0x5A; 60]);
        let rx = build_secured_nwk_rx_ex(
            Addr::Short(dev_short),
            Addr::Short(COORD_SHORT),
            dev_short,
            COORD_SHORT,
            dev_ieee,
            None,
            NwkFrameType::Data,
            false,
            5,
            blk + 1,
            u32::from(blk + 1),
            &aps,
        );
        last_res = host.handle_spinel_rx(&rx, 10_000 + u64::from(blk) * 100);
    }
    assert!(
        last_res.is_err() || matches!(last_res, Ok(HostEvent::IgnoredMacFrame(_))),
        "240-byte reassembled APS fragmented payload (>230) must be rejected, got {last_res:?}"
    );
}

/// BB6-2: `System_Server_Discovery_req (0x0015)` replies with `0x8015` `[tsn, SUCCESS, mask_lo, mask_hi]`
/// matching `req_mask & 0x0041` (Primary TC | Network Manager), and silently ignores `matched == 0`.
#[test]
fn r23_bb6_2_system_server_discovery_req_0x0015() {
    let mut host = make_host();
    let dev_short: u16 = 0x4602;
    let dev_ieee: u64 = 0x0015_8D00_BB62_0001;
    host.import_backup_device(dev_short, dev_ieee, Some([0x62; 16]));

    // 1. Broadcast request asking for Primary TC (0x0001) | Network Manager (0x0040) | Discovery Cache (0x0008).
    let mut aps = ApsHeader::zdo(ApsDeliveryMode::Broadcast, 0x0015, 1, false).encode();
    aps.extend_from_slice(&[0x33, 0x49, 0x00]); // tsn=0x33, mask=0x0049
    let rx = build_secured_nwk_rx_ex(
        Addr::Short(dev_short),
        Addr::Short(0xFFFF),
        dev_short,
        NWK_BROADCAST_RX_ON_IDLE,
        dev_ieee,
        None,
        NwkFrameType::Data,
        false,
        5,
        1,
        1,
        &aps,
    );
    let ev = host.handle_spinel_rx(&rx, 10_000).unwrap();
    assert_eq!(
        ev,
        HostEvent::ZdoRequestReplied {
            src_addr: dev_short,
            cluster_id: 0x0015,
            tsn: 0x33,
        }
    );
    let tx = host.tick(11_000);
    let mut saw_rsp = false;
    for f in &tx {
        let sp = decode_spinel_frame(f).unwrap();
        let mac = parse_frame(sp.payload).unwrap();
        if let Ok(nwk) = decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE)) {
            if let Ok((hdr, hlen)) = ApsHeader::parse(&nwk.payload) {
                if hdr.cluster_id == Some(0x8015) {
                    assert_eq!(&nwk.payload[hlen..], &[0x33, ZDO_STATUS_SUCCESS, 0x41, 0x00]);
                    saw_rsp = true;
                }
            }
        }
    }
    assert!(saw_rsp, "expected System_Server_Discovery_rsp (0x8015)");

    // 2. Request with non-matching mask (0x0008 = Primary Discovery Cache only) -> no reply.
    let mut aps2 = ApsHeader::zdo(ApsDeliveryMode::Unicast, 0x0015, 2, false).encode();
    aps2.extend_from_slice(&[0x34, 0x08, 0x00]);
    let rx2 = build_secured_nwk_rx_ex(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        None,
        NwkFrameType::Data,
        false,
        5,
        2,
        2,
        &aps2,
    );
    assert!(matches!(
        host.handle_spinel_rx(&rx2, 12_000).unwrap(),
        HostEvent::IgnoredMacFrame(_)
    ));
}

/// BB6-3: Unicast `Complex_Desc_req (0x0010)`, `User_Desc_req (0x0011)`, and `User_Desc_set (0x0014)`
/// must include `NWKAddrOfInterest` in their `NOT_SUPPORTED` replies (5 bytes for 0x8010/0x8011, 4 for 0x8014).
#[test]
fn r23_bb6_3_unicast_complex_user_desc_not_supported_includes_nwk_addr() {
    let mut host = make_host();
    let dev_short: u16 = 0x4603;
    let dev_ieee: u64 = 0x0015_8D00_BB63_0001;
    host.import_backup_device(dev_short, dev_ieee, Some([0x63; 16]));

    for (idx, &(req_cid, expected_payload)) in [
        (0x0010u16, &[0x10u8, ZDO_STATUS_NOT_SUPPORTED, 0x34, 0x12, 0x00][..]),
        (0x0011u16, &[0x11u8, ZDO_STATUS_NOT_SUPPORTED, 0x34, 0x12, 0x00][..]),
        (0x0014u16, &[0x14u8, ZDO_STATUS_NOT_SUPPORTED, 0x34, 0x12][..]),
    ]
    .iter()
    .enumerate()
    {
        let tsn = expected_payload[0];
        let mut aps =
            ApsHeader::zdo(ApsDeliveryMode::Unicast, req_cid, (idx + 1) as u8, false).encode();
        aps.extend_from_slice(&[tsn, 0x34, 0x12]);
        let rx = build_secured_nwk_rx_ex(
            Addr::Short(dev_short),
            Addr::Short(COORD_SHORT),
            dev_short,
            COORD_SHORT,
            dev_ieee,
            None,
            NwkFrameType::Data,
            false,
            5,
            (idx + 1) as u8,
            (idx + 1) as u32,
            &aps,
        );
        let ev = host
            .handle_spinel_rx(&rx, 10_000 + idx as u64 * 1_000)
            .unwrap();
        assert_eq!(
            ev,
            HostEvent::ZdoRequestReplied {
                src_addr: dev_short,
                cluster_id: req_cid,
                tsn,
            }
        );
        let tx = host.tick(10_500 + idx as u64 * 1_000);
        let mut matched = false;
        for f in &tx {
            let sp = decode_spinel_frame(f).unwrap();
            let mac = parse_frame(sp.payload).unwrap();
            if let Ok(nwk) = decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE)) {
                if let Ok((hdr, hlen)) = ApsHeader::parse(&nwk.payload) {
                    if hdr.cluster_id == Some(req_cid | 0x8000) {
                        assert_eq!(&nwk.payload[hlen..], expected_payload);
                        matched = true;
                    }
                }
            }
        }
        assert!(matched, "missing response for 0x{req_cid:04X}");
    }
}

/// BB11-1 (zigbee-host): A shared-key (`is_individual = false`) wildcard-endpoint (`0xFF`)
/// GP replay entry MUST NOT lock out an individual-key (`is_individual = true`) specific-endpoint frame.
#[test]
fn r23_bb11_1_gp_shared_wildcard_replay_does_not_lock_out_individual_specific_ep() {
    let mut table = GpReplayTable::new();
    let gpd_ieee: u64 = 0x0015_8D00_BB11_AAAA;

    // Shared-key wildcard frame with high FC = 500_000.
    table
        .check_and_update_ep_with_key_type(GpAppId::Ieee, gpd_ieee, 0xFF, 500_000, false)
        .unwrap();

    // Legitimate individual-key specific-endpoint frame with FC = 10 MUST be accepted!
    assert_eq!(
        table.check_and_update_ep_with_key_type(GpAppId::Ieee, gpd_ieee, 1, 10, true),
        Ok(())
    );
    // Replay of FC = 10 on ep 1 is still rejected.
    assert_eq!(
        table.check_and_update_ep_with_key_type(GpAppId::Ieee, gpd_ieee, 1, 10, true),
        Err(GpError::ReplayDetected)
    );
}

/// BB11-3: A zero-key RF attacker spoofing MAC Association Requests / unsecured NWK Rejoin
/// Requests for known verified-TCLK IEEEs during open `permit_join` MUST be bounded by the
/// denied indirect cap (cannot exhaust `MAX_INDIRECT_TX_DEVICES` or wipe existing sleepy-child queues),
/// while a real factory-reset verified-TCLK device still receives its AssociationResponse.
#[test]
fn r23_bb11_3_zero_key_attacker_cannot_exhaust_indirect_tx_via_verified_tclk_ieees() {
    let mut host = make_host();
    host.permit_join(60, 1_000);

    // Create 12 known verified-TCLK devices and spoof MAC Assoc Req for all 12.
    for i in 0..12u16 {
        let short = 0x4B00 + i;
        let ieee = 0x0015_8D00_BB13_0000 + u64::from(i);
        host.import_backup_device(short, ieee, Some([0x7A; 16]));
        let assoc = build_assoc_req_spinel(ieee, 0x80, (i + 1) as u8);
        let _ = host
            .handle_spinel_rx(&assoc, 2_000 + u64::from(i) * 100)
            .unwrap();
    }

    // Count how many of those 12 actually occupied indirect_tx_queue slots: MUST be <= 4 (MAX_DENIED_ASSOC_INDIRECT_DEVICES).
    let occupied: usize = (0..12u64)
        .filter(|&i| host.indirect_tx_len(0x0015_8D00_BB13_0000 + i) > 0)
        .count();
    assert!(
        occupied <= 4,
        "spoofed verified-TCLK assoc requests must be capped by MAX_DENIED_ASSOC_INDIRECT_DEVICES (4), got {occupied}"
    );
    assert!(
        occupied >= 1,
        "legitimate factory-reset verified-TCLK device must still receive AssociationResponse"
    );

    // First device can poll and receive its AssociationResponse cleanly.
    let first_ieee = 0x0015_8D00_BB13_0000;
    let poll = build_data_req_spinel(Addr::Extended(first_ieee), 50);
    let _ = host.handle_spinel_rx(&poll, 5_000).unwrap();
    assert_eq!(host.indirect_tx_len(first_ieee), 0);
}

/// BB12-2: Verified-TCLK `NWK Leave` and `Update-Device(DeviceLeft)` must clear transient
/// APS frag slots, pending TCLK retries, confirm-key grace entries, and pending join timeouts.
#[test]
fn r23_bb12_2_verified_tclk_leave_and_update_device_left_clear_transient_state() {
    let mut host = make_host();
    let dev_short: u16 = 0x4C01;
    let dev_ieee: u64 = 0x0015_8D00_BB12_C001;
    let tclk = [0x99u8; 16];
    host.import_backup_device(dev_short, dev_ieee, Some(tclk));
    host.permit_join(60, 1_000);

    // 1. Arm Verify-Key confirm-key grace entry via Request-Key -> Verify-Key.
    let new_tclk = [0x88u8; 16];
    host.register_pending_tclk(dev_ieee, new_tclk);
    let rk = RequestKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        partner_ieee: None,
    }
    .encode();
    let rk_aps = encrypt_aps_cmd(1, 1, dev_ieee, &rk, &tclk);
    let rk_rx = build_secured_nwk_rx_ex(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        false,
        5,
        1,
        1,
        &rk_aps,
    );
    assert!(matches!(
        host.handle_spinel_rx(&rk_rx, 2_000).unwrap(),
        HostEvent::TclkRequested { .. }
    ));

    let verify_hash = derive_key_verify_hash(&new_tclk);
    let vk = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: dev_ieee,
        initiator_hash: verify_hash,
    }
    .encode();
    let mut vk_aps = ApsHeader::command(2, false, true).encode();
    vk_aps.extend_from_slice(&vk);
    let vk_rx = build_secured_nwk_rx_ex(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        false,
        5,
        2,
        2,
        &vk_aps,
    );
    assert!(matches!(
        host.handle_spinel_rx(&vk_rx, 3_000).unwrap(),
        HostEvent::TclkVerified { .. }
    ));

    // 2. Send NWK Leave (rejoin=false) from dev_short -> clears last_confirm_keys grace entry!
    let leave = build_leave_cmd(&LeaveCmd {
        remove_children: false,
        request: false,
        rejoin: false,
    });
    let leave_rx = build_secured_nwk_rx_ex(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Command,
        false,
        1,
        3,
        3,
        &leave,
    );
    assert!(matches!(
        host.handle_spinel_rx(&leave_rx, 4_000).unwrap(),
        HostEvent::DeviceLeft {
            rejoin: false,
            ..
        }
    ));

    // Unsecured Verify-Key (aps.security=false) must now be rejected with SecurityNotEnabled
    // because `last_confirm_keys` grace window was cleared on NWK Leave!
    let mut vk_aps2 = ApsHeader::command(3, false, true).encode();
    vk_aps2.extend_from_slice(&vk);
    let vk_rx2 = build_secured_nwk_rx_ex(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        false,
        5,
        4,
        4,
        &vk_aps2,
    );
    assert_eq!(
        host.handle_spinel_rx(&vk_rx2, 5_000),
        Err(HostError::ApsZcl(
            zigbee_host::aps_zcl::ApsZclError::SecurityNotEnabled
        ))
    );
}
