//! Zigbee PRO Chapter 4 Security Services (`05-3474-23` R23.1) specification test suite.
//!
//! Covers:
//! 1. `05-3474-23` §4.6.3.1 (pp. 481–483): Direct association `Transport-Key(NWK)` delivery for
//!    FFD routers (`rx_on_when_idle = true`) on their single MAC `Data Request` vs sleepy end
//!    devices (`rx_on_when_idle = false`) via `indirect_tx_queue`.
//! 2. `05-3474-23` §4.4.1.3 Table 4-7 (p. 429), §4.4.1.4 (p. 430), §4.4.11.2 (p. 465; R22 §4.4.9.2):
//!    APS-encrypted `Update-Device` (`0x06`) from a parent router on `ZigBeeAlliance09`
//!    (`aps.security == true`) in mixed Zigbee 3.0 + HA 1.2 meshes.
//! 3. `05-3474-23` §4.7.3 Table 4-42 (pp. 511–512) & §4.7.3.2 (p. 516): Configurable
//!    `allow_rejoins_with_well_known_key` (default `true`) for already-joined HA 1.2 / non-TCLK
//!    devices when `permit_join` is closed, plus `incoming_nwk_fc = 0` reset on authenticated
//!    `Update-Device(TrustCenterRejoin)`.
//! 4. `05-3474-23` §4.4.11 rule 4 (p. 461) & §4.4.11.6 (pp. 467–468): `ack_request = false` on
//!    `Tunnel-Data` (`0x0E`) outer APS header and initial/rejoin `Transport-Key(NWK)` (`0x05`).
//! 5. `05-3474-23` §4.4.11.3 (pp. 465–466; R22 §4.4.9.3) `Remove-Device` (`0x07`), §4.4.11.5
//!    (p. 467; R22 §4.4.9.5) `Switch-Key` (`0x09`), and §4.7.3.12.5–4.7.3.12.6 (p. 523) network
//!    key rotation with previous-key NWK decryption fallback.

#![forbid(unsafe_code)]

use ieee802154_core::aes_ccm::{ccm_star_encrypt, CcmError, SecurityLevel};
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    build_remove_device_aps, build_switch_key_aps, build_transport_key_aps,
    build_zcl_report_attributes, parse_aps_tunnel_data, parse_remove_device_aps,
    parse_transport_key_aps, ApsZclError, ConfirmKeyCommand, RemoveDeviceCommand, SwitchKeyCommand,
    TransportKeyCommand, UpdateDeviceCommand, UpdateDeviceStatus, VerifyKeyCommand,
    APS_CMD_REMOVE_DEVICE, APS_CMD_SWITCH_KEY, APS_STATUS_SECURITY_FAIL, ZDO_DEVICE_ANNCE,
};
use zigbee_host::{
    build_zigbee_nonce, decrypt_nwk_frame, encrypt_nwk_frame, ApsDeliveryMode, ApsFrameType,
    ApsHeader, AttributeReport, DeviceAnnce, HostError, HostEvent, NwkAuxSecHeader, NwkError,
    NwkFrameControl, NwkHeader, ZclValue, ZigbeeHost, ZigbeeHostConfig, ZigbeeKeyType,
    CLUSTER_ON_OFF, MAC_ASSOC_STATUS_SUCCESS, MAC_CMD_ASSOCIATION_REQUEST,
    MAC_CMD_ASSOCIATION_RESPONSE, MAC_CMD_DATA_REQUEST, ZIGBEE_ALLIANCE_09_KEY,
};

const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 15;
const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const TEST_NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];
const NEXT_NWK_KEY: [u8; 16] = [
    0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18, 0x29, 0x3A, 0x4B, 0x5C, 0x6D, 0x7E, 0x8F, 0x90,
];

fn wrap_psdu_in_spinel(psdu: &[u8]) -> Vec<u8> {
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
    .expect("Spinel frame encodes");
    sp_buf[..sp_len].to_vec()
}

fn build_device_nwk_data_spinel_with_key(
    src_short: u16,
    src_ieee: u64,
    dst_short: u16,
    mac_dst: u16,
    nwk_key: &[u8; 16],
    key_seq_num: u8,
    nwk_fc: u32,
    aps_payload: &[u8],
) -> Vec<u8> {
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: dst_short,
        src_addr: src_short,
        radius: 10,
        seq_num: (nwk_fc & 0xFF) as u8,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, key_seq_num);
    let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, aps_payload, nwk_key).expect("NWK encrypt");

    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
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
            seq_num: Some((nwk_fc & 0xFF) as u8),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(mac_dst),
            src_pan_id: None,
            src_addr: Addr::Short(src_short),
            aux_security: None,
            header_ies: &[],
            payload: &enc_nwk,
        },
        &mut psdu,
    )
    .expect("MAC frame builds");
    wrap_psdu_in_spinel(&psdu[..psdu_len])
}

fn encrypt_aps_command(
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
    .expect("APS CCM* encrypt");

    let mut out = aps_hdr;
    out.extend_from_slice(&aux.encode_wire());
    out.extend_from_slice(&ct);
    out.extend_from_slice(&mic);
    out
}

fn build_assoc_req_spinel(device_ieee: u64, capability: u8, seq: u8) -> Vec<u8> {
    let payload = [MAC_CMD_ASSOCIATION_REQUEST, capability];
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
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: Some(0xFFFF),
            src_addr: Addr::Extended(device_ieee),
            aux_security: None,
            header_ies: &[],
            payload: &payload,
        },
        &mut psdu,
    )
    .expect("AssocReq builds");
    wrap_psdu_in_spinel(&psdu[..len])
}

fn build_data_req_spinel(device_ieee: u64, seq: u8) -> Vec<u8> {
    let payload = [MAC_CMD_DATA_REQUEST];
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
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(seq),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr: Addr::Extended(device_ieee),
            aux_security: None,
            header_ies: &[],
            payload: &payload,
        },
        &mut psdu,
    )
    .expect("DataReq builds");
    wrap_psdu_in_spinel(&psdu[..len])
}

fn extract_stream_raw_frames(spinel_frames: &[Vec<u8>]) -> Vec<Vec<u8>> {
    spinel_frames
        .iter()
        .filter_map(|raw| {
            let sp = decode_spinel_frame(raw).ok()?;
            if sp.prop == Some(SpinelProp::StreamRaw) {
                Some(sp.payload.to_vec())
            } else {
                None
            }
        })
        .collect()
}

/// `05-3474-23` §4.6.3.1 (pp. 481–483):
/// FFD router (`rx_on_when_idle = true`) associating directly sends only ONE MAC `Data Request`
/// to fetch `Association Response`. `Transport-Key(NWK)` MUST be delivered directly right after
/// `Association Response` (not trapped in `indirect_tx_queue` waiting for a second poll).
/// Sleepy EDs (`rx_on_when_idle = false`) must still receive `Transport-Key(NWK)` via
/// `indirect_tx_queue` on their second `Data Request`.
#[test]
fn spec_4_6_3_1_direct_assoc_transport_key_ffd_direct_vs_sleepy_indirect() {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.max_end_device_children = 4;
    let mut host = ZigbeeHost::new(cfg);
    host.permit_join(60, 1_000);

    // --- Part A: FFD Router (is_ffd=1, rx_on_when_idle=1 -> capability 0x8E) ---
    let router_ieee = 0x0015_8D00_AAAA_0001u64;
    let assoc_rx = build_assoc_req_spinel(router_ieee, 0x8E, 1);
    let assigned_router_short = match host.handle_spinel_rx(&assoc_rx, 1_000).unwrap() {
        HostEvent::AssociationResponded {
            device_ieee,
            assigned_short,
            status,
        } => {
            assert_eq!(device_ieee, router_ieee);
            assert_eq!(status, MAC_ASSOC_STATUS_SUCCESS);
            assigned_short
        }
        other => panic!("expected AssociationResponded, got {other:?}"),
    };
    // Stage Transport-Key(NWK) behind Association Response (same call ZigbeeNcp makes).
    let tk_spinel = host
        .build_transport_key_spinel(
            assigned_router_short,
            router_ieee,
            1,
            &ZIGBEE_ALLIANCE_09_KEY,
        )
        .unwrap();
    host.enqueue_indirect_or_immediate_for_ieee(
        router_ieee,
        assigned_router_short,
        tk_spinel,
        1_000,
    );
    // Drain any SrcMatch insert frames before the router polls.
    let _ = host.tick(1_000);

    // Router sends its SINGLE MAC Data Request to fetch Association Response.
    let poll_rx = build_data_req_spinel(router_ieee, 2);
    assert_eq!(
        host.handle_spinel_rx(&poll_rx, 2_000).unwrap(),
        HostEvent::IndirectPoll {
            device_ieee: router_ieee,
            frame_sent: true,
        }
    );
    let tx_psdus = extract_stream_raw_frames(&host.tick(2_000));
    assert_eq!(
        tx_psdus.len(),
        2,
        "05-3474-23 §4.6.3.1 (p. 483): FFD router must receive Association Response AND direct Transport-Key(NWK) after its single Data Request"
    );
    let mac0 = parse_frame(&tx_psdus[0]).unwrap();
    assert_eq!(mac0.prefix.fcf.frame_type, FrameType::MacCommand);
    assert_eq!(mac0.payload[0], MAC_CMD_ASSOCIATION_RESPONSE);
    assert!(
        !mac0.prefix.fcf.frame_pending,
        "Association Response to FFD router must not set frame_pending once Transport-Key is flushed directly"
    );

    let mac1 = parse_frame(&tx_psdus[1]).unwrap();
    assert_eq!(mac1.prefix.fcf.frame_type, FrameType::Data);
    assert_eq!(mac1.prefix.dst_pan_id, Some(TEST_PAN_ID));
    assert_eq!(
        mac1.prefix.dst_addr,
        Addr::Extended(router_ieee),
        "S9 #5: direct Transport-Key(NWK) must use MAC extended dst_addr so newly associated FFD routers receive it before programming macShortAddress"
    );
    let nwk1 = decrypt_nwk_frame(mac1.payload, &TEST_NWK_KEY, None).unwrap();
    assert!(!nwk1.header.frame_ctrl.security);
    let (_, _, tk_cmd) =
        parse_transport_key_aps(&nwk1.payload, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE)).unwrap();
    assert_eq!(tk_cmd.network_key, TEST_NWK_KEY);
    assert_eq!(tk_cmd.dst_ieee, router_ieee);
    assert_eq!(
        host.indirect_tx_len(router_ieee),
        0,
        "FFD router indirect queue must be completely drained"
    );

    // --- Part B: Sleepy ED (is_ffd=0, rx_on_when_idle=0 -> capability 0x80) ---
    let sed_ieee = 0x0015_8D00_BBBB_0002u64;
    let sed_assoc_rx = build_assoc_req_spinel(sed_ieee, 0x80, 3);
    let assigned_sed_short = match host.handle_spinel_rx(&sed_assoc_rx, 3_000).unwrap() {
        HostEvent::AssociationResponded {
            device_ieee,
            assigned_short,
            status,
        } => {
            assert_eq!(device_ieee, sed_ieee);
            assert_eq!(status, MAC_ASSOC_STATUS_SUCCESS);
            assigned_short
        }
        other => panic!("expected AssociationResponded, got {other:?}"),
    };
    let sed_tk = host
        .build_transport_key_spinel(assigned_sed_short, sed_ieee, 2, &ZIGBEE_ALLIANCE_09_KEY)
        .unwrap();
    host.enqueue_indirect_or_immediate_for_ieee(sed_ieee, assigned_sed_short, sed_tk, 3_000);
    let _ = host.tick(3_000);

    // First Data Request from sleepy ED: delivers ONLY Association Response with frame_pending=true.
    let sed_poll1 = build_data_req_spinel(sed_ieee, 4);
    assert_eq!(
        host.handle_spinel_rx(&sed_poll1, 4_000).unwrap(),
        HostEvent::IndirectPoll {
            device_ieee: sed_ieee,
            frame_sent: true,
        }
    );
    let sed_tx1 = extract_stream_raw_frames(&host.tick(4_000));
    assert_eq!(
        sed_tx1.len(),
        1,
        "sleepy ED must receive only Association Response on first Data Request"
    );
    let sed_mac0 = parse_frame(&sed_tx1[0]).unwrap();
    assert_eq!(sed_mac0.payload[0], MAC_CMD_ASSOCIATION_RESPONSE);
    assert!(
        sed_mac0.prefix.fcf.frame_pending,
        "Association Response to sleepy ED must indicate Transport-Key is pending"
    );
    assert_eq!(host.indirect_tx_len(sed_ieee), 1);

    // Second Data Request from sleepy ED: delivers Transport-Key(NWK).
    let sed_poll2 = build_data_req_spinel(sed_ieee, 5);
    assert_eq!(
        host.handle_spinel_rx(&sed_poll2, 5_000).unwrap(),
        HostEvent::IndirectPoll {
            device_ieee: sed_ieee,
            frame_sent: true,
        }
    );
    let sed_tx2 = extract_stream_raw_frames(&host.tick(5_000));
    assert_eq!(sed_tx2.len(), 1);
    let sed_mac1 = parse_frame(&sed_tx2[0]).unwrap();
    let sed_nwk1 = decrypt_nwk_frame(sed_mac1.payload, &TEST_NWK_KEY, None).unwrap();
    let (_, _, sed_tk_cmd) =
        parse_transport_key_aps(&sed_nwk1.payload, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE))
            .unwrap();
    assert_eq!(sed_tk_cmd.network_key, TEST_NWK_KEY);
    assert_eq!(sed_tk_cmd.dst_ieee, sed_ieee);
    assert_eq!(host.indirect_tx_len(sed_ieee), 0);
}

/// `05-3474-23` §4.4.1.3 Table 4-7 (p. 429), §4.4.1.4 (p. 430), §4.4.11.2 (p. 465; R22 §4.4.9.2):
/// A router on `ZigBeeAlliance09` (`aps.security == true`, no unique TCLK) forwarding
/// `StandardUnsecuredJoin` (including install-code children), `StandardSecuredRejoin`,
/// `TrustCenterRejoin`, or `DeviceLeft` MUST NOT be rejected with `SecurityNotEnabled`.
#[test]
fn spec_4_4_9_2_update_device_from_well_known_key_router_accepted() {
    let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    let mut host = ZigbeeHost::new(cfg);
    host.permit_join(60, 1_000);

    // Parent router uses well-known ZigBeeAlliance09 (NO unique TCLK provisioned).
    let router_short = 0x2001u16;
    let router_ieee = 0x0015_8D00_2001_0001u64;
    host.import_backup_device(router_short, router_ieee, None);

    // 1. StandardUnsecuredJoin for an install-code child.
    let ic_child_short = 0x3001u16;
    let ic_child_ieee = 0x0015_8D00_3001_0001u64;
    let ic_key = [0x42u8; 16];
    host.register_install_code_key(ic_child_ieee, ic_key);

    let upd_join = UpdateDeviceCommand {
        device_ieee: ic_child_ieee,
        device_short: ic_child_short,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let aps1 = encrypt_aps_command(
        1,
        1,
        router_ieee,
        &ZIGBEE_ALLIANCE_09_KEY,
        &upd_join.encode(),
    );
    let rx1 = build_device_nwk_data_spinel_with_key(
        router_short,
        router_ieee,
        COORD_SHORT,
        COORD_SHORT,
        &TEST_NWK_KEY,
        0,
        1,
        &aps1,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx1, 1_000).unwrap(),
        HostEvent::UpdateDevice {
            parent_short: router_short,
            cmd: upd_join,
        }
    );
    let tx1 = extract_stream_raw_frames(&host.tick(1_000));
    assert_eq!(
        tx1.len(),
        1,
        "tunneled Transport-Key must be emitted for install-code child"
    );
    let nwk1 =
        decrypt_nwk_frame(parse_frame(&tx1[0]).unwrap().payload, &TEST_NWK_KEY, None).unwrap();
    let (_, outer_len) = ApsHeader::parse(&nwk1.payload).unwrap();
    let tunnel1 = parse_aps_tunnel_data(&nwk1.payload[outer_len..]).unwrap();
    let (_, _, tk1) = parse_transport_key_aps(&tunnel1.inner_aps_frame, &ic_key, Some(COORD_IEEE))
        .expect("Transport-Key must be encrypted under child's install-code key");
    assert_eq!(tk1.network_key, TEST_NWK_KEY);

    // 2. StandardSecuredRejoin for a child that has a unique TCLK.
    let tclk_child_short = 0x3002u16;
    let tclk_child_ieee = 0x0015_8D00_3002_0002u64;
    let child_tclk = [0x77u8; 16];
    host.import_backup_device(tclk_child_short, tclk_child_ieee, None);
    host.register_pending_tclk(tclk_child_ieee, child_tclk);
    let (verified, _) = host
        .handle_tclk_verify_key(
            tclk_child_short,
            &zigbee_host::VerifyKeyCommand::for_tclk(tclk_child_ieee, &child_tclk),
        )
        .unwrap();
    assert!(verified);

    let upd_sec_rejoin = UpdateDeviceCommand {
        device_ieee: tclk_child_ieee,
        device_short: tclk_child_short,
        status: UpdateDeviceStatus::StandardSecuredRejoin,
    };
    let aps2 = encrypt_aps_command(
        2,
        2,
        router_ieee,
        &ZIGBEE_ALLIANCE_09_KEY,
        &upd_sec_rejoin.encode(),
    );
    let rx2 = build_device_nwk_data_spinel_with_key(
        router_short,
        router_ieee,
        COORD_SHORT,
        COORD_SHORT,
        &TEST_NWK_KEY,
        0,
        2,
        &aps2,
    );
    // R8 H8-1/S11-1: well-known-key router MUST NOT rebind/mutate a verified-TCLK child via
    // `StandardSecuredRejoin` (prevents topology/short-address hijacking).
    assert_eq!(
        host.handle_spinel_rx(&rx2, 2_000).unwrap(),
        HostEvent::IgnoredMacFrame(ieee802154_core::frame::FrameType::Data)
    );

    // 3. TrustCenterRejoin for the unique-TCLK child via well-known-key router.
    let upd_tcr = UpdateDeviceCommand {
        device_ieee: tclk_child_ieee,
        device_short: tclk_child_short,
        status: UpdateDeviceStatus::TrustCenterRejoin,
    };
    let aps3 = encrypt_aps_command(
        3,
        3,
        router_ieee,
        &ZIGBEE_ALLIANCE_09_KEY,
        &upd_tcr.encode(),
    );
    let rx3 = build_device_nwk_data_spinel_with_key(
        router_short,
        router_ieee,
        COORD_SHORT,
        COORD_SHORT,
        &TEST_NWK_KEY,
        0,
        3,
        &aps3,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx3, 3_000).unwrap(),
        HostEvent::UpdateDevice {
            parent_short: router_short,
            cmd: upd_tcr,
        }
    );
    let tx3 = extract_stream_raw_frames(&host.tick(3_000));
    assert_eq!(
        tx3.len(),
        1,
        "tunneled Transport-Key must be emitted on TrustCenterRejoin"
    );

    // 4. DeviceLeft for the unique-TCLK child via well-known-key router.
    let upd_left = UpdateDeviceCommand {
        device_ieee: tclk_child_ieee,
        device_short: tclk_child_short,
        status: UpdateDeviceStatus::DeviceLeft,
    };
    let aps4 = encrypt_aps_command(
        4,
        4,
        router_ieee,
        &ZIGBEE_ALLIANCE_09_KEY,
        &upd_left.encode(),
    );
    let rx4 = build_device_nwk_data_spinel_with_key(
        router_short,
        router_ieee,
        COORD_SHORT,
        COORD_SHORT,
        &TEST_NWK_KEY,
        0,
        4,
        &aps4,
    );
    // S11-5: Well-known-key router CANNOT evict a TCLK-provisioned device via Update-Device(DeviceLeft).
    assert_eq!(
        host.handle_spinel_rx(&rx4, 4_000),
        Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled))
    );
    assert_eq!(host.short_to_ieee(tclk_child_short), Some(tclk_child_ieee));
}

/// `05-3474-23` §4.7.3 Table 4-42 (pp. 511–512) & §4.7.3.2 (p. 516):
/// `allow_rejoins_with_well_known_key` defaults to `true`, allowing already-joined HA 1.2 /
/// non-TCLK devices in `self.devices` to perform TC Rejoin when `permit_join` is closed, AND
/// resetting `incoming_nwk_fc = 0` on authenticated `Update-Device(TrustCenterRejoin)`.
/// Unknown devices are still rejected when `permit_join` is closed, and setting
/// `allow_rejoins_with_well_known_key = false` enforces strict unique-TCLK-only TC Rejoin.
#[test]
fn spec_4_7_3_trust_center_rejoin_well_known_key_policy_and_nwk_fc_reset() {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    assert!(
        !cfg.allow_rejoins_with_well_known_key,
        "allow_rejoins_with_well_known_key must default to false (05-3474-23 §4.7.3.2)"
    );
    cfg.allow_rejoins_with_well_known_key = true;
    let mut host = ZigbeeHost::new(cfg);

    let router_short = 0x2010u16;
    let router_ieee = 0x0015_8D00_2010_0001u64;
    host.import_backup_device(router_short, router_ieee, None);
    let ha12_short = 0x4010u16;
    let ha12_ieee = 0x0015_8D00_4010_0001u64;

    // Seed HA 1.2 device in self.devices via Device_annce with high incoming NWK FC (500) and NO unique TCLK.
    let annce = DeviceAnnce {
        tsn: 1,
        nwk_addr: ha12_short,
        ieee_addr: ha12_ieee,
        capability: 0x8E,
    };
    let mut annce_aps =
        ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
    annce_aps.extend_from_slice(&annce.encode());
    let annce_rx = build_device_nwk_data_spinel_with_key(
        ha12_short,
        ha12_ieee,
        0xFFFD,
        0xFFFF,
        &TEST_NWK_KEY,
        0,
        500,
        &annce_aps,
    );
    host.permit_join(60, 0);
    host.handle_spinel_rx(&annce_rx, 1_000).unwrap();
    let _ = host.tick(1_000); // Drain §3.6.6 broadcast relay of Device_annce
    host.permit_join(0, 1_500);
    assert!(!host.is_permit_join_open(2_000));

    // 1. Authenticated Update-Device(TrustCenterRejoin) while permit_join is CLOSED -> ALLOWED.
    let tcr = UpdateDeviceCommand {
        device_ieee: ha12_ieee,
        device_short: ha12_short,
        status: UpdateDeviceStatus::TrustCenterRejoin,
    };
    let tcr_aps = encrypt_aps_command(1, 1, router_ieee, &ZIGBEE_ALLIANCE_09_KEY, &tcr.encode());
    let tcr_rx = build_device_nwk_data_spinel_with_key(
        router_short,
        router_ieee,
        COORD_SHORT,
        COORD_SHORT,
        &TEST_NWK_KEY,
        0,
        10,
        &tcr_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&tcr_rx, 2_000).unwrap(),
        HostEvent::UpdateDevice {
            parent_short: router_short,
            cmd: tcr,
        }
    );
    let tcr_tx = extract_stream_raw_frames(&host.tick(2_000));
    assert_eq!(
        tcr_tx.len(),
        1,
        "already-joined HA 1.2 device must receive tunneled Transport-Key(NWK) on TC Rejoin when allow_rejoins_with_well_known_key=true"
    );

    // 2. incoming_nwk_fc MUST have been reset to 0 so the rebooted device's next NWK frame (fc=1) succeeds!
    let mut report_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 2, false).encode();
    report_aps.extend_from_slice(&build_zcl_report_attributes(
        2,
        &[AttributeReport {
            attr_id: 0x0000,
            value: ZclValue::Bool(true),
        }],
    ));
    let post_rejoin_rx = build_device_nwk_data_spinel_with_key(
        ha12_short,
        ha12_ieee,
        COORD_SHORT,
        COORD_SHORT,
        &TEST_NWK_KEY,
        0,
        1, // Reset to 1 after rejoin (was 500 before!)
        &report_aps,
    );
    assert!(
        host.handle_spinel_rx(&post_rejoin_rx, 3_000).is_ok(),
        "incoming_nwk_fc must be reset to 0 on authenticated Update-Device(TrustCenterRejoin)"
    );

    // 3. Unknown device (NOT in self.devices) attempting TC Rejoin when permit_join is CLOSED -> DENIED.
    let unknown_ieee = 0x0015_8D00_DEAD_9999u64;
    let unk_tcr = UpdateDeviceCommand {
        device_ieee: unknown_ieee,
        device_short: 0x4099,
        status: UpdateDeviceStatus::TrustCenterRejoin,
    };
    let unk_aps = encrypt_aps_command(
        2,
        2,
        router_ieee,
        &ZIGBEE_ALLIANCE_09_KEY,
        &unk_tcr.encode(),
    );
    let unk_rx = build_device_nwk_data_spinel_with_key(
        router_short,
        router_ieee,
        COORD_SHORT,
        COORD_SHORT,
        &TEST_NWK_KEY,
        0,
        11,
        &unk_aps,
    );
    host.handle_spinel_rx(&unk_rx, 4_000).unwrap();
    assert!(
        extract_stream_raw_frames(&host.tick(4_000)).is_empty(),
        "unknown device must NOT receive NWK key on TC Rejoin when permit_join is closed"
    );

    // 4. Strict mode: allow_rejoins_with_well_known_key = false -> HA 1.2 device DENIED when permit_join closed.
    let mut strict_cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    strict_cfg.allow_rejoins_with_well_known_key = false;
    let mut strict_host = ZigbeeHost::new(strict_cfg);
    strict_host.import_backup_device(router_short, router_ieee, None);
    strict_host.handle_spinel_rx(&annce_rx, 1_000).unwrap();
    let _ = strict_host.tick(1_000); // Drain §3.6.6 broadcast relay of Device_annce
    strict_host.handle_spinel_rx(&tcr_rx, 2_000).unwrap();
    assert!(
        extract_stream_raw_frames(&strict_host.tick(2_000)).is_empty(),
        "strict allow_rejoins_with_well_known_key=false must reject non-TCLK TC Rejoin when permit_join is closed"
    );
}

/// `05-3474-23` §4.4.11 rule 4 (p. 461) & §4.4.11.6 (pp. 467–468):
/// `Tunnel-Data` (`0x0E`) outer APS header AND initial/rejoin `Transport-Key(NWK)` (`0x05`)
/// MUST set `ack_request = false`.
#[test]
fn spec_4_4_11_tunnel_data_and_transport_key_nwk_ack_request_false() {
    let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    let mut host = ZigbeeHost::new(cfg);

    let router_short = 0x2020u16;
    let child_short = 0x4020u16;
    let child_ieee = 0x0015_8D00_4020_0001u64;

    // 1. Direct build_transport_key_aps -> ack_request == false.
    let tk_cmd = TransportKeyCommand {
        network_key: TEST_NWK_KEY,
        key_seq_num: 0,
        dst_ieee: child_ieee,
        src_ieee: COORD_IEEE,
    };
    let tk_aps = build_transport_key_aps(&tk_cmd, 7, 1, &ZIGBEE_ALLIANCE_09_KEY).unwrap();
    let (tk_hdr, _, _) =
        parse_transport_key_aps(&tk_aps, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE)).unwrap();
    assert_eq!(tk_hdr.frame_type, ApsFrameType::Command);
    assert!(tk_hdr.security);
    assert!(
        !tk_hdr.ack_request,
        "05-3474-23 §4.4.11 rule 4 (p. 461): initial/rejoin Transport-Key(NWK) must set ack_request = false"
    );

    // 2. Direct build_transport_key_spinel -> ack_request == false.
    let direct_spinel = host
        .build_transport_key_spinel(child_short, child_ieee, 2, &ZIGBEE_ALLIANCE_09_KEY)
        .unwrap();
    let direct_mac = parse_frame(decode_spinel_frame(&direct_spinel).unwrap().payload).unwrap();
    let direct_nwk = decrypt_nwk_frame(direct_mac.payload, &TEST_NWK_KEY, None).unwrap();
    let (direct_aps, _) = ApsHeader::parse(&direct_nwk.payload).unwrap();
    assert!(!direct_aps.ack_request);

    // 3. Router-mediated Tunnel-Data -> BOTH outer Tunnel-Data APS header AND inner Transport-Key(NWK)
    //    MUST have ack_request == false.
    let tunnel_spinel = host
        .build_transport_key_via_router_spinel(router_short, child_ieee, 3, &ZIGBEE_ALLIANCE_09_KEY)
        .unwrap();
    let tunnel_mac = parse_frame(decode_spinel_frame(&tunnel_spinel).unwrap().payload).unwrap();
    let tunnel_nwk = decrypt_nwk_frame(tunnel_mac.payload, &TEST_NWK_KEY, None).unwrap();
    let (outer_aps, outer_len) = ApsHeader::parse(&tunnel_nwk.payload).unwrap();
    assert_eq!(outer_aps.frame_type, ApsFrameType::Command);
    assert!(
        !outer_aps.security,
        "05-3474-23 Table 4-7 (p. 429): Tunnel-Data has security=false"
    );
    assert!(
        !outer_aps.ack_request,
        "05-3474-23 §4.4.11 (p. 461): Tunnel-Data outer APS header must set ack_request = false"
    );
    let tunnel = parse_aps_tunnel_data(&tunnel_nwk.payload[outer_len..]).unwrap();
    let (inner_aps, _, _) = parse_transport_key_aps(
        &tunnel.inner_aps_frame,
        &ZIGBEE_ALLIANCE_09_KEY,
        Some(COORD_IEEE),
    )
    .unwrap();
    assert!(
        !inner_aps.ack_request,
        "05-3474-23 §4.4.11 rule 4 (p. 461): inner Transport-Key(NWK) inside Tunnel-Data must set ack_request = false"
    );
}

/// `05-3474-23` §4.4.11.3 (pp. 465–466; R22 §4.4.9.3) `Remove-Device` (`0x07`),
/// §4.4.11.5 (p. 467; R22 §4.4.9.5) `Switch-Key` (`0x09`), and
/// §4.7.3.12.5–4.7.3.12.6 (p. 523) network key rotation with previous-key NWK decryption fallback.
#[test]
fn spec_4_4_9_3_and_4_4_9_5_remove_device_switch_key_and_key_rotation_fallback() {
    let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    let mut host = ZigbeeHost::new(cfg);

    let router_short = 0x2030u16;
    let router_ieee = 0x0015_8D00_2030_0001u64;
    let router_tclk = [0x55u8; 16];
    let target_ieee = 0x0015_8D00_9999_0001u64;
    host.register_pending_tclk(router_ieee, router_tclk);
    let (verified, _) = host
        .handle_tclk_verify_key(
            router_short,
            &zigbee_host::VerifyKeyCommand::for_tclk(router_ieee, &router_tclk),
        )
        .unwrap();
    assert!(verified);

    // 1. RemoveDeviceCommand (0x07) codec round-trip (9 bytes per Figure 4-14, p. 466).
    let rm_cmd = RemoveDeviceCommand { target_ieee };
    let rm_wire = rm_cmd.encode();
    assert_eq!(rm_wire.len(), 9);
    assert_eq!(rm_wire[0], APS_CMD_REMOVE_DEVICE);
    assert_eq!(RemoveDeviceCommand::parse(&rm_wire).unwrap(), rm_cmd);

    let rm_aps = build_remove_device_aps(&rm_cmd, 11, 5, COORD_IEEE, &router_tclk).unwrap();
    let (rm_hdr, rm_fc, rm_parsed) =
        parse_remove_device_aps(&rm_aps, &router_tclk, Some(COORD_IEEE)).unwrap();
    assert_eq!(rm_hdr.frame_type, ApsFrameType::Command);
    assert!(
        rm_hdr.security,
        "Table 4-7 (p. 429): Remove-Device SHALL use APS encryption"
    );
    assert!(
        rm_hdr.ack_request,
        "§4.4.11 rule 4 (p. 461): Remove-Device sets ack_request=true"
    );
    assert_eq!(rm_fc, 5);
    assert_eq!(rm_parsed, rm_cmd);

    // ZigbeeHost::build_remove_device_spinel wraps encrypted Remove-Device to parent router.
    let rm_spinel = host
        .build_remove_device_spinel(router_short, router_ieee, target_ieee)
        .unwrap();
    let rm_mac = parse_frame(decode_spinel_frame(&rm_spinel).unwrap().payload).unwrap();
    let rm_nwk = decrypt_nwk_frame(rm_mac.payload, &TEST_NWK_KEY, None).unwrap();
    assert_eq!(rm_nwk.header.dst_addr, router_short);
    let (_, _, rm_from_host) =
        parse_remove_device_aps(&rm_nwk.payload, &router_tclk, Some(COORD_IEEE)).unwrap();
    assert_eq!(rm_from_host, rm_cmd);

    // 2. SwitchKeyCommand (0x09) codec round-trip (2 bytes per Figure 4-16, p. 467).
    let sk_cmd = SwitchKeyCommand { key_seq_num: 1 };
    let sk_wire = sk_cmd.encode();
    assert_eq!(sk_wire, [APS_CMD_SWITCH_KEY, 1]);
    assert_eq!(SwitchKeyCommand::parse(&sk_wire).unwrap(), sk_cmd);

    let sk_aps = build_switch_key_aps(&sk_cmd, 12, true);
    let (sk_hdr, sk_hdr_len) = ApsHeader::parse(&sk_aps).unwrap();
    assert_eq!(sk_hdr.frame_type, ApsFrameType::Command);
    assert_eq!(sk_hdr.delivery_mode, ApsDeliveryMode::Broadcast);
    assert!(
        !sk_hdr.security,
        "Table 4-7 (p. 429): Switch-Key SHALL NOT use APS encryption"
    );
    assert!(!sk_hdr.ack_request);
    assert_eq!(
        SwitchKeyCommand::parse(&sk_aps[sk_hdr_len..]).unwrap(),
        sk_cmd
    );

    // 3. Key rotation + previous-key NWK decryption fallback (§4.7.3.12.5–4.7.3.12.6, p. 523).
    // Establish router on old key (seq 0) with incoming NWK FC = 40.
    let mut report_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    report_aps.extend_from_slice(&build_zcl_report_attributes(
        1,
        &[AttributeReport {
            attr_id: 0x0000,
            value: ZclValue::Bool(true),
        }],
    ));
    let pre_rot_rx = build_device_nwk_data_spinel_with_key(
        router_short,
        router_ieee,
        COORD_SHORT,
        COORD_SHORT,
        &TEST_NWK_KEY,
        0,
        40,
        &report_aps,
    );
    host.handle_spinel_rx(&pre_rot_rx, 1_000).unwrap();

    // Rotate active network key from seq 0 -> seq 1.
    let switch_spinel = host.rotate_network_key(NEXT_NWK_KEY, 1).unwrap();
    // The emitted Switch-Key broadcast MUST be encrypted under the OLD network key (seq 0)!
    let sk_mac = parse_frame(decode_spinel_frame(&switch_spinel).unwrap().payload).unwrap();
    let sk_nwk = decrypt_nwk_frame(sk_mac.payload, &TEST_NWK_KEY, None)
        .expect("Switch-Key broadcast must be encrypted under old network key");
    assert_eq!(sk_nwk.aux_sec.unwrap().key_seq_num, Some(0));
    let (emitted_sk_hdr, emitted_sk_len) = ApsHeader::parse(&sk_nwk.payload).unwrap();
    assert!(!emitted_sk_hdr.security);
    assert_eq!(
        SwitchKeyCommand::parse(&sk_nwk.payload[emitted_sk_len..]).unwrap(),
        SwitchKeyCommand { key_seq_num: 1 }
    );

    // Active coordinator key is now NEXT_NWK_KEY (seq 1).
    assert_eq!(host.config().network_key, NEXT_NWK_KEY);
    assert_eq!(host.config().network_key_seq_num, 1);

    // In-flight frame encrypted under OLD key (seq 0, fc=41) MUST still decrypt via previous-key fallback!
    let mut report_aps2 = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 2, false).encode();
    report_aps2.extend_from_slice(&build_zcl_report_attributes(
        2,
        &[AttributeReport {
            attr_id: 0x0000,
            value: ZclValue::Bool(false),
        }],
    ));
    let old_key_rx = build_device_nwk_data_spinel_with_key(
        router_short,
        router_ieee,
        COORD_SHORT,
        COORD_SHORT,
        &TEST_NWK_KEY,
        0,
        41,
        &report_aps2,
    );
    assert!(
        host.handle_spinel_rx(&old_key_rx, 2_000).is_ok(),
        "05-3474-23 §4.7.3.12.6 (p. 523): frames encrypted with previous network key must be accepted during transition"
    );

    // Router switches to NEW key (seq 1) with reset NWK FC = 1 -> MUST be accepted!
    let mut report_aps3 = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 3, false).encode();
    report_aps3.extend_from_slice(&build_zcl_report_attributes(
        3,
        &[AttributeReport {
            attr_id: 0x0000,
            value: ZclValue::Bool(true),
        }],
    ));
    let new_key_rx = build_device_nwk_data_spinel_with_key(
        router_short,
        router_ieee,
        COORD_SHORT,
        COORD_SHORT,
        &NEXT_NWK_KEY,
        1,
        1,
        &report_aps3,
    );
    assert!(
        host.handle_spinel_rx(&new_key_rx, 3_000).is_ok(),
        "frames encrypted with new network key (seq 1, fc=1) must be accepted after key rotation"
    );

    // After clearing previous network key, old-key frames MUST be rejected.
    host.clear_previous_network_key();
    let mut report_aps4 = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 4, false).encode();
    report_aps4.extend_from_slice(&build_zcl_report_attributes(
        4,
        &[AttributeReport {
            attr_id: 0x0000,
            value: ZclValue::Bool(false),
        }],
    ));
    let stale_old_rx = build_device_nwk_data_spinel_with_key(
        router_short,
        router_ieee,
        COORD_SHORT,
        COORD_SHORT,
        &TEST_NWK_KEY,
        0,
        42,
        &report_aps4,
    );
    assert!(
        host.handle_spinel_rx(&stale_old_rx, 4_000).is_err(),
        "old-key frames must be rejected once previous network key is cleared"
    );
}

/// S10 #1: Previous-key NWK replay protection during rotation transition, same-seq rejection,
/// and cleanup in `clear_previous_network_key()` / `restore_snapshot()`.
#[test]
fn r1_s10_1_prev_nwk_key_replay_protection_and_same_seq_rejection() {
    let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    let mut host = ZigbeeHost::new(cfg);

    let router_short = 0x2100u16;
    let router_ieee = 0x0015_8D00_2100_0001u64;

    let make_report = |aps_cnt: u8, key: &[u8; 16], seq: u8, fc: u32| {
        let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, aps_cnt, false).encode();
        aps.extend_from_slice(&build_zcl_report_attributes(
            aps_cnt,
            &[AttributeReport {
                attr_id: 0x0000,
                value: ZclValue::Bool(true),
            }],
        ));
        build_device_nwk_data_spinel_with_key(
            router_short,
            router_ieee,
            COORD_SHORT,
            COORD_SHORT,
            key,
            seq,
            fc,
            &aps,
        )
    };

    // Establish router on seq 0 with incoming NWK FC = 40.
    host.handle_spinel_rx(&make_report(1, &TEST_NWK_KEY, 0, 40), 1_000)
        .unwrap();

    // Same key_seq_num MUST be rejected without mutating active key.
    assert_eq!(
        host.rotate_network_key(NEXT_NWK_KEY, 0),
        Err(HostError::Nwk(NwkError::InvalidKeySeqNum(0)))
    );
    assert_eq!(host.config().network_key, TEST_NWK_KEY);

    // Rotate seq 0 -> seq 1.
    host.rotate_network_key(NEXT_NWK_KEY, 1).unwrap();

    // Replaying old-key frame with FC <= 40 MUST be rejected as ReplayDetected!
    assert_eq!(
        host.handle_spinel_rx(&make_report(2, &TEST_NWK_KEY, 0, 40), 2_000),
        Err(HostError::Nwk(NwkError::ReplayDetected))
    );
    assert_eq!(
        host.handle_spinel_rx(&make_report(3, &TEST_NWK_KEY, 0, 39), 2_100),
        Err(HostError::Nwk(NwkError::ReplayDetected))
    );

    // Strictly higher old-key FC = 41 succeeds once, then replaying FC = 41 is rejected.
    host.handle_spinel_rx(&make_report(4, &TEST_NWK_KEY, 0, 41), 2_200)
        .unwrap();
    assert_eq!(
        host.handle_spinel_rx(&make_report(5, &TEST_NWK_KEY, 0, 41), 2_300),
        Err(HostError::Nwk(NwkError::ReplayDetected))
    );

    // S11 #4: restore_snapshot() clears prev_network_key and prev_nwk_incoming_fc so stale
    // pre-snapshot rotation keys cannot be used to decrypt frames after restore.
    let snap = host.export_snapshot();
    host.restore_snapshot(&snap);
    assert_eq!(
        host.handle_spinel_rx(&make_report(6, &TEST_NWK_KEY, 0, 41), 3_000),
        Err(HostError::Nwk(NwkError::Crypto(CcmError::AuthFailed)))
    );
}

/// A6 #1: `rotate_network_key()` clears pending passive-ACK retries from the old key,
/// and `build_switch_key_broadcast_spinel()` never schedules stale `now_us = 0` retries.
#[test]
fn r1_a6_1_rotate_key_clears_passive_acks_and_switch_key_builder_does_not_schedule_retries() {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.passive_ack_retries = 3;
    let mut host = ZigbeeHost::new(cfg);

    // Enqueue a broadcast before rotation so a passive-ACK retry is pending.
    let zcl_bcast = ApsHeader::command(1, false, false).encode();
    assert!(host.enqueue_aps_broadcast(0xFFFD, 5, zcl_bcast));
    let tx_initial = extract_stream_raw_frames(&host.tick(1_000_000));
    assert_eq!(tx_initial.len(), 1);

    // Rotate key: must clear pending passive-ACKs AND not schedule Switch-Key at now_us = 0.
    let _switch_frame = host.rotate_network_key(NEXT_NWK_KEY, 1).unwrap();

    // Advance well past nwkPassiveAckTimeout (500 ms): ZERO retries must be emitted.
    let tx_after = extract_stream_raw_frames(&host.tick(2_000_000));
    assert!(
        tx_after.is_empty(),
        "expected no stale old-key passive-ACK retries after key rotation, got {} frames",
        tx_after.len()
    );
}

/// A6 #2/#3/#4: `handle_update_device` purges `aps_dup_table` & `shaper` on TrustCenterRejoin,
/// sets `rx_fc_dirty` on StandardUnsecuredJoin, and propagates `tk_frame?` errors.
#[test]
fn r1_a6_2_3_4_update_device_rejoin_purge_dirty_flag_and_error_propagation() {
    let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    let mut host = ZigbeeHost::new(cfg);

    let parent_short = 0x2200u16;
    let child_short = 0x2201u16;
    let child_ieee = 0x0015_8D00_2201_0001u64;

    // Seed child with NWK FC = 10, APS dup entry (aps_counter = 7), and queued unicast in shaper.
    let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 7, false).encode();
    aps.extend_from_slice(&build_zcl_report_attributes(
        1,
        &[AttributeReport {
            attr_id: 0x0000,
            value: ZclValue::Bool(true),
        }],
    ));
    let rx = build_device_nwk_data_spinel_with_key(
        child_short,
        child_ieee,
        COORD_SHORT,
        COORD_SHORT,
        &TEST_NWK_KEY,
        0,
        10,
        &aps,
    );
    host.import_backup_device(child_short, child_ieee, None);
    host.handle_spinel_rx(&rx, 1_000).unwrap();
    let _ = host.take_rx_fc_dirty();
    assert!(host.enqueue_unicast(
        child_short,
        1,
        1,
        CLUSTER_ON_OFF,
        0x0104,
        vec![0x01, 0x02, 0x01]
    ));

    // A6 #2: TrustCenterRejoin must clear aps_dup_table and purge shaper for child_short.
    host.set_allow_rejoins_with_well_known_key(true);
    host.handle_update_device(
        parent_short,
        UpdateDeviceCommand {
            device_ieee: child_ieee,
            device_short: child_short,
            status: UpdateDeviceStatus::TrustCenterRejoin,
        },
        2_000,
    )
    .unwrap();
    let _ = host.tick(2_000);
    // Drain the single bounded 700 ms multi-hop Tunnel-Data retry (S12-2).
    let _ = host.tick(702_000);
    // Shaper unicast for child_short was purged -> no further unicast emitted at 10s.
    assert!(extract_stream_raw_frames(&host.tick(10_000_000)).is_empty());
    // Same APS counter = 7 with reset NWK FC = 1 must NOT be dropped as DuplicateApsFrame!
    let rx_post_rejoin = build_device_nwk_data_spinel_with_key(
        child_short,
        child_ieee,
        COORD_SHORT,
        COORD_SHORT,
        &TEST_NWK_KEY,
        0,
        1,
        &aps,
    );
    assert!(matches!(
        host.handle_spinel_rx(&rx_post_rejoin, 2_500).unwrap(),
        HostEvent::AttributeReports { .. }
    ));

    // A6 #3: StandardUnsecuredJoin resetting incoming_nwk_fc must mark rx_fc_dirty = true.
    let _ = host.take_rx_fc_dirty();
    host.permit_join(60, 3_000);
    host.handle_update_device(
        parent_short,
        UpdateDeviceCommand {
            device_ieee: child_ieee,
            device_short: child_short,
            status: UpdateDeviceStatus::StandardUnsecuredJoin,
        },
        3_000,
    )
    .unwrap();
    assert!(
        host.take_rx_fc_dirty(),
        "StandardUnsecuredJoin resetting persisted incoming_nwk_fc must set rx_fc_dirty"
    );

    // A6 #4: Transport-Key / Tunnel-Data build failure (e.g. NWK FC exhausted) must propagate Err.
    let mut cfg_exhaust =
        ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg_exhaust.initial_nwk_frame_counter = u32::MAX;
    let mut host_exhaust = ZigbeeHost::new(cfg_exhaust);
    host_exhaust.permit_join(60, 1_000);
    let err = host_exhaust.handle_update_device(
        parent_short,
        UpdateDeviceCommand {
            device_ieee: child_ieee,
            device_short: child_short,
            status: UpdateDeviceStatus::StandardUnsecuredJoin,
        },
        1_000,
    );
    assert_eq!(
        err,
        Err(HostError::Nwk(NwkError::FrameCounterExhausted)),
        "handle_update_device must propagate Tunnel-Data build errors instead of swallowing them"
    );
}

/// S10 #3 (parts 2 & 3): Reject APS frames where `nwk_header.src_ieee` conflicts with a bound
/// `short_to_ieee` entry, and reject `Update-Device` from an unknown `aps_originator_ieee`.
#[test]
fn r1_s10_3_reject_nwk_src_ieee_mismatch_and_unknown_update_device_originator() {
    let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    let mut host = ZigbeeHost::new(cfg);

    let router_short = 0x2300u16;
    let bound_ieee = 0x0015_8D00_2300_0001u64;
    let spoofed_ieee = 0x0015_8D00_DEAD_BEEFu64;
    let relay_short = 0x2301u16;
    let relay_ieee = 0x0015_8D00_2301_0001u64;

    // Bind router_short -> bound_ieee via Device_annce / import.
    host.import_backup_device(router_short, bound_ieee, None);

    // Part 2: Frame with nwk.src_addr = router_short (bound to bound_ieee) but nwk.src_ieee = spoofed_ieee.
    let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    aps.extend_from_slice(&build_zcl_report_attributes(
        1,
        &[AttributeReport {
            attr_id: 0x0000,
            value: ZclValue::Bool(true),
        }],
    ));
    let mut nwk_fcf = NwkFrameControl::data_secured();
    nwk_fcf.src_ieee = true;
    let nwk_hdr = NwkHeader {
        frame_ctrl: nwk_fcf,
        dst_addr: COORD_SHORT,
        src_addr: router_short,
        radius: 10,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: Some(spoofed_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let nwk_aux = NwkAuxSecHeader::network_key(1, bound_ieee, 0);
    let nwk_bytes = encrypt_nwk_frame(&nwk_hdr, &nwk_aux, &aps, &TEST_NWK_KEY).unwrap();
    let mac_builder = FrameBuilder {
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
        seq_num: Some(1),
        dst_pan_id: Some(TEST_PAN_ID),
        dst_addr: Addr::Short(COORD_SHORT),
        src_pan_id: None,
        src_addr: Addr::Short(router_short),
        aux_security: None,
        header_ies: &[],
        payload: &nwk_bytes,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(&mac_builder, &mut psdu).unwrap();
    let mismatch_spinel = wrap_psdu_in_spinel(&psdu[..psdu_len]);
    assert_eq!(
        host.handle_spinel_rx(&mismatch_spinel, 1_000),
        Err(HostError::ApsZcl(ApsZclError::Crypto(CcmError::AuthFailed)))
    );

    // Part 3: Update-Device with nwk.src_ieee = spoofed_ieee while router_short is bound to bound_ieee.
    let upd = UpdateDeviceCommand {
        device_ieee: 0x0015_8D00_7777_0001,
        device_short: 0x239A,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let mut upd_aps = ApsHeader::command(2, false, false).encode();
    upd_aps.extend_from_slice(&upd.encode());
    let upd_nwk_hdr = NwkHeader {
        frame_ctrl: nwk_fcf,
        dst_addr: COORD_SHORT,
        src_addr: router_short,
        radius: 10,
        seq_num: 2,
        dst_ieee: None,
        src_ieee: Some(spoofed_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let upd_nwk_aux = NwkAuxSecHeader::network_key(2, bound_ieee, 0);
    let upd_nwk_bytes =
        encrypt_nwk_frame(&upd_nwk_hdr, &upd_nwk_aux, &upd_aps, &TEST_NWK_KEY).unwrap();
    let upd_mac = FrameBuilder {
        fcf: mac_builder.fcf,
        seq_num: Some(2),
        dst_pan_id: Some(TEST_PAN_ID),
        dst_addr: Addr::Short(COORD_SHORT),
        src_pan_id: None,
        src_addr: Addr::Short(router_short),
        aux_security: None,
        header_ies: &[],
        payload: &upd_nwk_bytes,
    };
    let upd_psdu_len = build_frame(&upd_mac, &mut psdu).unwrap();
    let upd_spinel = wrap_psdu_in_spinel(&psdu[..upd_psdu_len]);
    assert_eq!(
        host.handle_spinel_rx(&upd_spinel, 2_000),
        Err(HostError::ApsZcl(ApsZclError::Crypto(CcmError::AuthFailed)))
    );
    let _ = (relay_short, relay_ieee);
}

/// A6 #5: `parse_remove_device_aps` must reject non-`DataKey` aux key types before decrypting.
#[test]
fn r1_a6_5_parse_remove_device_aps_rejects_non_data_key() {
    let key = [0x42u8; 16];
    let aps_hdr = ApsHeader::command(5, true, true);
    let mut aps_hdr_buf = [0u8; 9];
    let hdr_len = aps_hdr.try_encode_into(&mut aps_hdr_buf).unwrap();

    // Encrypt Remove-Device under KeyTransportKey (0x02) instead of DataKey (0x00).
    let aux = NwkAuxSecHeader {
        key_type: ZigbeeKeyType::KeyTransportKey,
        extended_nonce: true,
        sec_ctrl_upper: 0,
        frame_counter: 1,
        source_ieee: Some(COORD_IEEE),
        key_seq_num: None,
    };
    let mut aux_crypto = [0u8; 14];
    let aux_len = aux
        .try_encode_into(aux.sec_ctrl_crypto(), &mut aux_crypto)
        .unwrap();
    let mut aad = [0u8; 23];
    aad[..hdr_len].copy_from_slice(&aps_hdr_buf[..hdr_len]);
    aad[hdr_len..hdr_len + aux_len].copy_from_slice(&aux_crypto[..aux_len]);
    let nonce = build_zigbee_nonce(COORD_IEEE, 1, aux.sec_ctrl_crypto());
    let mut payload = RemoveDeviceCommand {
        target_ieee: 0x0015_8D00_1111_2222,
    }
    .encode();
    let mut mic = [0u8; 4];
    ccm_star_encrypt(
        &key,
        &nonce,
        &aad[..hdr_len + aux_len],
        &mut payload,
        SecurityLevel::EncMic32,
        &mut mic,
    )
    .unwrap();
    let mut wire = Vec::new();
    wire.extend_from_slice(&aps_hdr_buf[..hdr_len]);
    wire.push(aux.sec_ctrl_wire());
    wire.extend_from_slice(&aux_crypto[1..aux_len]);
    wire.extend_from_slice(&payload);
    wire.extend_from_slice(&mic);

    assert_eq!(
        parse_remove_device_aps(&wire, &key, Some(COORD_IEEE)),
        Err(ApsZclError::Nwk(NwkError::InvalidKeyType(
            ZigbeeKeyType::KeyTransportKey as u8
        )))
    );
}

/// S10 #5 + A6 #6: Fixed-size ring `tclk_cipher_cache` wraps cleanly across >4 custom-TCLK devices.
#[test]
fn r1_s10_5_tclk_cipher_cache_fixed_ring_wraps_cleanly() {
    let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    let mut host = ZigbeeHost::new(cfg);

    let devices: [(u16, u64, [u8; 16]); 5] = [
        (0x3101, 0x0015_8D00_3101_0001, [0x11; 16]),
        (0x3102, 0x0015_8D00_3102_0002, [0x22; 16]),
        (0x3103, 0x0015_8D00_3103_0003, [0x33; 16]),
        (0x3104, 0x0015_8D00_3104_0004, [0x44; 16]),
        (0x3105, 0x0015_8D00_3105_0005, [0x55; 16]),
    ];
    for &(short, ieee, key) in &devices {
        host.import_backup_device(short, ieee, Some(key));
    }

    let make_aps_encrypted_report = |short: u16, ieee: u64, key: &[u8; 16], fc: u32, cnt: u8| {
        let mut aps_hdr = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, cnt, false);
        aps_hdr.security = true;
        let mut aps_hdr_buf = [0u8; 9];
        let hdr_len = aps_hdr.try_encode_into(&mut aps_hdr_buf).unwrap();
        let aux = NwkAuxSecHeader {
            key_type: ZigbeeKeyType::DataKey,
            extended_nonce: true,
            sec_ctrl_upper: 0,
            frame_counter: fc,
            source_ieee: Some(ieee),
            key_seq_num: None,
        };
        let mut aux_crypto = [0u8; 14];
        let aux_len = aux
            .try_encode_into(aux.sec_ctrl_crypto(), &mut aux_crypto)
            .unwrap();
        let mut aad = [0u8; 23];
        aad[..hdr_len].copy_from_slice(&aps_hdr_buf[..hdr_len]);
        aad[hdr_len..hdr_len + aux_len].copy_from_slice(&aux_crypto[..aux_len]);
        let nonce = build_zigbee_nonce(ieee, fc, aux.sec_ctrl_crypto());
        let mut zcl = build_zcl_report_attributes(
            cnt,
            &[AttributeReport {
                attr_id: 0x0000,
                value: ZclValue::Bool(true),
            }],
        );
        let mut mic = [0u8; 4];
        ccm_star_encrypt(
            key,
            &nonce,
            &aad[..hdr_len + aux_len],
            &mut zcl,
            SecurityLevel::EncMic32,
            &mut mic,
        )
        .unwrap();
        let mut aps_frame = Vec::new();
        aps_frame.extend_from_slice(&aps_hdr_buf[..hdr_len]);
        aps_frame.push(aux.sec_ctrl_wire());
        aps_frame.extend_from_slice(&aux_crypto[1..aux_len]);
        aps_frame.extend_from_slice(&zcl);
        aps_frame.extend_from_slice(&mic);
        build_device_nwk_data_spinel_with_key(
            short,
            ieee,
            COORD_SHORT,
            COORD_SHORT,
            &TEST_NWK_KEY,
            0,
            fc,
            &aps_frame,
        )
    };

    // Decrypt from all 5 devices (evicting slot 0 on the 5th), then re-decrypt from device 0.
    for (i, &(short, ieee, key)) in devices.iter().enumerate() {
        let frame = make_aps_encrypted_report(short, ieee, &key, 1, (i + 1) as u8);
        assert!(matches!(
            host.handle_spinel_rx(&frame, (i as u64 + 1) * 1_000).unwrap(),
            HostEvent::AttributeReports { src_addr, .. } if src_addr == short
        ));
    }
    let (s0, i0, k0) = devices[0];
    let frame_again = make_aps_encrypted_report(s0, i0, &k0, 2, 10);
    assert!(matches!(
        host.handle_spinel_rx(&frame_again, 10_000).unwrap(),
        HostEvent::AttributeReports { src_addr, .. } if src_addr == s0
    ));
}

/// A7 #7: Spoofed `Verify-Key` routes `Confirm-Key(SECURITY_FAIL)` with NWK `dst_ieee = Some(aps_originator_ieee)`.
#[test]
fn r1_a7_7_spoofed_verify_key_routes_confirm_key_to_originator_ieee() {
    let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    let mut host = ZigbeeHost::new(cfg);

    let attacker_short = 0x3200u16;
    let attacker_ieee = 0x0015_8D00_3200_0001u64;
    let victim_ieee = 0x0015_8D00_3200_9999u64;
    let victim_tclk = [0x99u8; 16];
    host.register_pending_tclk(victim_ieee, victim_tclk);

    let verify = VerifyKeyCommand::for_tclk(victim_ieee, &victim_tclk);
    let mut aps = ApsHeader::command(1, false, false).encode();
    aps.extend_from_slice(&verify.encode());
    let rx = build_device_nwk_data_spinel_with_key(
        attacker_short,
        attacker_ieee,
        COORD_SHORT,
        COORD_SHORT,
        &TEST_NWK_KEY,
        0,
        1,
        &aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx, 1_000).unwrap(),
        HostEvent::TclkVerifyFailed {
            device_ieee: victim_ieee
        }
    );
    let tx_psdus = extract_stream_raw_frames(&host.tick(1_000));
    assert_eq!(tx_psdus.len(), 1);
    let mac = parse_frame(&tx_psdus[0]).unwrap();
    let nwk = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None).unwrap();
    assert_eq!(
        nwk.header.dst_ieee, None,
        "Confirm-Key omits NWK dst_ieee (routed via unicast nwk_dst to aps_originator)"
    );
    assert_eq!(nwk.header.dst_addr, attacker_short);
    let (confirm_aps, confirm_hdr_len) = ApsHeader::parse(&nwk.payload).unwrap();
    assert!(!confirm_aps.security);
    let confirm = ConfirmKeyCommand::parse(&nwk.payload[confirm_hdr_len..]).unwrap();
    assert_eq!(confirm.status, APS_STATUS_SECURITY_FAIL);
    assert_eq!(confirm.dst_ieee, victim_ieee);
}
