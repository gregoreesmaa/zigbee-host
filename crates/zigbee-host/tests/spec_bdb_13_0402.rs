//! Zigbee Base Device Behavior (`13-0402-13`) & Zigbee PRO R23.1 (`05-3474-23`)
//! specification compliance tests for Touchlink / Inter-PAN (`sec8_touchlink.rs`)
//! and Trust Center Link Key exchange (`sec10_tclk.rs`).
//!
//! Spec citations (verified against pulled PDFs):
//! - `05-3474-23` §4.4.7.2.3 steps 2–3 (p. 448) & Table 4-9 (p. 431):
//!   `Verify-Key` (`0x0F`) `StandardKeyType` validation on Trust Center:
//!   - `0x03` (Application Link Key) -> `Confirm-Key` with `Status = 0xA3 (ILLEGAL_REQUEST)`.
//!   - Any key type other than `0x04` (TC Link Key) and `0x03` (App Link Key), including
//!     `0x00`/`0x01`/`0x02` (Reserved in Table 4-9)/`0xFF` -> `Status = 0xAA (NOT_SUPPORTED)`.
//! - `05-3474-23` §4.4.1.1 (pp. 425–426), §4.4.1.3 Tables 4-6 & 4-7 (pp. 428–429),
//!   §4.4.8.1.3 steps 5 & 7 (p. 451), §4.4.11.8 Fig. 4-19 (pp. 468–469), and
//!   `13-0402-13` §10.2.5 Fig. 13 (p. 77) & §10.3.2 step 9 (pp. 83–84):
//!   `Confirm-Key` (`0x10`) wire layout and APS security parameters.
//! - `13-0402-13` §8.7–8.8 (pp. 56–65):
//!   Inter-PAN / Touchlink RX destination address filtering (unicast frames addressed
//!   to another device's IEEE or short address MUST be dropped).

#![forbid(unsafe_code)]

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::decrypt_aps_command_payload;
use zigbee_host::nwk::NWK_INTERPAN_FCF;
use zigbee_host::{
    decrypt_nwk_frame, encrypt_nwk_frame, ApsDeliveryMode, ApsFrameType, ApsHeader,
    ConfirmKeyCommand, HostEvent, NwkAuxSecHeader, NwkFrameControl, NwkHeader, VerifyKeyCommand,
    ZigbeeHost, ZigbeeHostConfig, ZigbeeKeyType, APS_STATUS_ILLEGAL_REQUEST,
    APS_STATUS_NOT_SUPPORTED, APS_STATUS_SUCCESS, CLUSTER_TOUCHLINK, PROFILE_ZLL,
    REQUEST_KEY_TYPE_TC_LINK_KEY, STANDARD_KEY_TYPE_APP_LINK_KEY,
};

const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 15;
const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const DEVICE_SHORT: u16 = 0x2345;
const DEVICE_IEEE: u64 = 0x54EF_4410_014F_615E;
const OTHER_IEEE: u64 = 0x0015_8D00_9988_7766;
const TEST_NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];
const TEST_TCLK: [u8; 16] = [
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

fn decode_outgoing_nwk_aps(spinel: &[u8]) -> (NwkHeader, Vec<u8>) {
    let sf = decode_spinel_frame(spinel).expect("valid Spinel frame");
    assert_eq!(sf.cmd, SpinelCmd::PropValueSet);
    assert_eq!(sf.prop, Some(SpinelProp::StreamRaw));
    let mac = parse_frame(sf.payload).expect("valid MAC frame");
    let dec =
        decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).expect("valid NWK frame");
    (dec.header, dec.payload)
}

fn build_device_nwk_data_spinel(
    src_short: u16,
    src_ieee: u64,
    nwk_fc: u32,
    aps_payload: &[u8],
) -> Vec<u8> {
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: COORD_SHORT,
        src_addr: src_short,
        radius: 30,
        seq_num: (nwk_fc & 0xFF) as u8,
        dst_ieee: None,
        src_ieee: Some(src_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let nwk_aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, 0);
    let nwk_bytes =
        encrypt_nwk_frame(&nwk_hdr, &nwk_aux, aps_payload, &TEST_NWK_KEY).expect("NWK encrypt");
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some((nwk_fc & 0xFF) as u8),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr: Addr::Short(src_short),
            aux_security: None,
            header_ies: &[],
            payload: &nwk_bytes,
        },
        &mut psdu,
    )
    .expect("MAC build");
    wrap_psdu_in_spinel(&psdu[..psdu_len])
}

fn build_interpan_rx_spinel(
    dst_pan_id: u16,
    dst_addr_mode: AddrMode,
    dst_addr: Addr,
    src_pan_id: u16,
    src_ieee: u64,
    aps_delivery: ApsDeliveryMode,
    payload: &[u8],
) -> Vec<u8> {
    let aps = ApsHeader::interpan(aps_delivery, None, CLUSTER_TOUCHLINK, PROFILE_ZLL);
    let mut mac_payload = Vec::with_capacity(2 + aps.encoded_len() + payload.len());
    mac_payload.extend_from_slice(&NWK_INTERPAN_FCF);
    mac_payload.extend_from_slice(&aps.encode());
    mac_payload.extend_from_slice(payload);

    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: false,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(0x42),
            dst_pan_id: Some(dst_pan_id),
            dst_addr,
            src_pan_id: Some(src_pan_id),
            src_addr: Addr::Extended(src_ieee),
            aux_security: None,
            header_ies: &[],
            payload: &mac_payload,
        },
        &mut psdu,
    )
    .expect("Inter-PAN MAC build");
    wrap_psdu_in_spinel(&psdu[..psdu_len])
}

/// `05-3474-23` §4.4.7.2.3 step 2 (p. 448) & Table 4-9 (p. 431):
/// When operating as the Trust Center, `Verify-Key` with `StandardKeyType == 0x03`
/// (Application Link Key) MUST return `Confirm-Key` with `Status = 0xA3 (ILLEGAL_REQUEST)`,
/// NOT `0xAD (SECURITY_FAIL)`, and MUST NOT promote any staged pending TCLK.
#[test]
fn verify_key_app_link_key_returns_illegal_request_0xa3() {
    let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    let mut host = ZigbeeHost::new(cfg);
    host.register_pending_tclk(DEVICE_IEEE, TEST_TCLK);

    let cmd = VerifyKeyCommand {
        key_type: STANDARD_KEY_TYPE_APP_LINK_KEY,
        src_ieee: DEVICE_IEEE,
        initiator_hash: [0x11; 16],
    };

    // 1. Direct `handle_tclk_verify_key` check.
    let (verified, confirm_spinel) = host
        .handle_tclk_verify_key(DEVICE_SHORT, &cmd)
        .expect("handle_tclk_verify_key produces Confirm-Key");
    assert!(!verified);
    let (_nwk, aps_bytes) = decode_outgoing_nwk_aps(&confirm_spinel);
    let (aps_hdr, hdr_len) = ApsHeader::parse(&aps_bytes).expect("APS header");
    assert_eq!(aps_hdr.frame_type, ApsFrameType::Command);
    assert!(aps_hdr.security);
    let (_, confirm_plain) = zigbee_host::decrypt_aps_command_payload(
        &aps_bytes,
        hdr_len,
        &zigbee_host::ZIGBEE_ALLIANCE_09_KEY,
        Some(COORD_IEEE),
    )
    .expect("Confirm-Key decrypts");
    let confirm = ConfirmKeyCommand::parse(&confirm_plain).expect("Confirm-Key");
    assert_eq!(
        confirm.status, APS_STATUS_ILLEGAL_REQUEST,
        "05-3474-23 §4.4.7.2.3 step 2 (p. 448): App Link Key (0x03) on TC MUST return 0xA3 ILLEGAL_REQUEST"
    );
    assert_eq!(confirm.key_type, STANDARD_KEY_TYPE_APP_LINK_KEY);
    assert_eq!(confirm.dst_ieee, DEVICE_IEEE);
    assert_ne!(
        host.device_link_key(DEVICE_IEEE),
        TEST_TCLK,
        "pending TCLK MUST NOT be promoted on ILLEGAL_REQUEST"
    );

    // 2. End-to-end Spinel RX dispatch check (`handle_aps_verify_key_cmd`).
    let mut verify_aps = ApsHeader::command(7, false, false).encode();
    verify_aps.extend_from_slice(&cmd.encode());
    let rx_spinel = build_device_nwk_data_spinel(DEVICE_SHORT, DEVICE_IEEE, 10, &verify_aps);
    let ev = host
        .handle_spinel_rx(&rx_spinel, 1_000_000)
        .expect("RX handled");
    assert_eq!(
        ev,
        HostEvent::TclkVerifyFailed {
            device_ieee: DEVICE_IEEE
        }
    );
    let tx_frames = host.tick(1_000_000);
    assert_eq!(tx_frames.len(), 1);
    let (_nwk2, aps_bytes2) = decode_outgoing_nwk_aps(&tx_frames[0]);
    let (aps_hdr2, hdr_len2) = ApsHeader::parse(&aps_bytes2).expect("APS header");
    assert!(aps_hdr2.security);
    let (_, confirm2_plain) = zigbee_host::decrypt_aps_command_payload(
        &aps_bytes2,
        hdr_len2,
        &zigbee_host::ZIGBEE_ALLIANCE_09_KEY,
        Some(COORD_IEEE),
    )
    .expect("Confirm-Key 2 decrypts");
    let confirm2 = ConfirmKeyCommand::parse(&confirm2_plain).expect("Confirm-Key");
    assert_eq!(confirm2.status, APS_STATUS_ILLEGAL_REQUEST);
    assert_eq!(confirm2.key_type, STANDARD_KEY_TYPE_APP_LINK_KEY);
    assert_eq!(confirm2.dst_ieee, DEVICE_IEEE);
}

/// `05-3474-23` §4.4.7.2.3 step 3 (p. 448) & Table 4-9 (p. 431):
/// `Verify-Key` with any `StandardKeyType` other than `0x04` (TC Link Key) and `0x03`
/// (App Link Key) — including `0x00`, `0x01`, `0x02` (Reserved in Table 4-9), and `0xFF` —
/// MUST return `Confirm-Key` with `Status = 0xAA (NOT_SUPPORTED)`, NOT `0xAD (SECURITY_FAIL)`.
#[test]
fn verify_key_unknown_or_reserved_key_type_returns_not_supported_0xaa() {
    let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    let mut host = ZigbeeHost::new(cfg);
    host.register_pending_tclk(DEVICE_IEEE, TEST_TCLK);

    for bad_key_type in [0x00u8, 0x01, 0x02, 0x05, 0xFF] {
        let cmd = VerifyKeyCommand {
            key_type: bad_key_type,
            src_ieee: DEVICE_IEEE,
            initiator_hash: [0x22; 16],
        };
        let (verified, confirm_spinel) = host
            .handle_tclk_verify_key(DEVICE_SHORT, &cmd)
            .expect("handle_tclk_verify_key produces Confirm-Key");
        assert!(!verified);
        let (_nwk, aps_bytes) = decode_outgoing_nwk_aps(&confirm_spinel);
        let (aps_hdr, hdr_len) = ApsHeader::parse(&aps_bytes).expect("APS header");
        assert_eq!(aps_hdr.frame_type, ApsFrameType::Command);
        assert!(aps_hdr.security);
        let (_, confirm_plain) = zigbee_host::decrypt_aps_command_payload(
            &aps_bytes,
            hdr_len,
            &zigbee_host::ZIGBEE_ALLIANCE_09_KEY,
            Some(COORD_IEEE),
        )
        .expect("Confirm-Key decrypts");
        let confirm = ConfirmKeyCommand::parse(&confirm_plain).expect("Confirm-Key");
        assert_eq!(
            confirm.status, APS_STATUS_NOT_SUPPORTED,
            "05-3474-23 §4.4.7.2.3 step 3 (p. 448): key_type=0x{bad_key_type:02X} MUST return 0xAA NOT_SUPPORTED"
        );
        assert_eq!(confirm.key_type, bad_key_type);
        assert_eq!(confirm.dst_ieee, DEVICE_IEEE);
    }

    assert_ne!(
        host.device_link_key(DEVICE_IEEE),
        TEST_TCLK,
        "pending TCLK MUST NOT be promoted on NOT_SUPPORTED"
    );
}

/// `05-3474-23` §4.4.1.1 (pp. 425–426), §4.4.1.3 Tables 4-6 & 4-7 (pp. 428–429),
/// §4.4.8.1.3 steps 5 & 7 (p. 451), §4.4.11.8 Fig. 4-19 (pp. 468–469), and
/// `13-0402-13` §10.2.5 Fig. 13 (p. 77) & §10.3.2 step 9 (pp. 83–84):
/// Verify exact wire-level fields of APS-encrypted `Confirm-Key` (`0x10`) on success.
#[test]
fn confirm_key_success_wire_format_and_aps_security_per_r23() {
    let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    let mut host = ZigbeeHost::new(cfg);
    host.register_pending_tclk(DEVICE_IEEE, TEST_TCLK);

    let verify = VerifyKeyCommand::for_tclk(DEVICE_IEEE, &TEST_TCLK);
    let (verified, confirm_spinel) = host
        .handle_tclk_verify_key(DEVICE_SHORT, &verify)
        .expect("valid Verify-Key succeeds");
    assert!(verified);

    let (_nwk, aps_bytes) = decode_outgoing_nwk_aps(&confirm_spinel);
    let (aps_hdr, hdr_len) = ApsHeader::parse(&aps_bytes).expect("APS header");
    assert_eq!(aps_hdr.frame_type, ApsFrameType::Command);
    assert_eq!(aps_hdr.delivery_mode, ApsDeliveryMode::Unicast);
    assert!(
        aps_hdr.security,
        "05-3474-23 Table 4-7 (p. 429) & §4.4.8.1.3 step 5 (p. 451): Confirm-Key MUST be APS encrypted"
    );
    assert!(aps_hdr.ack_request);

    // Check APS Auxiliary Security Header wire byte & parsed fields.
    let wire_sec_ctrl = aps_bytes[hdr_len];
    assert_eq!(
        wire_sec_ctrl & 0x07,
        0,
        "05-3474-23 §4.4.1.1 step 10 (p. 426): security level bits MUST be zeroed on wire"
    );
    assert_eq!(
        wire_sec_ctrl & 0x40,
        0,
        "05-3474-23 §4.4.1.1 step 4(a)(iii) (p. 426): RequireVerifiedFrameCounter MUST be 0 for APS Commands"
    );
    let (aux, _aux_len) =
        NwkAuxSecHeader::parse(&aps_bytes[hdr_len..]).expect("valid APS aux security header");
    assert_eq!(
        aux.key_type,
        ZigbeeKeyType::DataKey,
        "05-3474-23 §4.4.1.1 step 1(b)(ii) (p. 425): KeyIdentifier MUST be 0x00 (DataKey) for non-Transport-Key commands"
    );
    assert!(
        aux.extended_nonce,
        "05-3474-23 §4.4.1.1 step 4(a)(ii) (p. 426): extended_nonce MUST be 1 for APS Commands"
    );
    assert_eq!(
        aux.source_ieee,
        Some(COORD_IEEE),
        "05-3474-23 §4.4.1.1 step 4(b) (p. 426): source address MUST be Trust Center IEEE"
    );
    assert_eq!(aux.key_seq_num, None);
    assert!(aux.frame_counter >= 1);

    // Decrypt with the newly promoted TCLK and verify Confirm-Key payload fields.
    let (_fc, plaintext) =
        decrypt_aps_command_payload(&aps_bytes, hdr_len, &TEST_TCLK, Some(COORD_IEEE))
            .expect("Confirm-Key MUST decrypt with newly verified TCLK (DataKey 0x00)");
    let confirm = ConfirmKeyCommand::parse(&plaintext).expect("Confirm-Key payload");
    assert_eq!(confirm.status, APS_STATUS_SUCCESS);
    assert_eq!(confirm.key_type, REQUEST_KEY_TYPE_TC_LINK_KEY);
    assert_eq!(
        confirm.dst_ieee, DEVICE_IEEE,
        "05-3474-23 §4.4.11.8.4 (p. 469): Destination Address MUST be Verify-Key source IEEE"
    );
}

/// `13-0402-13` §8.7–8.8 (pp. 56–65):
/// Unicast Inter-PAN / Touchlink frames addressed to a DIFFERENT device's IEEE
/// (or different non-broadcast short address) MUST be dropped, not delivered to Z2M.
/// Broadcast Inter-PAN and unicast Inter-PAN addressed to our own IEEE MUST be accepted.
#[test]
fn interpan_rx_drops_unicast_addressed_to_different_ieee() {
    let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    let mut host = ZigbeeHost::new(cfg);
    let zll_scan_rsp = [0x19u8, 0x01, 0x01, 0xAA, 0xBB, 0xCC, 0xDD];

    // 1. Unicast Inter-PAN addressed to a DIFFERENT 64-bit IEEE -> MUST be dropped.
    let foreign_ieee_frame = build_interpan_rx_spinel(
        0xFFFF,
        AddrMode::Extended,
        Addr::Extended(OTHER_IEEE),
        0xBEEF,
        DEVICE_IEEE,
        ApsDeliveryMode::Unicast,
        &zll_scan_rsp,
    );
    let ev_foreign_ieee = host
        .handle_spinel_rx(&foreign_ieee_frame, 1_000_000)
        .expect("foreign unicast Inter-PAN handled without error");
    assert_eq!(
        ev_foreign_ieee,
        HostEvent::IgnoredMacFrame(FrameType::Data),
        "13-0402-13 §8.7-8.8: unicast Inter-PAN for another device's IEEE MUST be dropped"
    );

    // 2. Unicast Inter-PAN addressed to a DIFFERENT 16-bit short address -> MUST be dropped.
    let foreign_short_frame = build_interpan_rx_spinel(
        TEST_PAN_ID,
        AddrMode::Short,
        Addr::Short(0x1234),
        0xBEEF,
        DEVICE_IEEE,
        ApsDeliveryMode::Unicast,
        &zll_scan_rsp,
    );
    let ev_foreign_short = host
        .handle_spinel_rx(&foreign_short_frame, 2_000_000)
        .expect("foreign short unicast Inter-PAN handled without error");
    assert_eq!(
        ev_foreign_short,
        HostEvent::IgnoredMacFrame(FrameType::Data),
        "13-0402-13 §8.7-8.8: unicast Inter-PAN for another short address MUST be dropped"
    );

    // 3. Unicast Inter-PAN addressed to OUR OWN 64-bit IEEE -> MUST be delivered.
    let own_ieee_frame = build_interpan_rx_spinel(
        0xFFFF,
        AddrMode::Extended,
        Addr::Extended(COORD_IEEE),
        0xBEEF,
        DEVICE_IEEE,
        ApsDeliveryMode::Unicast,
        &zll_scan_rsp,
    );
    let ev_own_ieee = host
        .handle_spinel_rx(&own_ieee_frame, 3_000_000)
        .expect("own unicast Inter-PAN accepted");
    match ev_own_ieee {
        HostEvent::InterPanFrame {
            src_pan_id,
            src_ieee,
            cluster_id,
            profile_id,
            was_broadcast,
            payload,
            ..
        } => {
            assert_eq!(src_pan_id, 0xBEEF);
            assert_eq!(src_ieee, Some(DEVICE_IEEE));
            assert_eq!(cluster_id, CLUSTER_TOUCHLINK);
            assert_eq!(profile_id, PROFILE_ZLL);
            assert!(!was_broadcast);
            assert_eq!(payload, zll_scan_rsp);
        }
        other => panic!("expected InterPanFrame for own IEEE, got {other:?}"),
    }

    // 4. Broadcast Inter-PAN (`0xFFFF`) -> MUST be delivered.
    let bcast_frame = build_interpan_rx_spinel(
        0xFFFF,
        AddrMode::Short,
        Addr::Short(0xFFFF),
        0xBEEF,
        DEVICE_IEEE,
        ApsDeliveryMode::Broadcast,
        &zll_scan_rsp,
    );
    let ev_bcast = host
        .handle_spinel_rx(&bcast_frame, 4_000_000)
        .expect("broadcast Inter-PAN accepted");
    match ev_bcast {
        HostEvent::InterPanFrame {
            was_broadcast,
            payload,
            ..
        } => {
            assert!(was_broadcast);
            assert_eq!(payload, zll_scan_rsp);
        }
        other => panic!("expected InterPanFrame for broadcast, got {other:?}"),
    }
}
