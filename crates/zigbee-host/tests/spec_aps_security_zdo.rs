//! Zigbee PRO §2.2 / §2.4 / §4.4 & BDB §10 compliance and edge-case specification test suite.
//!
//! Covers:
//! 1. O(1) `ApsDupTable`: duplicate `(src16, aps_counter)` within 8 s returns `DuplicateApsFrame`
//!    without sending a duplicate APS ACK; same counter accepted again after 8 s TTL expiry;
//!    different `src16` with the same counter is not dropped.
//! 2. Full BDB §10 TCLK handshake with `tclk_rng_seed`: `Request-Key(TCLK=0x04)` auto-derives a
//!    unique per-device TCLK -> `Transport-Key(TCLK)` -> `Verify-Key` -> `Confirm-Key(SUCCESS)`;
//!    broadcast `Verify-Key` is dropped.
//! 3. Indirect TX queue cap (`MAX_INDIRECT_TX_PER_DEVICE = 16`): enqueueing 20 frames for a direct
//!    sleepy child evicts the 4 oldest and delivers the newest 16 in FIFO order on MAC `DataReq`.
//! 4. Coordinator ZDO auto-responses: `NWK_addr_req` (`0x0000`), `IEEE_addr_req` (`0x0001`),
//!    `Power_Desc_req` (`0x0003`), `Simple_Desc_req` (`0x0004` ep 1 vs invalid ep 99), and
//!    `Mgmt_Lqi_req` (`0x0031` clamping >255 neighbors to `0xFF`).
//! 5. Versioned TLV `export_snapshot` / `restore_snapshot` round-trip with 200 devices + link keys
//!    + frame counters, plus truncated/corrupted snapshot rejection.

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
    build_simple_desc_req, build_zcl_report_attributes, parse_aps_ack,
    parse_transport_link_key_aps, ZDO_DEVICE_ANNCE,
};
use zigbee_host::{
    build_mgmt_lqi_req, build_power_desc_req, build_zigbee_nonce, decode_snapshot,
    decrypt_nwk_frame, encode_snapshot, encode_snapshot_into, encrypt_nwk_frame,
    snapshot_encoded_len, AddrRsp, ApsDeliveryMode, ApsDupTable, ApsFrameType, ApsHeader,
    ApsZclError, AttributeReport, ConfirmKeyCommand, CoordinatorSnapshot, DeviceAnnce,
    DeviceSnapshotEntry, HostError, HostEvent, IeeeAddrReq, MemNvStore, MgmtLqiRsp, NvError,
    NvStore, NwkAddrReq, NwkAuxSecHeader, NwkFrameControl, NwkHeader, PowerDescRsp,
    RequestKeyCommand, SimpleDescRsp, SimpleDescriptor, VerifyKeyCommand, ZclValue, ZigbeeHost,
    ZigbeeHostConfig, ZigbeeKeyType, APS_DUP_TTL_US, APS_STATUS_SUCCESS, CLUSTER_ON_OFF,
    COORDINATOR_POWER_DESC, MAC_ASSOC_STATUS_SUCCESS, MAC_CMD_ASSOCIATION_REQUEST,
    MAC_CMD_DATA_REQUEST, MAX_INDIRECT_TX_PER_DEVICE, MGMT_LQI_MAX_ENTRIES_PER_RSP, PROFILE_HA,
    REQUEST_KEY_TYPE_TC_LINK_KEY, SNAPSHOT_FC_SAFETY_JUMP, SNAPSHOT_MAGIC, ZDO_IEEE_ADDR_REQ,
    ZDO_MGMT_LQI_REQ, ZDO_NWK_ADDR_REQ, ZDO_POWER_DESC_REQ, ZDO_SIMPLE_DESC_REQ,
    ZDO_STATUS_DEVICE_NOT_FOUND, ZDO_STATUS_INVALID_EP, ZDO_STATUS_NOT_ACTIVE, ZDO_STATUS_SUCCESS,
    ZIGBEE_ALLIANCE_09_KEY,
};

const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 15;
const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const TEST_NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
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

fn build_device_nwk_data_spinel(
    src_short: u16,
    src_ieee: u64,
    dst_short: u16,
    mac_dst: u16,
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
    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, 0);
    let enc_nwk =
        encrypt_nwk_frame(&nwk_hdr, &aux, aps_payload, &TEST_NWK_KEY).expect("NWK encrypt");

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

fn decode_outgoing_nwk(spinel_bytes: &[u8]) -> (NwkHeader, Vec<u8>) {
    let sp = decode_spinel_frame(spinel_bytes).expect("valid Spinel frame");
    assert_eq!(sp.header.iid, Iid::Zigbee);
    assert_eq!(sp.prop, Some(SpinelProp::StreamRaw));
    let mac = parse_frame(sp.payload).expect("valid 802.15.4 frame");
    let dec = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE))
        .expect("outgoing NWK decrypts");
    (dec.header, dec.payload)
}

fn build_report_on_off_aps(aps_counter: u8, ack_request: bool, on: bool) -> Vec<u8> {
    let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, aps_counter, ack_request).encode();
    let zcl = build_zcl_report_attributes(
        aps_counter,
        &[AttributeReport {
            attr_id: 0x0000,
            value: ZclValue::Bool(on),
        }],
    );
    aps.extend_from_slice(&zcl);
    aps
}

// ============================================================================
// 1. O(1) ApsDupTable & Host Duplicate Rejection (Zigbee PRO §2.2.8.4.2)
// ============================================================================

#[test]
fn aps_dup_table_o1_ttl_boundary_and_src_isolation() {
    let mut table = ApsDupTable::new(APS_DUP_TTL_US);
    assert!(table.is_empty());
    assert_eq!(table.len(), 0);

    let t0 = 1_000_000u64;
    // Fresh insert
    assert!(!table.check_and_insert(0x1234, 0x42, t0));
    assert_eq!(table.len(), 1);
    assert!(!table.is_empty());

    // Exact duplicate at t0 + 8s - 1 us -> rejected
    assert!(table.check_and_insert(0x1234, 0x42, t0 + APS_DUP_TTL_US - 1));
    assert_eq!(table.len(), 1);

    // Different src16 with identical aps_counter -> NOT dropped
    assert!(!table.check_and_insert(0x5678, 0x42, t0 + APS_DUP_TTL_US - 1));
    assert_eq!(table.len(), 2);

    // Same src16 with different aps_counter -> NOT dropped
    assert!(!table.check_and_insert(0x1234, 0x43, t0 + APS_DUP_TTL_US - 1));
    assert_eq!(table.len(), 3);

    // Exact 8s TTL expiry -> (0x1234, 0x42) pruned and accepted again
    assert!(!table.check_and_insert(0x1234, 0x42, t0 + APS_DUP_TTL_US));
    assert_eq!(table.len(), 3);

    // remove_src clears tracked entries for that device immediately
    table.remove_src(0x5678);
    assert_eq!(table.len(), 2);
    assert!(!table.check_and_insert(0x5678, 0x42, t0 + APS_DUP_TTL_US + 10));
    assert_eq!(table.len(), 3);
}

#[test]
fn host_aps_duplicate_within_8s_returns_event_without_dup_ack_and_recovers_after_ttl() {
    let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    let mut host = ZigbeeHost::new(cfg);
    host.permit_join(60, 0);

    let dev_a_short = 0x2222u16;
    let dev_a_ieee = 0x0015_8D00_2222_0001u64;
    let dev_b_short = 0x3333u16;
    let dev_b_ieee = 0x0015_8D00_3333_0002u64;
    let t0 = 5_000_000u64;

    // 1. Initial APS-ACKed unicast from dev A (aps_counter = 0x55) -> accepted + 1 APS ACK sent.
    let aps_payload = build_report_on_off_aps(0x55, true, true);
    let rx1 = build_device_nwk_data_spinel(
        dev_a_short,
        dev_a_ieee,
        COORD_SHORT,
        COORD_SHORT,
        1,
        &aps_payload,
    );
    let ev1 = host.handle_spinel_rx(&rx1, t0).expect("initial RX");
    assert!(matches!(ev1, HostEvent::AttributeReports { src_addr, .. } if src_addr == dev_a_short));

    let tx1 = host.tick(t0);
    assert_eq!(tx1.len(), 1, "initial APS-ACKed frame must emit 1 APS ACK");
    let (_, ack1_payload) = decode_outgoing_nwk(&tx1[0]);
    let ack1 = parse_aps_ack(&ack1_payload).expect("valid APS ACK");
    assert_eq!(ack1.frame_type, ApsFrameType::Ack);
    assert_eq!(ack1.aps_counter, 0x55);

    // 2. Duplicate (dev A, aps_counter = 0x55) within 8 s -> DuplicateApsFrame (ZCL suppressed)
    //    AND mandatory APS ACK emitted per Zigbee PRO §2.2.8.4.2 when ack_request == true.
    let rx2 = build_device_nwk_data_spinel(
        dev_a_short,
        dev_a_ieee,
        COORD_SHORT,
        COORD_SHORT,
        2,
        &aps_payload,
    );
    let ev2 = host
        .handle_spinel_rx(&rx2, t0 + APS_DUP_TTL_US - 1)
        .expect("dup RX");
    assert_eq!(
        ev2,
        HostEvent::DuplicateApsFrame {
            src_addr: dev_a_short,
            aps_counter: 0x55,
        }
    );
    let tx2 = host.tick(t0 + APS_DUP_TTL_US - 1);
    assert_eq!(
        tx2.len(),
        1,
        "duplicate APS frame with ack_request MUST still emit APS ACK per PRO §2.2.8.4.2"
    );
    let (_, ack2_payload) = decode_outgoing_nwk(&tx2[0]);
    let ack2 = parse_aps_ack(&ack2_payload).expect("valid duplicate APS ACK");
    assert_eq!(ack2.frame_type, ApsFrameType::Ack);
    assert_eq!(ack2.aps_counter, 0x55);

    // 3. Different src16 (dev B) with same aps_counter = 0x55 within 8 s -> NOT dropped.
    let rx_b = build_device_nwk_data_spinel(
        dev_b_short,
        dev_b_ieee,
        COORD_SHORT,
        COORD_SHORT,
        1,
        &aps_payload,
    );
    let ev_b = host
        .handle_spinel_rx(&rx_b, t0 + APS_DUP_TTL_US - 1)
        .expect("different src16 RX");
    assert!(
        matches!(ev_b, HostEvent::AttributeReports { src_addr, .. } if src_addr == dev_b_short)
    );
    let tx_b = host.tick(t0 + APS_DUP_TTL_US - 1);
    assert_eq!(tx_b.len(), 1, "different src16 must receive its APS ACK");

    // 4. Same (dev A, aps_counter = 0x55) at exact 8 s TTL expiry -> accepted again + APS ACK.
    let rx3 = build_device_nwk_data_spinel(
        dev_a_short,
        dev_a_ieee,
        COORD_SHORT,
        COORD_SHORT,
        3,
        &aps_payload,
    );
    let ev3 = host
        .handle_spinel_rx(&rx3, t0 + APS_DUP_TTL_US)
        .expect("post-TTL RX");
    assert!(matches!(ev3, HostEvent::AttributeReports { src_addr, .. } if src_addr == dev_a_short));
    let tx3 = host.tick(t0 + APS_DUP_TTL_US);
    assert_eq!(tx3.len(), 1, "post-TTL frame must emit APS ACK again");
    let (_, ack3_payload) = decode_outgoing_nwk(&tx3[0]);
    let ack3 = parse_aps_ack(&ack3_payload).expect("valid post-TTL APS ACK");
    assert_eq!(ack3.aps_counter, 0x55);
}

// ============================================================================
// 2. Full BDB §10 TCLK Handshake with tclk_rng_seed & Broadcast Verify-Key Drop
// ============================================================================

#[test]
fn bdb_tclk_handshake_auto_derives_unique_per_device_keys_and_confirms_success() {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.tclk_rng_seed = Some([0x3Cu8; 32]);
    let mut host = ZigbeeHost::new(cfg);
    host.permit_join(60, 0);

    let dev_a_short = 0x4101u16;
    let dev_a_ieee = 0x0015_8D00_4101_0001u64;
    let dev_b_short = 0x4102u16;
    let dev_b_ieee = 0x0015_8D00_4102_0002u64;

    let req_bytes = RequestKeyCommand::trust_center_link_key().encode();

    // Device A requests TCLK without pre-registration.
    let req_a_aps = encrypt_aps_command(1, 1, dev_a_ieee, &ZIGBEE_ALLIANCE_09_KEY, &req_bytes);
    let req_a_rx = build_device_nwk_data_spinel(
        dev_a_short,
        dev_a_ieee,
        COORD_SHORT,
        COORD_SHORT,
        1,
        &req_a_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&req_a_rx, 1_000).expect("req A"),
        HostEvent::TclkRequested {
            src_addr: dev_a_short,
            device_ieee: dev_a_ieee,
        }
    );
    let tx_a = host.tick(1_000);
    assert_eq!(tx_a.len(), 1);
    let (_, tk_a_nwk_payload) = decode_outgoing_nwk(&tx_a[0]);
    let (_, _, tk_a) =
        parse_transport_link_key_aps(&tk_a_nwk_payload, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE))
            .expect("Transport-Key(TCLK) A decrypts with ZigBeeAlliance09");
    assert_eq!(tk_a.dst_ieee, dev_a_ieee);
    assert_eq!(tk_a.src_ieee, COORD_IEEE);
    assert_ne!(tk_a.link_key, ZIGBEE_ALLIANCE_09_KEY);
    assert_ne!(tk_a.link_key, TEST_NWK_KEY);
    // Pending key must NOT be promoted before Verify-Key.
    assert_eq!(host.device_link_key(dev_a_ieee), ZIGBEE_ALLIANCE_09_KEY);

    // Device B requests TCLK -> must receive a distinct unique per-device TCLK.
    let req_b_aps = encrypt_aps_command(1, 1, dev_b_ieee, &ZIGBEE_ALLIANCE_09_KEY, &req_bytes);
    let req_b_rx = build_device_nwk_data_spinel(
        dev_b_short,
        dev_b_ieee,
        COORD_SHORT,
        COORD_SHORT,
        1,
        &req_b_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&req_b_rx, 2_000).expect("req B"),
        HostEvent::TclkRequested {
            src_addr: dev_b_short,
            device_ieee: dev_b_ieee,
        }
    );
    let tx_b = host.tick(2_000);
    assert_eq!(tx_b.len(), 1);
    let (_, tk_b_nwk_payload) = decode_outgoing_nwk(&tx_b[0]);
    let (_, _, tk_b) =
        parse_transport_link_key_aps(&tk_b_nwk_payload, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE))
            .expect("Transport-Key(TCLK) B decrypts with ZigBeeAlliance09");
    assert_ne!(tk_b.link_key, ZIGBEE_ALLIANCE_09_KEY);
    assert_ne!(tk_b.link_key, TEST_NWK_KEY);
    assert_ne!(
        tk_a.link_key, tk_b.link_key,
        "each device must derive a unique TCLK"
    );

    // Device A completes Verify-Key -> Confirm-Key(SUCCESS) & key promoted.
    let verify_a = VerifyKeyCommand::for_tclk(dev_a_ieee, &tk_a.link_key);
    let mut verify_a_aps = ApsHeader::command(2, false, false).encode();
    verify_a_aps.extend_from_slice(&verify_a.encode());
    let verify_a_rx = build_device_nwk_data_spinel(
        dev_a_short,
        dev_a_ieee,
        COORD_SHORT,
        COORD_SHORT,
        2,
        &verify_a_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&verify_a_rx, 3_000)
            .expect("verify A"),
        HostEvent::TclkVerified {
            device_ieee: dev_a_ieee,
        }
    );
    let confirm_a_tx = host.tick(3_000);
    assert_eq!(confirm_a_tx.len(), 1);
    let (_, confirm_a_payload) = decode_outgoing_nwk(&confirm_a_tx[0]);
    let (confirm_a_aps, confirm_a_hdr_len) =
        ApsHeader::parse(&confirm_a_payload).expect("Confirm-Key APS header");
    assert_eq!(confirm_a_aps.frame_type, ApsFrameType::Command);
    assert!(confirm_a_aps.security);
    let (_, confirm_a_dec) = zigbee_host::decrypt_aps_command_payload(
        &confirm_a_payload,
        confirm_a_hdr_len,
        &tk_a.link_key,
        Some(COORD_IEEE),
    )
    .expect("Confirm-Key A decrypts with newly verified TCLK");
    let confirm_a = ConfirmKeyCommand::parse(&confirm_a_dec).expect("Confirm-Key A payload");
    assert_eq!(confirm_a.status, APS_STATUS_SUCCESS);
    assert_eq!(confirm_a.key_type, REQUEST_KEY_TYPE_TC_LINK_KEY);
    assert_eq!(confirm_a.dst_ieee, dev_a_ieee);

    assert_eq!(host.device_link_key(dev_a_ieee), tk_a.link_key);
    assert_eq!(
        host.device_link_key(dev_b_ieee),
        ZIGBEE_ALLIANCE_09_KEY,
        "Device B must remain unpromoted until it verifies"
    );

    // Device B completes Verify-Key -> Confirm-Key(SUCCESS) & key promoted.
    let verify_b = VerifyKeyCommand::for_tclk(dev_b_ieee, &tk_b.link_key);
    let mut verify_b_aps = ApsHeader::command(2, false, false).encode();
    verify_b_aps.extend_from_slice(&verify_b.encode());
    let verify_b_rx = build_device_nwk_data_spinel(
        dev_b_short,
        dev_b_ieee,
        COORD_SHORT,
        COORD_SHORT,
        2,
        &verify_b_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&verify_b_rx, 4_000)
            .expect("verify B"),
        HostEvent::TclkVerified {
            device_ieee: dev_b_ieee,
        }
    );
    let confirm_b_tx = host.tick(4_000);
    assert_eq!(confirm_b_tx.len(), 1);
    let (_, confirm_b_payload) = decode_outgoing_nwk(&confirm_b_tx[0]);
    let (confirm_b_aps, confirm_b_hdr_len) =
        ApsHeader::parse(&confirm_b_payload).expect("Confirm-Key B APS header");
    assert!(confirm_b_aps.security);
    let (_, confirm_b_dec) = zigbee_host::decrypt_aps_command_payload(
        &confirm_b_payload,
        confirm_b_hdr_len,
        &tk_b.link_key,
        Some(COORD_IEEE),
    )
    .expect("Confirm-Key B decrypts with newly verified TCLK");
    let confirm_b = ConfirmKeyCommand::parse(&confirm_b_dec).expect("Confirm-Key B payload");
    assert_eq!(confirm_b.status, APS_STATUS_SUCCESS);
    assert_eq!(confirm_b.dst_ieee, dev_b_ieee);
    assert_eq!(host.device_link_key(dev_b_ieee), tk_b.link_key);
}

#[test]
fn bdb_tclk_broadcast_verify_key_is_dropped() {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.tclk_rng_seed = Some([0x7Au8; 32]);
    let mut host = ZigbeeHost::new(cfg);
    host.permit_join(60, 0);

    let dev_short = 0x4201u16;
    let dev_ieee = 0x0015_8D00_4201_0001u64;

    // Stage a pending TCLK via Request-Key(0x04).
    let req_bytes = RequestKeyCommand::trust_center_link_key().encode();
    let req_aps = encrypt_aps_command(1, 1, dev_ieee, &ZIGBEE_ALLIANCE_09_KEY, &req_bytes);
    let req_rx =
        build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 1, &req_aps);
    assert_eq!(
        host.handle_spinel_rx(&req_rx, 1_000).expect("req"),
        HostEvent::TclkRequested {
            src_addr: dev_short,
            device_ieee: dev_ieee,
        }
    );
    let tx = host.tick(1_000);
    let (_, tk_nwk_payload) = decode_outgoing_nwk(&tx[0]);
    let (_, _, tk) =
        parse_transport_link_key_aps(&tk_nwk_payload, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE))
            .expect("Transport-Key decrypts");

    // Send Verify-Key as an NWK + APS broadcast (Zigbee PRO §4.6.3.7.1 / BDB §10.2.5 forbids broadcast Verify-Key).
    let verify = VerifyKeyCommand::for_tclk(dev_ieee, &tk.link_key);
    let mut bcast_aps_hdr = ApsHeader::command(2, false, false);
    bcast_aps_hdr.delivery_mode = ApsDeliveryMode::Broadcast;
    let mut bcast_verify_aps = bcast_aps_hdr.encode();
    bcast_verify_aps.extend_from_slice(&verify.encode());
    let bcast_rx = build_device_nwk_data_spinel(
        dev_short,
        dev_ieee,
        0xFFFF, // NWK broadcast
        0xFFFF, // MAC broadcast
        2,
        &bcast_verify_aps,
    );

    let res = host.handle_spinel_rx(&bcast_rx, 2_000);
    assert!(
        !matches!(res, Ok(HostEvent::TclkVerified { .. })),
        "broadcast Verify-Key must NOT verify/promote pending TCLK, got {res:?}"
    );
    let emitted = host.tick(2_000);
    for raw in &emitted {
        let (nwk_hdr, _) = decode_outgoing_nwk(raw);
        assert_ne!(
            nwk_hdr.dst_addr, dev_short,
            "broadcast Verify-Key must be dropped without emitting Confirm-Key"
        );
    }
    assert_eq!(
        host.device_link_key(dev_ieee),
        ZIGBEE_ALLIANCE_09_KEY,
        "pending TCLK must remain unpromoted after dropped broadcast Verify-Key"
    );
}

#[test]
fn bdb_tclk_nwk_only_request_key_allowed_on_initial_join_and_rejected_after_tclk_or_for_non_tclk() {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.tclk_rng_seed = Some([0x5Au8; 32]);
    let mut host = ZigbeeHost::new(cfg);
    host.permit_join(60, 0);

    let dev_short = 0x4301u16;
    let dev_ieee = 0x54EF_4410_014F_615Eu64;

    // 1. NWK-only (aps.security = false) Request-Key(0x04) is rejected per 05-3474-23 Table 4-6/4-7.
    let req_bytes = RequestKeyCommand::trust_center_link_key().encode();
    let mut nwk_only_req_aps = ApsHeader::command(1, false, false).encode();
    nwk_only_req_aps.extend_from_slice(&req_bytes);
    let req_rx_unsec = build_device_nwk_data_spinel(
        dev_short,
        dev_ieee,
        COORD_SHORT,
        COORD_SHORT,
        1,
        &nwk_only_req_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&req_rx_unsec, 500),
        Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled))
    );

    // APS-encrypted Request-Key(0x04) succeeds for newly joined device while permit_join is open.
    let req_aps_sec = encrypt_aps_command(1, 1, dev_ieee, &ZIGBEE_ALLIANCE_09_KEY, &req_bytes);
    let req_rx = build_device_nwk_data_spinel(
        dev_short,
        dev_ieee,
        COORD_SHORT,
        COORD_SHORT,
        2,
        &req_aps_sec,
    );
    assert_eq!(
        host.handle_spinel_rx(&req_rx, 1_000)
            .expect("APS-encrypted Request-Key(TCLK) must succeed for newly joined device"),
        HostEvent::TclkRequested {
            src_addr: dev_short,
            device_ieee: dev_ieee,
        }
    );

    let tx = host.tick(1_000);
    assert_eq!(tx.len(), 1);
    let (_, tk_nwk_payload) = decode_outgoing_nwk(&tx[0]);
    let (_, _, tk) =
        parse_transport_link_key_aps(&tk_nwk_payload, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE))
            .expect("Transport-Key(TCLK) decrypts with ZigBeeAlliance09");
    assert_eq!(tk.dst_ieee, dev_ieee);
    assert_eq!(tk.src_ieee, COORD_IEEE);
    assert_ne!(tk.link_key, ZIGBEE_ALLIANCE_09_KEY);
    assert_eq!(host.device_link_key(dev_ieee), ZIGBEE_ALLIANCE_09_KEY);

    // 2. Device completes Verify-Key -> Confirm-Key(SUCCESS) & custom TCLK promoted.
    let verify = VerifyKeyCommand::for_tclk(dev_ieee, &tk.link_key);
    let mut verify_aps = ApsHeader::command(2, false, false).encode();
    verify_aps.extend_from_slice(&verify.encode());
    let verify_rx = build_device_nwk_data_spinel(
        dev_short,
        dev_ieee,
        COORD_SHORT,
        COORD_SHORT,
        3,
        &verify_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&verify_rx, 2_000)
            .expect("Verify-Key"),
        HostEvent::TclkVerified {
            device_ieee: dev_ieee,
        }
    );
    let confirm_tx = host.tick(2_000);
    assert_eq!(confirm_tx.len(), 1);
    let (_, confirm_payload) = decode_outgoing_nwk(&confirm_tx[0]);
    let (confirm_aps, confirm_hdr_len) =
        ApsHeader::parse(&confirm_payload).expect("Confirm-Key APS header");
    assert!(confirm_aps.security);
    let (_, confirm_dec) = zigbee_host::decrypt_aps_command_payload(
        &confirm_payload,
        confirm_hdr_len,
        &tk.link_key,
        Some(COORD_IEEE),
    )
    .expect("Confirm-Key decrypts with newly verified TCLK");
    let confirm = ConfirmKeyCommand::parse(&confirm_dec).expect("Confirm-Key payload");
    assert_eq!(confirm.status, APS_STATUS_SUCCESS);
    assert_eq!(confirm.key_type, REQUEST_KEY_TYPE_TC_LINK_KEY);
    assert_eq!(confirm.dst_ieee, dev_ieee);
    assert_eq!(host.device_link_key(dev_ieee), tk.link_key);

    // 3. Same device (already has a verified custom link key) sending NWK-only Request-Key(0x04)
    // must be rejected with SecurityNotEnabled.
    let mut nwk_only_req2_aps = ApsHeader::command(3, false, false).encode();
    nwk_only_req2_aps.extend_from_slice(&req_bytes);
    let req2_rx = build_device_nwk_data_spinel(
        dev_short,
        dev_ieee,
        COORD_SHORT,
        COORD_SHORT,
        4,
        &nwk_only_req2_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&req2_rx, 3_000),
        Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled)),
        "device with verified custom TCLK must use APS security for Request-Key"
    );

    // 4. Newly joined device sending NWK-only non-TCLK Request-Key (e.g. Application Link Key 0x02)
    // must still be rejected with SecurityNotEnabled.
    let dev2_short = 0x4302u16;
    let dev2_ieee = 0x54EF_4410_014F_615Fu64;
    let mut non_tclk_req = vec![0x08u8, 0x02u8]; // APS_CMD_REQUEST_KEY, key_type = 0x02 (app link key)
    non_tclk_req.extend_from_slice(&COORD_IEEE.to_le_bytes()); // partner_addr
    let mut non_tclk_aps = ApsHeader::command(1, false, false).encode();
    non_tclk_aps.extend_from_slice(&non_tclk_req);
    let non_tclk_rx = build_device_nwk_data_spinel(
        dev2_short,
        dev2_ieee,
        COORD_SHORT,
        COORD_SHORT,
        1,
        &non_tclk_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&non_tclk_rx, 4_000),
        Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled)),
        "NWK-only non-TCLK Request-Key must be rejected"
    );
}

// ============================================================================
// 3. Indirect TX Queue Cap (MAX_INDIRECT_TX_PER_DEVICE = 16)
// ============================================================================

#[test]
fn indirect_tx_queue_cap_evicts_four_oldest_and_delivers_sixteen_fifo_on_data_req() {
    assert_eq!(MAX_INDIRECT_TX_PER_DEVICE, 16);

    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.max_end_device_children = 2;
    let mut host = ZigbeeHost::new(cfg);
    host.permit_join(60, 0);

    let sleepy_ieee = 0x0015_8D00_51EE_0010u64;

    // Associate direct sleepy RFD (is_ffd = false, rx_on_when_idle = false -> capability = 0x80).
    let assoc_payload = [MAC_CMD_ASSOCIATION_REQUEST, 0b1000_0000];
    let mut assoc_psdu = [0u8; MAX_PSDU_LEN];
    let assoc_len = build_frame(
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
            seq_num: Some(1),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: Some(0xFFFF),
            src_addr: Addr::Extended(sleepy_ieee),
            aux_security: None,
            header_ies: &[],
            payload: &assoc_payload,
        },
        &mut assoc_psdu,
    )
    .expect("MAC assoc req builds");
    let assoc_ev = host
        .handle_spinel_rx(&wrap_psdu_in_spinel(&assoc_psdu[..assoc_len]), 1_000)
        .expect("assoc succeeds");
    let sleepy_short = match assoc_ev {
        HostEvent::AssociationResponded {
            assigned_short,
            status: MAC_ASSOC_STATUS_SUCCESS,
            ..
        } => assigned_short,
        other => panic!("expected AssociationResponded(SUCCESS), got {other:?}"),
    };
    let _ = host.tick(1_000);
    assert!(host.is_sleepy_direct_neighbor(sleepy_short));

    // Enqueue 20 frames (IDs 0..20) -> cap at 16 evicts oldest 4 (0, 1, 2, 3).
    for i in 0..20u8 {
        host.enqueue_indirect_tx_at(sleepy_ieee, vec![0xD0, i], 10_000 + u64::from(i) * 10);
    }
    assert_eq!(
        host.indirect_tx_len(sleepy_ieee),
        MAX_INDIRECT_TX_PER_DEVICE
    );

    // Helper to build a MAC DataReq from the sleepy child using its short address.
    let build_data_req = |seq: u8| -> Vec<u8> {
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
                dst_pan_id: Some(TEST_PAN_ID),
                dst_addr: Addr::Short(COORD_SHORT),
                src_pan_id: None,
                src_addr: Addr::Short(sleepy_short),
                aux_security: None,
                header_ies: &[],
                payload: &[MAC_CMD_DATA_REQUEST],
            },
            &mut psdu,
        )
        .expect("MAC DataReq builds");
        wrap_psdu_in_spinel(&psdu[..len])
    };

    // Poll 16 times -> must deliver newest 16 frames (4..=19) in strict FIFO order.
    let mut delivered_ids = Vec::with_capacity(MAX_INDIRECT_TX_PER_DEVICE);
    for poll_idx in 0..16u8 {
        let t = 20_000 + u64::from(poll_idx) * 100;
        let ev = host
            .handle_spinel_rx(&build_data_req(poll_idx + 10), t)
            .expect("DataReq handled");
        assert_eq!(
            ev,
            HostEvent::IndirectPoll {
                device_ieee: sleepy_ieee,
                frame_sent: true,
            }
        );
        let emitted = host.tick(t);
        let stream_raw: Vec<Vec<u8>> = emitted
            .iter()
            .filter_map(|raw| {
                let sp = decode_spinel_frame(raw).expect("valid spinel");
                (sp.prop == Some(SpinelProp::StreamRaw)).then(|| sp.payload.to_vec())
            })
            .collect();
        assert_eq!(stream_raw.len(), 1);
        assert_eq!(stream_raw[0].len(), 2);
        assert_eq!(stream_raw[0][0], 0xD0);
        delivered_ids.push(stream_raw[0][1]);

        if poll_idx == 15 {
            // Queue emptied on 16th poll -> FPB src-match remove frames emitted.
            let removes = emitted
                .iter()
                .filter(|raw| {
                    decode_spinel_frame(raw).expect("valid spinel").cmd
                        == SpinelCmd::PropValueRemove
                })
                .count();
            assert_eq!(removes, 2, "emptied queue must emit short+ext FPB remove");
        }
    }

    assert_eq!(delivered_ids, (4u8..20u8).collect::<Vec<_>>());
    assert_eq!(host.indirect_tx_len(sleepy_ieee), 0);

    // 17th DataReq finds queue empty.
    let ev_empty = host
        .handle_spinel_rx(&build_data_req(99), 30_000)
        .expect("17th DataReq");
    assert_eq!(
        ev_empty,
        HostEvent::IndirectPoll {
            device_ieee: sleepy_ieee,
            frame_sent: false,
        }
    );
    assert!(host.tick(30_000).is_empty());
}

// ============================================================================
// 4. Coordinator ZDO Auto-Responses (Zigbee PRO §2.4)
// ============================================================================

#[test]
fn coordinator_zdo_auto_responses_nwk_ieee_power_simple_and_mgmt_lqi_clamp() {
    let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    let mut host = ZigbeeHost::new(cfg);
    host.permit_join(60, 0);

    // Seed 260 neighbors (> 255) to verify Mgmt_Lqi_rsp clamping to 0xFF while respecting
    // MAX_DEVICES (128) fail-closed NWK anti-replay. First 128 use distinct Device_annce
    // senders; remaining 132 register via 1-hop Link Status reusing bound router 0x1001's
    // NWK security context.
    let helper_router_ieee = 0x0015_8D00_6000_0001u64;
    for i in 0..260u16 {
        let short = 0x1000 + i;
        let ieee = 0x0015_8D00_6000_0000 + u64::from(i);
        let annce = DeviceAnnce {
            tsn: 1,
            nwk_addr: short,
            ieee_addr: ieee,
            capability: 0b0000_1110, // FFD router, mains, rx_on_when_idle
        };
        let mut zdo_aps = ApsHeader::zdo(
            ApsDeliveryMode::Broadcast,
            ZDO_DEVICE_ANNCE,
            (i % 200) as u8 + 1,
            false,
        )
        .encode();
        zdo_aps.extend_from_slice(&annce.encode());
        let rx = if usize::from(i) < 128 {
            build_device_nwk_data_spinel(short, ieee, COORD_SHORT, COORD_SHORT, 1, &zdo_aps)
        } else {
            let nwk_hdr = NwkHeader {
                frame_ctrl: NwkFrameControl::command_secured(),
                dst_addr: 0xFFFC,
                src_addr: short,
                radius: 1,
                seq_num: (i & 0xFF) as u8,
                dst_ieee: None,
                src_ieee: None,
                multicast_ctrl: None,
                source_route: None,
            };
            let aux = NwkAuxSecHeader::network_key(u32::from(i) + 10, helper_router_ieee, 0);
            let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, &[0x08, 0x60], &TEST_NWK_KEY).unwrap();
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
                        frame_version: FrameVersion::Ieee2003,
                        src_addr_mode: AddrMode::Short,
                    },
                    seq_num: Some((i & 0xFF) as u8),
                    dst_pan_id: Some(TEST_PAN_ID),
                    dst_addr: Addr::Short(COORD_SHORT),
                    src_pan_id: None,
                    src_addr: Addr::Short(short),
                    aux_security: None,
                    header_ies: &[],
                    payload: &enc_nwk,
                },
                &mut psdu,
            )
            .unwrap();
            let sp = SpinelFrame {
                header: SpinelHeader::new(Iid::Zigbee, 0),
                cmd: SpinelCmd::PropValueIs,
                prop: Some(SpinelProp::StreamRaw),
                payload: &psdu[..psdu_len],
            };
            let mut raw = vec![0u8; psdu_len + 16];
            let sp_len = encode_spinel_frame(&sp, &mut raw).unwrap();
            raw.truncate(sp_len);
            raw
        };
        host.handle_spinel_rx(&rx, 1_000 + u64::from(i))
            .expect("Device_annce accepted");
    }
    let _ = host.tick(5_000);

    let requester_short = 0x1000u16;
    let requester_ieee = 0x0015_8D00_6000_0000u64;

    let mut send_zdo = |cluster: u16, aps_cnt: u8, nwk_fc: u32, payload: &[u8]| -> Vec<u8> {
        let mut zdo_aps =
            ApsHeader::zdo(ApsDeliveryMode::Unicast, cluster, aps_cnt, false).encode();
        zdo_aps.extend_from_slice(payload);
        let rx = build_device_nwk_data_spinel(
            requester_short,
            requester_ieee,
            COORD_SHORT,
            COORD_SHORT,
            nwk_fc,
            &zdo_aps,
        );
        let t = 10_000 + u64::from(nwk_fc) * 10;
        let ev = host.handle_spinel_rx(&rx, t).expect("ZDO req handled");
        assert!(matches!(
            ev,
            HostEvent::ZdoRequestReplied {
                src_addr,
                cluster_id,
                ..
            } if src_addr == requester_short && cluster_id == cluster
        ));
        let tx = host.tick(t);
        assert_eq!(tx.len(), 1);
        let (_, nwk_payload) = decode_outgoing_nwk(&tx[0]);
        let (aps, aps_len) = ApsHeader::parse(&nwk_payload).expect("ZDO rsp APS header");
        assert_eq!(aps.cluster_id, Some(cluster | 0x8000));
        nwk_payload[aps_len..].to_vec()
    };

    // 4.1 NWK_addr_req (0x0000) for coordinator and for a known neighbor
    let nwk_coord_rsp = AddrRsp::parse(&send_zdo(
        ZDO_NWK_ADDR_REQ,
        10,
        10,
        &NwkAddrReq {
            tsn: 10,
            ieee_addr: COORD_IEEE,
            request_type: 0,
            start_index: 0,
        }
        .encode(),
    ))
    .expect("NWK_addr_rsp coord");
    assert_eq!(nwk_coord_rsp.tsn, 10);
    assert_eq!(nwk_coord_rsp.status, ZDO_STATUS_SUCCESS);
    assert_eq!(nwk_coord_rsp.nwk_addr, COORD_SHORT);
    assert_eq!(nwk_coord_rsp.ieee_addr, COORD_IEEE);

    // Router neighbor must NOT be proxy-answered; unicast query returns DEVICE_NOT_FOUND.
    let known_neighbor_ieee = 0x0015_8D00_6000_0005u64;
    let nwk_dev_rsp = AddrRsp::parse(&send_zdo(
        ZDO_NWK_ADDR_REQ,
        11,
        11,
        &NwkAddrReq {
            tsn: 11,
            ieee_addr: known_neighbor_ieee,
            request_type: 0,
            start_index: 0,
        }
        .encode(),
    ))
    .expect("NWK_addr_rsp router neighbor miss");
    assert_eq!(nwk_dev_rsp.status, ZDO_STATUS_DEVICE_NOT_FOUND);
    assert_eq!(nwk_dev_rsp.nwk_addr, 0xFFFF);
    assert_eq!(nwk_dev_rsp.ieee_addr, known_neighbor_ieee);

    // 4.2 IEEE_addr_req (0x0001) for coordinator and for a router neighbor (not proxy-answered)
    let ieee_coord_rsp = AddrRsp::parse(&send_zdo(
        ZDO_IEEE_ADDR_REQ,
        12,
        12,
        &IeeeAddrReq {
            tsn: 12,
            nwk_addr_of_interest: COORD_SHORT,
            request_type: 0,
            start_index: 0,
        }
        .encode(),
    ))
    .expect("IEEE_addr_rsp coord");
    assert_eq!(ieee_coord_rsp.tsn, 12);
    assert_eq!(ieee_coord_rsp.status, ZDO_STATUS_SUCCESS);
    assert_eq!(ieee_coord_rsp.ieee_addr, COORD_IEEE);
    assert_eq!(ieee_coord_rsp.nwk_addr, COORD_SHORT);

    let ieee_dev_rsp = AddrRsp::parse(&send_zdo(
        ZDO_IEEE_ADDR_REQ,
        13,
        13,
        &IeeeAddrReq {
            tsn: 13,
            nwk_addr_of_interest: 0x1005,
            request_type: 0,
            start_index: 0,
        }
        .encode(),
    ))
    .expect("IEEE_addr_rsp router neighbor miss");
    assert_eq!(ieee_dev_rsp.status, ZDO_STATUS_DEVICE_NOT_FOUND);
    assert_eq!(ieee_dev_rsp.ieee_addr, u64::MAX);
    assert_eq!(ieee_dev_rsp.nwk_addr, 0x1005);

    // 4.3 Power_Desc_req (0x0003)
    let power_rsp = PowerDescRsp::parse(&send_zdo(
        ZDO_POWER_DESC_REQ,
        14,
        14,
        &build_power_desc_req(14, COORD_SHORT),
    ))
    .expect("Power_Desc_rsp");
    assert_eq!(power_rsp.tsn, 14);
    assert_eq!(power_rsp.status, ZDO_STATUS_SUCCESS);
    assert_eq!(power_rsp.nwk_addr_of_interest, COORD_SHORT);
    assert_eq!(power_rsp.power_descriptor, COORDINATOR_POWER_DESC);

    // 4.4 Simple_Desc_req (0x0004): ep 1 (SUCCESS) vs invalid ep 99 (INVALID_EP)
    let simple_ok = SimpleDescRsp::parse(&send_zdo(
        ZDO_SIMPLE_DESC_REQ,
        15,
        15,
        &build_simple_desc_req(15, COORD_SHORT, 1),
    ))
    .expect("Simple_Desc_rsp ep 1");
    assert_eq!(simple_ok.tsn, 15);
    assert_eq!(simple_ok.status, ZDO_STATUS_SUCCESS);
    assert_eq!(simple_ok.nwk_addr_of_interest, COORD_SHORT);
    let desc = simple_ok
        .descriptor
        .expect("ep 1 must include SimpleDescriptor");
    assert_eq!(desc, SimpleDescriptor::coordinator_ep1());
    assert_eq!(desc.endpoint, 1);
    assert_eq!(desc.profile_id, PROFILE_HA);

    let simple_bad = SimpleDescRsp::parse(&send_zdo(
        ZDO_SIMPLE_DESC_REQ,
        16,
        16,
        &build_simple_desc_req(16, COORD_SHORT, 99),
    ))
    .expect("Simple_Desc_rsp ep 99");
    assert_eq!(simple_bad.tsn, 16);
    assert_eq!(simple_bad.status, ZDO_STATUS_NOT_ACTIVE);
    assert_eq!(simple_bad.nwk_addr_of_interest, COORD_SHORT);
    assert!(simple_bad.descriptor.is_none());

    // 4.5 Mgmt_Lqi_req (0x0031): 128 bound router announcements populate NeighborTable (the 132
    // spoofed Link Status frames reusing helper_router_ieee are rejected by EE11-2), paginated in
    // 2-entry slices starting at 0x1000.
    let lqi_page0 = MgmtLqiRsp::parse(&send_zdo(
        ZDO_MGMT_LQI_REQ,
        17,
        17,
        &build_mgmt_lqi_req(17, 0),
    ))
    .expect("Mgmt_Lqi_rsp page 0");
    assert_eq!(lqi_page0.tsn, 17);
    assert_eq!(lqi_page0.status, ZDO_STATUS_SUCCESS);
    assert_eq!(lqi_page0.neighbor_table_entries, 128);
    assert_eq!(lqi_page0.start_index, 0);
    assert_eq!(lqi_page0.entries.len(), MGMT_LQI_MAX_ENTRIES_PER_RSP);
    assert_eq!(lqi_page0.entries[0].network_addr, 0x1000);
    assert_eq!(lqi_page0.entries[1].network_addr, 0x1001);

    let lqi_page1 = MgmtLqiRsp::parse(&send_zdo(
        ZDO_MGMT_LQI_REQ,
        18,
        18,
        &build_mgmt_lqi_req(18, 2),
    ))
    .expect("Mgmt_Lqi_rsp page 1");
    assert_eq!(lqi_page1.neighbor_table_entries, 128);
    assert_eq!(lqi_page1.start_index, 2);
    assert_eq!(lqi_page1.entries.len(), MGMT_LQI_MAX_ENTRIES_PER_RSP);
    assert_eq!(lqi_page1.entries[0].network_addr, 0x1002);
    assert_eq!(lqi_page1.entries[1].network_addr, 0x1003);

    let simple_oob = SimpleDescRsp::parse(&send_zdo(
        ZDO_SIMPLE_DESC_REQ,
        19,
        19,
        &build_simple_desc_req(19, COORD_SHORT, 0),
    ))
    .expect("Simple_Desc_rsp ep 0");
    assert_eq!(simple_oob.tsn, 19);
    assert_eq!(simple_oob.status, ZDO_STATUS_INVALID_EP);
    assert_eq!(simple_oob.nwk_addr_of_interest, COORD_SHORT);
    assert!(simple_oob.descriptor.is_none());
}

// ============================================================================
// 5. Versioned TLV Snapshot Persistence & Corruption/Truncation Rejection
// ============================================================================

fn make_test_snapshot(device_count: u16) -> CoordinatorSnapshot {
    let mut devices = Vec::with_capacity(usize::from(device_count));
    for i in 0..device_count {
        let link_key = if i % 2 == 0 {
            let mut k = [0x11u8; 16];
            k[0..2].copy_from_slice(&i.to_le_bytes());
            k[14..16].copy_from_slice(&(!i).to_le_bytes());
            Some(k)
        } else {
            None
        };
        devices.push(DeviceSnapshotEntry {
            ieee_addr: 0x0015_8D00_8000_0000 + u64::from(i),
            short_addr: 0x2000 + i,
            incoming_nwk_fc: 10_000 + u32::from(i) * 7,
            incoming_aps_fc: 2_000 + u32::from(i) * 3,
            link_key,
            has_nwk_fc: true,
            has_aps_fc: true,
            is_end_device: false,
            rx_on_when_idle: true,
            end_device_timeout_idx: None,
        });
    }
    CoordinatorSnapshot {
        pan_id: TEST_PAN_ID,
        extended_pan_id: COORD_IEEE,
        ext_addr: COORD_IEEE,
        channel: TEST_CHANNEL,
        nwk_update_id: 5,
        network_key: TEST_NWK_KEY,
        network_key_seq_num: 2,
        outgoing_nwk_fc: 123_456,
        tc_link_key: ZIGBEE_ALLIANCE_09_KEY,
        outgoing_aps_fc: 78_901,
        devices,
        gp_keys: Vec::new(),
        gp_replay: Vec::new(),
    }
}

#[test]
fn snapshot_tlv_roundtrip_200_devices_link_keys_and_frame_counters() {
    let original = make_test_snapshot(200);
    let exact_len = snapshot_encoded_len(&original);

    // Undersized buffer returns BufferTooSmall without panic.
    let mut small = vec![0u8; exact_len - 1];
    assert_eq!(
        encode_snapshot_into(&original, &mut small),
        Err(NvError::BufferTooSmall {
            needed: exact_len,
            available: exact_len - 1,
        })
    );

    // Restore into host1 -> export -> TLV encode -> MemNvStore -> decode -> restore into host2.
    let mut host1_cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    host1_cfg.nwk_update_id = original.nwk_update_id;
    host1_cfg.network_key_seq_num = original.network_key_seq_num;
    let mut host1 = ZigbeeHost::new(host1_cfg.clone());
    host1.restore_snapshot(&original);

    let jumped_nwk_fc = 123_456 + SNAPSHOT_FC_SAFETY_JUMP;
    let jumped_aps_fc = 78_901 + SNAPSHOT_FC_SAFETY_JUMP;
    assert_eq!(host1.nwk_frame_counter(), jumped_nwk_fc);
    assert_eq!(host1.aps_frame_counter(), jumped_aps_fc);
    for dev in &original.devices {
        assert_eq!(host1.short_to_ieee(dev.short_addr), Some(dev.ieee_addr));
        let expected_key = dev.link_key.unwrap_or(ZIGBEE_ALLIANCE_09_KEY);
        assert_eq!(host1.device_link_key(dev.ieee_addr), expected_key);
    }

    let exported = host1.export_snapshot();
    let mut expected_exported = original.clone();
    expected_exported.outgoing_nwk_fc = jumped_nwk_fc;
    expected_exported.outgoing_aps_fc = jumped_aps_fc;
    assert_eq!(exported, expected_exported);

    let blob = encode_snapshot(&exported);
    assert_eq!(blob.len(), exact_len);
    assert_eq!(&blob[0..4], &SNAPSHOT_MAGIC);

    let mut nv = MemNvStore::new();
    nv.write("coord_snapshot", &blob).expect("NV write");
    let persisted = nv.read_vec("coord_snapshot").expect("NV read");
    let decoded = decode_snapshot(&persisted).expect("TLV decode");
    assert_eq!(decoded, expected_exported);
    assert_eq!(decoded.devices.len(), 200);

    let mut host2 = ZigbeeHost::new(host1_cfg);
    host2.restore_snapshot(&decoded);
    let mut expected_host2 = expected_exported.clone();
    expected_host2.outgoing_nwk_fc += SNAPSHOT_FC_SAFETY_JUMP;
    expected_host2.outgoing_aps_fc += SNAPSHOT_FC_SAFETY_JUMP;
    assert_eq!(host2.export_snapshot(), expected_host2);
    assert_eq!(host2.export_incoming_frame_counters().len(), 200);
    assert_eq!(host2.export_incoming_aps_frame_counters().len(), 200);

    // Monotonic non-regression: restoring a stale snapshot with lower frame counters must NOT regress.
    let mut stale = original.clone();
    stale.outgoing_nwk_fc = 50;
    stale.outgoing_aps_fc = 10;
    stale.devices[0].incoming_nwk_fc = 1;
    stale.devices[0].incoming_aps_fc = 1;
    host2.restore_snapshot(&stale);
    assert_eq!(host2.nwk_frame_counter(), expected_host2.outgoing_nwk_fc);
    assert_eq!(host2.aps_frame_counter(), expected_host2.outgoing_aps_fc);
    assert_eq!(
        host2.export_snapshot().devices[0].incoming_nwk_fc,
        original.devices[0].incoming_nwk_fc
    );
    assert_eq!(
        host2.export_snapshot().devices[0].incoming_aps_fc,
        original.devices[0].incoming_aps_fc
    );
}

#[test]
fn snapshot_tlv_rejects_every_truncation_and_corruption_mode() {
    let snap = make_test_snapshot(3);
    let blob = encode_snapshot(&snap);
    assert_eq!(decode_snapshot(&blob).expect("valid blob decodes"), snap);

    // 1. Every possible truncation length 0..blob.len() must be rejected cleanly.
    for cut in 0..blob.len() {
        assert_eq!(
            decode_snapshot(&blob[..cut]),
            Err(NvError::BackendError),
            "truncated snapshot of len {cut} (full {}) must be rejected",
            blob.len()
        );
    }

    // 2. Corrupted magic bytes
    for byte_idx in 0..4 {
        let mut bad = blob.clone();
        bad[byte_idx] ^= 0x55;
        assert_eq!(decode_snapshot(&bad), Err(NvError::BackendError));
    }

    // 3. Unsupported versions (0 and 3)
    for bad_ver in [0u16, 3u16, u16::MAX] {
        let mut bad = blob.clone();
        bad[4..6].copy_from_slice(&bad_ver.to_le_bytes());
        assert_eq!(decode_snapshot(&bad), Err(NvError::BackendError));
    }

    // 4. Inflated payload_len header
    let mut inflated = blob.clone();
    let orig_len = u32::from_le_bytes([blob[6], blob[7], blob[8], blob[9]]);
    inflated[6..10].copy_from_slice(&(orig_len + 1).to_le_bytes());
    assert_eq!(decode_snapshot(&inflated), Err(NvError::BackendError));

    // 5. Wrong scalar TLV length (first TLV is TAG_PAN_ID = 0x01, len = 2 -> corrupt len to 1)
    let mut bad_scalar_len = blob.clone();
    bad_scalar_len[11..13].copy_from_slice(&1u16.to_le_bytes());
    assert_eq!(decode_snapshot(&bad_scalar_len), Err(NvError::BackendError));

    // 6. Corrupted TLV length exceeding payload boundary
    let mut bad_tlv_len = blob.clone();
    bad_tlv_len[11..13].copy_from_slice(&0xFFFFu16.to_le_bytes());
    assert_eq!(decode_snapshot(&bad_tlv_len), Err(NvError::BackendError));

    // 7. Empty payload (missing required fields)
    let mut empty_payload = Vec::from(SNAPSHOT_MAGIC);
    empty_payload.extend_from_slice(&1u16.to_le_bytes());
    empty_payload.extend_from_slice(&0u32.to_le_bytes());
    assert_eq!(decode_snapshot(&empty_payload), Err(NvError::BackendError));

    // 8. Invalid has_key sentinel (2) inside a TAG_DEVICE_ENTRY TLV
    let mut bad_has_key = blob.clone();
    // Fixed header (10) + 10 scalar TLVs (91) = offset 101 is first TAG_DEVICE_ENTRY;
    // +3 TLV hdr + 18 bytes = offset 122 is has_key flag.
    assert_eq!(bad_has_key[101], 0x10);
    bad_has_key[122] = 0x02;
    assert_eq!(decode_snapshot(&bad_has_key), Err(NvError::BackendError));

    // 9. Missing required TAG_OUTGOING_NWK_FC (0x08) or TAG_OUTGOING_APS_FC (0x0A) -> BackendError
    //    (replacing the tag with an unknown tag 0xFE simulates omission without corrupting framing).
    for required_tag in [0x08u8, 0x0Au8] {
        let mut omitted = blob.clone();
        let mut pos = 10usize;
        let mut replaced = false;
        while pos + 3 <= omitted.len() {
            let tag = omitted[pos];
            let len = u16::from_le_bytes([omitted[pos + 1], omitted[pos + 2]]) as usize;
            if tag == required_tag {
                omitted[pos] = 0xFE;
                replaced = true;
                break;
            }
            pos += 3 + len;
        }
        assert!(replaced, "tag 0x{required_tag:02X} not found in snapshot");
        assert_eq!(
            decode_snapshot(&omitted),
            Err(NvError::BackendError),
            "omitting required FC tag 0x{required_tag:02X} must fail decode"
        );
    }
}

#[test]
fn bdb_tclk_retries_not_suppressed_by_aps_dup_table_and_recorded_in_diag() {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.tclk_rng_seed = Some([0x77u8; 32]);
    let mut host = ZigbeeHost::new(cfg);
    host.permit_join(60, 0);

    // Case 1: APS-encrypted Request-Key & Verify-Key retries with ack_request=true and same aps_counter.
    let dev_short = 0x4302u16;
    let dev_ieee = 0x54EF_4410_014F_615Eu64;

    let req_bytes = RequestKeyCommand::trust_center_link_key().encode();
    let req_aps = encrypt_aps_command(7, 1, dev_ieee, &ZIGBEE_ALLIANCE_09_KEY, &req_bytes);
    let mut req_aps_ack = req_aps;
    req_aps_ack[0] |= 1 << 6; // ack_request = true
                              // Re-encrypt with ack_request = true in APS FCF so AAD matches!
    let req_aps_hdr = ApsHeader::command(7, true, true);
    let mut req_aps = req_aps_hdr.encode();
    let req_aux = NwkAuxSecHeader {
        key_type: ZigbeeKeyType::DataKey,
        extended_nonce: true,
        sec_ctrl_upper: 0,
        frame_counter: 1,
        source_ieee: Some(dev_ieee),
        key_seq_num: None,
    };
    let mut aad = req_aps.clone();
    aad.extend_from_slice(&req_aux.encode_crypto());
    let nonce = zigbee_host::build_zigbee_nonce(dev_ieee, 1, req_aux.sec_ctrl_crypto());
    let mut ct = req_bytes.clone();
    let mut mic = [0u8; 4];
    ieee802154_core::aes_ccm::ccm_star_encrypt(
        &ZIGBEE_ALLIANCE_09_KEY,
        &nonce,
        &aad,
        &mut ct,
        ieee802154_core::aes_ccm::SecurityLevel::EncMic32,
        &mut mic,
    )
    .unwrap();
    req_aps.extend_from_slice(&req_aux.encode_wire());
    req_aps.extend_from_slice(&ct);
    req_aps.extend_from_slice(&mic);
    let _ = req_aps_ack;

    let req_rx1 =
        build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 1, &req_aps);
    assert_eq!(
        host.handle_spinel_rx(&req_rx1, 100_000).expect("req1"),
        HostEvent::TclkRequested {
            src_addr: dev_short,
            device_ieee: dev_ieee,
        }
    );
    let tx1 = host.tick(100_000);
    // APS ACK + Transport-Key(TCLK)
    assert_eq!(tx1.len(), 2);
    let (_, tk1_nwk_payload) = decode_outgoing_nwk(&tx1[1]);
    let (_, _, tk1) =
        parse_transport_link_key_aps(&tk1_nwk_payload, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE))
            .expect("tk1");

    // Retry with identical aps_counter=7 within dup TTL: MUST NOT be suppressed, MUST re-send same staged key.
    let req_rx2 =
        build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 2, &req_aps);
    assert_eq!(
        host.handle_spinel_rx(&req_rx2, 500_000)
            .expect("req2 retry"),
        HostEvent::TclkRequested {
            src_addr: dev_short,
            device_ieee: dev_ieee,
        }
    );
    let tx2 = host.tick(500_000);
    assert_eq!(tx2.len(), 2);
    let (_, tk2_nwk_payload) = decode_outgoing_nwk(&tx2[1]);
    let (_, _, tk2) =
        parse_transport_link_key_aps(&tk2_nwk_payload, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE))
            .expect("tk2");
    assert_eq!(tk1.link_key, tk2.link_key);

    // Verify-Key with ack_request=true, then retry with identical aps_counter=8.
    let verify = VerifyKeyCommand::for_tclk(dev_ieee, &tk1.link_key);
    let mut verify_aps = ApsHeader::command(8, false, true).encode();
    verify_aps.extend_from_slice(&verify.encode());

    let verify_rx1 = build_device_nwk_data_spinel(
        dev_short,
        dev_ieee,
        COORD_SHORT,
        COORD_SHORT,
        3,
        &verify_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&verify_rx1, 900_000)
            .expect("verify1"),
        HostEvent::TclkVerified {
            device_ieee: dev_ieee,
        }
    );
    let vtx1 = host.tick(900_000);
    assert_eq!(vtx1.len(), 2);
    let (confirm_nwk_hdr, confirm_payload) = decode_outgoing_nwk(&vtx1[1]);
    assert_eq!(
        confirm_nwk_hdr.src_ieee, None,
        "Confirm-Key omits NWK src_ieee (matches Transport-Key(TCLK) and zigbee-on-host)"
    );
    assert_eq!(
        confirm_nwk_hdr.dst_ieee, None,
        "Confirm-Key omits NWK dst_ieee"
    );
    let (confirm_aps, confirm_hdr_len) = ApsHeader::parse(&confirm_payload).expect("confirm hdr");
    assert!(confirm_aps.security);
    let (confirm_aux, _) =
        NwkAuxSecHeader::parse(&confirm_payload[confirm_hdr_len..]).expect("confirm aux");
    assert_eq!(confirm_aux.key_type, ZigbeeKeyType::DataKey);
    assert!(confirm_aux.extended_nonce);
    assert_eq!(confirm_aux.source_ieee, Some(COORD_IEEE));
    let (_, confirm_dec) = zigbee_host::decrypt_aps_command_payload(
        &confirm_payload,
        confirm_hdr_len,
        &tk1.link_key,
        Some(COORD_IEEE),
    )
    .expect("Confirm-Key decrypts with newly verified TCLK");
    let confirm = ConfirmKeyCommand::parse(&confirm_dec).expect("confirm");
    assert_eq!(confirm.status, APS_STATUS_SUCCESS);

    // R6 S12-2: While Confirm-Key is still unACKed (`pending_confirm_key_retries` contains
    // `dev_short`), a retried NWK-only Verify-Key with the same aps_counter MUST NOT be
    // dropped as a duplicate so a device that missed Confirm-Key can complete TCLK exchange.
    let verify_rx2 = build_device_nwk_data_spinel(
        dev_short,
        dev_ieee,
        COORD_SHORT,
        COORD_SHORT,
        4,
        &verify_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&verify_rx2, 1_300_000)
            .expect("verify2 while confirm unACKed"),
        HostEvent::TclkVerified {
            device_ieee: dev_ieee,
        }
    );
    // Once Confirm-Key is ACKed (clearing `pending_confirm_key_retries`), subsequent duplicate
    // Verify-Key frames with the same aps_counter are deduplicated by aps_dup_table.
    let vtx2 = host.tick(1_300_000);
    let (_, confirm2_payload) = decode_outgoing_nwk(vtx2.last().expect("Confirm-Key re-tx"));
    let (confirm2_aps, _) = ApsHeader::parse(&confirm2_payload).expect("confirm2 aps");
    let ack_aps = [0x12u8, confirm2_aps.aps_counter];
    let ack_rx =
        build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, COORD_SHORT, 5, &ack_aps);
    let _ = host
        .handle_spinel_rx(&ack_rx, 1_400_000)
        .expect("confirm ack");

    let verify_rx3 = build_device_nwk_data_spinel(
        dev_short,
        dev_ieee,
        COORD_SHORT,
        COORD_SHORT,
        6,
        &verify_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&verify_rx3, 1_500_000)
            .expect("verify3 dup after confirm ack"),
        HostEvent::DuplicateApsFrame {
            src_addr: dev_short,
            aps_counter: 8,
        }
    );
    let _ = host.tick(1_500_000);

    // Case 2: APS-encrypted Request-Key verbatim retry (same aps_fc, aps_counter, ack_request=true).
    let dev2_short = 0x4303u16;
    let dev2_ieee = 0x54EF_4410_014F_615Fu64;
    let enc_req = {
        let aps_hdr = ApsHeader::command(11, true, true).encode();
        let aux = NwkAuxSecHeader {
            key_type: ZigbeeKeyType::DataKey,
            extended_nonce: true,
            sec_ctrl_upper: 0,
            frame_counter: 1,
            source_ieee: Some(dev2_ieee),
            key_seq_num: None,
        };
        let mut aad = Vec::with_capacity(aps_hdr.len() + aux.encoded_len());
        aad.extend_from_slice(&aps_hdr);
        aad.extend_from_slice(&aux.encode_crypto());
        let mut ct = req_bytes.to_vec();
        let nonce = build_zigbee_nonce(dev2_ieee, 1, aux.sec_ctrl_crypto());
        let mut mic = [0u8; 4];
        ccm_star_encrypt(
            &ZIGBEE_ALLIANCE_09_KEY,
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
    };
    let enc_rx1 = build_device_nwk_data_spinel(
        dev2_short,
        dev2_ieee,
        COORD_SHORT,
        COORD_SHORT,
        10,
        &enc_req,
    );
    assert_eq!(
        host.handle_spinel_rx(&enc_rx1, 2_000_000)
            .expect("enc req1"),
        HostEvent::TclkRequested {
            src_addr: dev2_short,
            device_ieee: dev2_ieee,
        }
    );
    let etx1 = host.tick(2_000_000);
    // 2 frames for dev2 (APS ACK + Transport-Key); dev1's Confirm-Key was already ACKed above.
    assert_eq!(etx1.len(), 2);

    let enc_rx2 = build_device_nwk_data_spinel(
        dev2_short,
        dev2_ieee,
        COORD_SHORT,
        COORD_SHORT,
        11,
        &enc_req,
    );
    assert_eq!(
        host.handle_spinel_rx(&enc_rx2, 2_400_000)
            .expect("enc req2 verbatim retry"),
        HostEvent::TclkRequested {
            src_addr: dev2_short,
            device_ieee: dev2_ieee,
        }
    );
    let etx2 = host.tick(2_400_000);
    assert_eq!(etx2.len(), 2);

    // Diagnostic ring must contain our chronological events.
    let mut diag = [0u8; 200];
    let diag_len = host.encode_tclk_diag(&mut diag);
    assert!(diag_len >= 4 + 8 * 8);
    let total = u16::from_le_bytes([diag[0], diag[1]]);
    let count = diag[2];
    assert_eq!(total, 12);
    assert_eq!(count, 12);
}
