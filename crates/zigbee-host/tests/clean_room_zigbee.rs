//! Clean-room Zigbee PRO & StormShaper specification test suite (P0 catalog items).
//!
//! Covers:
//! - CR12 / CR39: Outgoing NWK frame counter exhaustion (no wraparound, no plaintext fallback)
//!   and RX rejection of unsecured (`Security=0`), bad-MIC, and replayed/stale frames.
//! - CR40: APS header delivery modes (Unicast, Broadcast, Groupcast, Data ACK, Command ACK),
//!   obsolete `delivery_mode = 0b01` rejection, and modulo-256 APS counter wraparound `254 -> 255 -> 0 -> 1`.
//! - CR41: Zigbee 3.0 TCLK `Verify-Key` with 1-bit flipped AES-MMO hash rejects promotion and
//!   replies with `Confirm-Key` `APS_STATUS_SECURITY_FAIL`.
//! - CR42: BDB install-code derivation across all 4 valid lengths (8, 10, 14, 18), byte-swapped CRC
//!   and invalid-length rejection, and streaming chunked `AesMmo128` equivalence across Annex B.6
//!   padding/length boundaries `[0, 13, 14, 15, 16, 17, 8191, 8192, 8203]`.
//! - CR44: `short_to_ieee` table rejects poisoning from unauthenticated (`Security=0`) and
//!   bad-MIC frames while authentic victim frames continue to decrypt.
//! - CR47: StormShaper opposite-polarity partial group overlap within the 100 ms coalescing window.
//! - CR49: IEEE 802.15.4 `macTransactionPersistenceTime` exact boundary (`-1`, `0`, `+1`) and
//!   Spinel `PropValueRemove` FPB clearing.

#![forbid(unsafe_code)]

use ieee802154_core::aes_ccm::Aes128;
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    aes_mmo_hash, build_aps_ack, parse_aps_ack, parse_zcl_on_off, OnOffCmd,
};
use zigbee_host::{
    decrypt_nwk_frame, derive_install_code_link_key, encrypt_nwk_frame, zigbee_install_code_crc16,
    ApsDeliveryMode, ApsFrameType, ApsHeader, ApsZclError, ConfirmKeyCommand, HostError, HostEvent,
    NwkAuxSecHeader, NwkError, NwkFrameControl, NwkFrameType, NwkHeader, ScheduledTx, StormShaper,
    StormShaperConfig, VerifyKeyCommand, ZigbeeHost, ZigbeeHostConfig, ZigbeeKeyType,
    APS_STATUS_SECURITY_FAIL, APS_STATUS_SUCCESS, CLUSTER_ON_OFF, MAC_CMD_DATA_REQUEST,
    MAC_TRANSACTION_PERSISTENCE_TIME_US, REQUEST_KEY_TYPE_TC_LINK_KEY, ZIGBEE_ALLIANCE_09_KEY,
};

const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 15;
const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const DEVICE_IEEE: u64 = 0x0015_8D00_0234_5678;
const SPOOF_IEEE: u64 = 0xDEAD_BEEF_CAFE_BABE;
const TEST_NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];

fn wrap_mac_data_in_spinel(pan_id: u16, seq: u8, src_short: u16, nwk_bytes: &[u8]) -> Vec<u8> {
    let mac_fcf = FrameControl {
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
    };
    let mut psdu_buf = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
        &FrameBuilder {
            fcf: mac_fcf,
            seq_num: Some(seq),
            dst_pan_id: Some(pan_id),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr: Addr::Short(src_short),
            aux_security: None,
            header_ies: &[],
            payload: nwk_bytes,
        },
        &mut psdu_buf,
    )
    .expect("MAC data frame builds");
    let mut sp_buf = [0u8; MAX_PSDU_LEN + 32];
    let sp_len = encode_spinel_frame(
        &SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &psdu_buf[..psdu_len],
        },
        &mut sp_buf,
    )
    .expect("Spinel frame encodes");
    sp_buf[..sp_len].to_vec()
}

fn build_device_encrypted_spinel(
    src_short: u16,
    extended_nonce: bool,
    nonce_ieee: u64,
    nwk_src_ieee: Option<u64>,
    nwk_key: &[u8; 16],
    frame_counter: u32,
    aps_payload: &[u8],
) -> Vec<u8> {
    let mut nwk_fcf = NwkFrameControl::data_secured();
    nwk_fcf.src_ieee = nwk_src_ieee.is_some();
    let nwk_hdr = NwkHeader {
        frame_ctrl: nwk_fcf,
        dst_addr: COORD_SHORT,
        src_addr: src_short,
        radius: 10,
        seq_num: (frame_counter & 0xFF) as u8,
        dst_ieee: None,
        src_ieee: nwk_src_ieee,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader {
        key_type: ZigbeeKeyType::NetworkKey,
        extended_nonce,
        sec_ctrl_upper: 0,
        frame_counter,
        source_ieee: Some(nonce_ieee),
        key_seq_num: Some(0),
    };
    let nwk_bytes =
        encrypt_nwk_frame(&nwk_hdr, &aux, aps_payload, nwk_key).expect("NWK encryption succeeds");
    wrap_mac_data_in_spinel(
        TEST_PAN_ID,
        (frame_counter & 0xFF) as u8,
        src_short,
        &nwk_bytes,
    )
}

fn sample_aps_data_payload(aps_counter: u8) -> Vec<u8> {
    let mut buf = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, aps_counter, false).encode();
    // Minimal ZCL On/Off Default/Report payload bytes
    buf.extend_from_slice(&[0x18, aps_counter, 0x0A, 0x00, 0x00, 0x10, 0x01]);
    buf
}

fn decode_outgoing_nwk(spinel_bytes: &[u8]) -> (NwkHeader, NwkAuxSecHeader, Vec<u8>) {
    let sp = decode_spinel_frame(spinel_bytes).expect("valid outgoing Spinel frame");
    assert_eq!(sp.header.iid, Iid::Zigbee);
    assert_eq!(sp.prop, Some(SpinelProp::StreamRaw));
    let mac = parse_frame(sp.payload).expect("valid IEEE 802.15.4 frame");
    assert_eq!(mac.prefix.fcf.frame_type, FrameType::Data);
    let dec = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE))
        .expect("outgoing NWK frame decrypts");
    assert!(
        dec.header.frame_ctrl.security,
        "outgoing NWK frame must be secured"
    );
    let aux = dec
        .aux_sec
        .expect("outgoing NWK frame must carry aux security header");
    (dec.header, aux, dec.payload)
}

/// Clean-room streaming AES-MMO-128 implementation per Zigbee PRO Annex B.6.
struct CleanRoomAesMmo128 {
    hash: [u8; 16],
    buf: [u8; 16],
    buf_len: usize,
    total_bytes: u64,
}

impl CleanRoomAesMmo128 {
    fn new() -> Self {
        Self {
            hash: [0u8; 16],
            buf: [0u8; 16],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    fn compress(hash: &mut [u8; 16], block: &[u8; 16]) {
        let cipher = Aes128::new(hash);
        let mut out = *block;
        cipher.encrypt_block(&mut out);
        for i in 0..16 {
            hash[i] = out[i] ^ block[i];
        }
    }

    fn update(&mut self, mut input: &[u8]) {
        self.total_bytes += input.len() as u64;
        if self.buf_len > 0 {
            let need = 16 - self.buf_len;
            let take = need.min(input.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&input[..take]);
            self.buf_len += take;
            input = &input[take..];
            if self.buf_len == 16 {
                Self::compress(&mut self.hash, &self.buf);
                self.buf_len = 0;
            }
        }
        while input.len() >= 16 {
            let mut block = [0u8; 16];
            block.copy_from_slice(&input[..16]);
            Self::compress(&mut self.hash, &block);
            input = &input[16..];
        }
        if !input.is_empty() {
            self.buf[..input.len()].copy_from_slice(input);
            self.buf_len = input.len();
        }
    }

    fn finalize(mut self) -> [u8; 16] {
        let mut pad = [0u8; 16];
        pad[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
        pad[self.buf_len] = 0x80;
        let used = self.buf_len + 1;
        let bit_len = self.total_bytes * 8;
        if bit_len < 0x1_0000 {
            if used > 14 {
                Self::compress(&mut self.hash, &pad);
                pad = [0u8; 16];
            }
            pad[14..16].copy_from_slice(&(bit_len as u16).to_be_bytes());
            Self::compress(&mut self.hash, &pad);
        } else {
            if used > 10 {
                Self::compress(&mut self.hash, &pad);
                pad = [0u8; 16];
            }
            pad[10..14].copy_from_slice(&(bit_len as u32).to_be_bytes());
            Self::compress(&mut self.hash, &pad);
        }
        self.hash
    }
}

/// CR12 / CR39: Outgoing NWK frame counter exhaustion & RX unsecured / bad-MIC / replay reject.
#[test]
fn cr12_cr39_nwk_frame_counter_exhaustion_and_unsecured_reject() {
    // 1. Seed outgoing NWK frame counter at u32::MAX - 1 via NV restore config.
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.initial_nwk_frame_counter = u32::MAX - 1;
    let mut host = ZigbeeHost::new(cfg);
    assert_eq!(host.nwk_frame_counter(), u32::MAX - 1);

    // 2. Final encrypted frame at u32::MAX - 1 succeeds.
    let final_frame = host
        .build_transport_key_via_router_spinel(0x1111, DEVICE_IEEE, 1, &ZIGBEE_ALLIANCE_09_KEY)
        .expect("final encrypted TX at u32::MAX - 1 must succeed");
    let (_hdr, aux, _payload) = decode_outgoing_nwk(&final_frame);
    assert_eq!(aux.frame_counter, u32::MAX - 1);
    assert_eq!(host.nwk_frame_counter(), u32::MAX);

    // 3. Subsequent direct TX MUST return FrameCounterExhausted with zero wraparound & zero plaintext fallback.
    let err = host
        .build_transport_key_via_router_spinel(0x1111, DEVICE_IEEE, 2, &ZIGBEE_ALLIANCE_09_KEY)
        .expect_err("TX past u32::MAX - 1 must fail with FrameCounterExhausted");
    assert_eq!(err, HostError::Nwk(NwkError::FrameCounterExhausted));
    assert_eq!(
        host.nwk_frame_counter(),
        u32::MAX,
        "NWK frame counter must never wrap around to 0"
    );

    // Scheduled tick path also emits zero frames (no plaintext fallback).
    host.command_unicast_zcl(0x1111, 1, CLUSTER_ON_OFF, vec![0x11, 0x01, 0x01]);
    let ticked = host.tick(1_000_000);
    assert!(
        ticked.is_empty(),
        "exhausted host must not emit plaintext or wrapped frames on tick()"
    );
    assert_eq!(host.nwk_frame_counter(), u32::MAX);

    // 4. RX path: establish a legitimate frame at fc=10 first.
    let valid_10 = build_device_encrypted_spinel(
        0x1234,
        true,
        DEVICE_IEEE,
        None,
        &TEST_NWK_KEY,
        10,
        &sample_aps_data_payload(1),
    );
    let ev = host
        .handle_spinel_rx(&valid_10, 1_100_000)
        .expect("authentic secured frame at fc=10 must be accepted");
    assert!(matches!(ev, HostEvent::AttributeReports { .. }));

    // 4a. Unsecured frame (Security=0) must be dropped before APS dispatch.
    let unsecured_nwk = NwkHeader {
        frame_ctrl: NwkFrameControl {
            frame_type: NwkFrameType::Data,
            protocol_version: 2,
            discover_route: zigbee_host::NwkDiscoverRoute::Suppress,
            multicast: false,
            security: false,
            source_route: false,
            dst_ieee: false,
            src_ieee: true,
            end_device_initiator: false,
        },
        dst_addr: COORD_SHORT,
        src_addr: 0x1234,
        radius: 10,
        seq_num: 11,
        dst_ieee: None,
        src_ieee: Some(DEVICE_IEEE),
        multicast_ctrl: None,
        source_route: None,
    };
    let mut unsecured_bytes = unsecured_nwk.encode();
    unsecured_bytes.extend_from_slice(&sample_aps_data_payload(2));
    let unsecured_spinel = wrap_mac_data_in_spinel(TEST_PAN_ID, 11, 0x1234, &unsecured_bytes);
    assert_eq!(
        host.handle_spinel_rx(&unsecured_spinel, 1_200_000),
        Err(HostError::Nwk(NwkError::SecurityNotEnabled))
    );

    // 4b. Bad MIC frame (1-bit flip in MIC tag) at fc=11 must fail crypto and NOT advance replay window.
    let mut bad_mic_nwk = {
        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: COORD_SHORT,
            src_addr: 0x1234,
            radius: 10,
            seq_num: 11,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader {
            key_type: ZigbeeKeyType::NetworkKey,
            extended_nonce: true,
            sec_ctrl_upper: 0,
            frame_counter: 11,
            source_ieee: Some(DEVICE_IEEE),
            key_seq_num: Some(0),
        };
        encrypt_nwk_frame(&nwk_hdr, &aux, &sample_aps_data_payload(3), &TEST_NWK_KEY)
            .expect("encrypt succeeds")
    };
    let last_idx = bad_mic_nwk.len() - 1;
    bad_mic_nwk[last_idx] ^= 0x01;
    let bad_mic_spinel = wrap_mac_data_in_spinel(TEST_PAN_ID, 11, 0x1234, &bad_mic_nwk);
    assert!(matches!(
        host.handle_spinel_rx(&bad_mic_spinel, 1_300_000),
        Err(HostError::Nwk(NwkError::Crypto(_)))
    ));

    // 4c. Replayed (fc=10) and stale (fc=9) frames must be rejected before APS dispatch.
    assert_eq!(
        host.handle_spinel_rx(&valid_10, 1_400_000),
        Err(HostError::Nwk(NwkError::ReplayDetected))
    );
    let stale_9 = build_device_encrypted_spinel(
        0x1234,
        true,
        DEVICE_IEEE,
        None,
        &TEST_NWK_KEY,
        9,
        &sample_aps_data_payload(4),
    );
    assert_eq!(
        host.handle_spinel_rx(&stale_9, 1_500_000),
        Err(HostError::Nwk(NwkError::ReplayDetected))
    );

    // 4d. Authentic fc=11 still succeeds (proving bad-MIC fc=11 did not poison replay counter).
    let valid_11 = build_device_encrypted_spinel(
        0x1234,
        true,
        DEVICE_IEEE,
        None,
        &TEST_NWK_KEY,
        11,
        &sample_aps_data_payload(5),
    );
    let ev11 = host
        .handle_spinel_rx(&valid_11, 1_600_000)
        .expect("authentic fc=11 must still succeed after bad-MIC rejection");
    assert!(matches!(ev11, HostEvent::AttributeReports { .. }));
}

/// CR40: APS header delivery modes, obsolete `delivery_mode=0b01` rejection,
/// and modulo-256 APS counter wraparound `254 -> 255 -> 0 -> 1`.
#[test]
fn cr40_aps_header_delivery_modes_and_counter_wraparound_254_to_1() {
    // 1. Unicast Data (8 bytes)
    let unicast = ApsHeader::unicast_ha(1, 2, CLUSTER_ON_OFF, 0x42, true);
    let unicast_bytes = unicast.encode();
    assert_eq!(unicast_bytes.len(), 8);
    let (parsed_u, consumed_u) = ApsHeader::parse(&unicast_bytes).expect("parse unicast");
    assert_eq!(consumed_u, 8);
    assert_eq!(parsed_u, unicast);

    // 2. Broadcast Data (8 bytes)
    let broadcast = ApsHeader::zdo(ApsDeliveryMode::Broadcast, 0x0036, 0x77, false);
    let bcast_bytes = broadcast.encode();
    assert_eq!(bcast_bytes.len(), 8);
    let (parsed_b, consumed_b) = ApsHeader::parse(&bcast_bytes).expect("parse broadcast");
    assert_eq!(consumed_b, 8);
    assert_eq!(parsed_b, broadcast);

    // 3. Groupcast Data (9 bytes, group_id present, dst_endpoint omitted)
    let groupcast = ApsHeader::groupcast_ha(0x1234, 1, CLUSTER_ON_OFF, 0x99);
    let gcast_bytes = groupcast.encode();
    assert_eq!(gcast_bytes.len(), 9);
    let (parsed_g, consumed_g) = ApsHeader::parse(&gcast_bytes).expect("parse groupcast");
    assert_eq!(consumed_g, 9);
    assert_eq!(parsed_g, groupcast);
    assert_eq!(parsed_g.dst_endpoint, None);
    assert_eq!(parsed_g.group_id, Some(0x1234));

    // 4. Data ACK (8 bytes, ack_format = false, endpoints swapped)
    let data_ack_bytes = build_aps_ack(&unicast);
    assert_eq!(data_ack_bytes.len(), 8);
    let parsed_dack = parse_aps_ack(&data_ack_bytes).expect("parse Data ACK");
    assert_eq!(parsed_dack.frame_type, ApsFrameType::Ack);
    assert!(!parsed_dack.ack_format);
    assert_eq!(parsed_dack.dst_endpoint, unicast.src_endpoint);
    assert_eq!(parsed_dack.src_endpoint, unicast.dst_endpoint);
    assert_eq!(parsed_dack.cluster_id, unicast.cluster_id);
    assert_eq!(parsed_dack.profile_id, unicast.profile_id);
    assert_eq!(parsed_dack.aps_counter, unicast.aps_counter);

    // 5. Command ACK (2 bytes, ack_format = true)
    let cmd = ApsHeader::command(0xAB, true, true);
    let cmd_ack_bytes = build_aps_ack(&cmd);
    assert_eq!(cmd_ack_bytes.len(), 2);
    let parsed_cack = parse_aps_ack(&cmd_ack_bytes).expect("parse Command ACK");
    assert_eq!(parsed_cack.frame_type, ApsFrameType::Ack);
    assert!(parsed_cack.ack_format);
    assert_eq!(parsed_cack.aps_counter, 0xAB);

    // 6. Obsolete delivery_mode = 0b01 rejection (both Data and Command frame types)
    let obsolete_data_fcf: u8 = (ApsFrameType::Data as u8) | (0b01 << 2);
    let obsolete_data_frame = [obsolete_data_fcf, 1, 0x06, 0x00, 0x04, 0x01, 1, 0x10];
    assert_eq!(
        ApsHeader::parse(&obsolete_data_frame),
        Err(ApsZclError::InvalidDeliveryMode(1))
    );
    let obsolete_cmd_fcf: u8 = (ApsFrameType::Command as u8) | (0b01 << 2);
    let obsolete_cmd_frame = [obsolete_cmd_fcf, 0x10];
    assert_eq!(
        ApsHeader::parse(&obsolete_cmd_frame),
        Err(ApsZclError::InvalidDeliveryMode(1))
    );

    // 7. Monotonic modulo-256 APS counter progression across 254 -> 255 -> 0 -> 1
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    // Advance until allocator reaches 254.
    let mut last = shaper.alloc_aps_counter();
    while last != 253 {
        last = shaper.alloc_aps_counter();
    }
    let seq = [
        shaper.alloc_aps_counter(),
        shaper.alloc_aps_counter(),
        shaper.alloc_aps_counter(),
        shaper.alloc_aps_counter(),
    ];
    assert_eq!(seq, [254, 255, 0, 1]);

    // Every wrapped counter value round-trips cleanly through ApsHeader.
    for &cnt in &seq {
        let hdr = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, cnt, true);
        let bytes = hdr.encode();
        let (parsed, _) = ApsHeader::parse(&bytes).expect("parse wrapped counter header");
        assert_eq!(parsed.aps_counter, cnt);
    }
}

/// CR41: TCLK Verify-Key with 1-bit flipped AES-MMO hash rejects promotion and
/// emits Confirm-Key with APS_STATUS_SECURITY_FAIL.
#[test]
fn cr41_tclk_verify_key_bad_hash_rejects_promotion() {
    let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    let mut host = ZigbeeHost::new(cfg);

    let new_tclk: [u8; 16] = [
        0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18, 0x29, 0x3A, 0x4B, 0x5C, 0x6D, 0x7E, 0x8F,
        0x90,
    ];
    let dev_short = 0x3344;

    // Before Request-Key: active link key is default ZigBeeAlliance09.
    assert_eq!(host.device_link_key(DEVICE_IEEE), ZIGBEE_ALLIANCE_09_KEY);

    // Request-Key -> Transport-Link-Key stages `new_tclk` provisionally without promoting it.
    let _transport_frame = host
        .handle_tclk_request_key_with_new_key(dev_short, DEVICE_IEEE, new_tclk)
        .expect("Request-Key -> Transport-Link-Key succeeds");
    assert_eq!(
        host.device_link_key(DEVICE_IEEE),
        ZIGBEE_ALLIANCE_09_KEY,
        "provisional TCLK must not be active before Verify-Key succeeds"
    );

    // Corrupt 1 bit of the AES-MMO Verify-Key hash.
    let mut bad_verify = VerifyKeyCommand::for_tclk(DEVICE_IEEE, &new_tclk);
    bad_verify.initiator_hash[0] ^= 0x01;

    let (verified, confirm_spinel) = host
        .handle_tclk_verify_key(dev_short, &bad_verify)
        .expect("handle_tclk_verify_key produces Confirm-Key frame");
    assert!(
        !verified,
        "1-bit flipped Verify-Key hash must fail verification"
    );

    // Inspect Confirm-Key APS command payload inside the encrypted NWK frame.
    // Per 05-3474-23 §4.4.8.1.3 steps 4-5, failure Confirm-Key is APS-encrypted when the device
    // has an active/pending entry.
    let (_nwk_hdr, _aux, aps_bytes) = decode_outgoing_nwk(&confirm_spinel);
    let (aps_hdr, hdr_len) = ApsHeader::parse(&aps_bytes).expect("valid APS header");
    assert_eq!(aps_hdr.frame_type, ApsFrameType::Command);
    assert!(aps_hdr.security);
    let (_, confirm_plain) = zigbee_host::decrypt_aps_command_payload(
        &aps_bytes,
        hdr_len,
        &ZIGBEE_ALLIANCE_09_KEY,
        Some(COORD_IEEE),
    )
    .expect("Confirm-Key APS decrypts with active link key");
    let confirm = ConfirmKeyCommand::parse(&confirm_plain).expect("valid Confirm-Key");
    assert_eq!(confirm.status, APS_STATUS_SECURITY_FAIL);
    assert_ne!(confirm.status, APS_STATUS_SUCCESS);
    assert_eq!(confirm.key_type, REQUEST_KEY_TYPE_TC_LINK_KEY);
    assert_eq!(confirm.dst_ieee, DEVICE_IEEE);

    // Provisional TCLK MUST NOT be promoted to active.
    assert_eq!(
        host.device_link_key(DEVICE_IEEE),
        ZIGBEE_ALLIANCE_09_KEY,
        "failed Verify-Key must not promote provisional TCLK"
    );

    // A subsequent valid Verify-Key DOES succeed and promotes `new_tclk`.
    let good_verify = VerifyKeyCommand::for_tclk(DEVICE_IEEE, &new_tclk);
    let (verified_ok, confirm_ok_spinel) = host
        .handle_tclk_verify_key(dev_short, &good_verify)
        .expect("valid Verify-Key succeeds");
    assert!(verified_ok);
    let (_nwk_hdr2, _aux2, aps_bytes2) = decode_outgoing_nwk(&confirm_ok_spinel);
    let (aps_hdr2, hdr_len2) = ApsHeader::parse(&aps_bytes2).expect("valid APS header");
    assert!(aps_hdr2.security);
    let (_, confirm_dec2) = zigbee_host::decrypt_aps_command_payload(
        &aps_bytes2,
        hdr_len2,
        &new_tclk,
        Some(COORD_IEEE),
    )
    .expect("valid encrypted Confirm-Key");
    let confirm_ok = ConfirmKeyCommand::parse(&confirm_dec2).expect("valid Confirm-Key");
    assert_eq!(confirm_ok.status, APS_STATUS_SUCCESS);
    assert_eq!(host.device_link_key(DEVICE_IEEE), new_tclk);
}

/// CR42: BDB install code across all 4 lengths (8, 10, 14, 18), byte-swapped CRC and invalid
/// lengths rejected, and streaming chunked AES-MMO equivalence across Annex B.6 boundaries.
#[test]
fn cr42_bdb_install_code_all_4_lengths_and_streaming_aes_mmo_boundaries() {
    // 1. All 4 valid BDB install-code total lengths (6+2=8, 8+2=10, 12+2=14, 16+2=18).
    let valid_code_payloads: [&[u8]; 4] = [
        &[0x83, 0xFE, 0xD3, 0x40, 0x7A, 0x93],
        &[0x83, 0xFE, 0xD3, 0x40, 0x7A, 0x93, 0x97, 0x23],
        &[
            0x83, 0xFE, 0xD3, 0x40, 0x7A, 0x93, 0x97, 0x23, 0xA5, 0xC6, 0x39, 0xB2,
        ],
        &[
            0x83, 0xFE, 0xD3, 0x40, 0x7A, 0x93, 0x97, 0x23, 0xA5, 0xC6, 0x39, 0xB2, 0x69, 0x16,
            0xD5, 0x05,
        ],
    ];
    for (idx, code) in valid_code_payloads.iter().enumerate() {
        let crc = zigbee_install_code_crc16(code);
        let crc_le = crc.to_le_bytes();
        assert_ne!(
            crc_le[0], crc_le[1],
            "test vector {idx} must have non-palindromic CRC so byte-swap is detectable"
        );

        let mut with_crc = code.to_vec();
        with_crc.extend_from_slice(&crc_le);
        assert!(matches!(with_crc.len(), 8 | 10 | 14 | 18));

        let derived = derive_install_code_link_key(&with_crc)
            .expect("valid BDB install code must derive link key");
        assert_eq!(derived, aes_mmo_hash(&with_crc));

        // Byte-swapped (big-endian) CRC MUST be rejected.
        let mut swapped = code.to_vec();
        swapped.extend_from_slice(&[crc_le[1], crc_le[0]]);
        assert_eq!(
            derive_install_code_link_key(&swapped),
            Err(ApsZclError::InvalidInstallCodeCrc)
        );
    }

    // 2. Invalid lengths (6, 12, 16, 20) MUST be rejected.
    for &bad_len in &[6usize, 12, 16, 20] {
        let buf = vec![0x42u8; bad_len];
        assert_eq!(
            derive_install_code_link_key(&buf),
            Err(ApsZclError::InvalidInstallCodeLength(bad_len))
        );
    }

    // 3. Streaming AES-MMO chunked (1-byte, 3-byte, 17-byte) matches one-shot across Annex B.6
    //    padding and 16-bit/32-bit length trailer boundaries.
    let boundary_lens = [0usize, 13, 14, 15, 16, 17, 8191, 8192, 8203];
    for &len in &boundary_lens {
        let data: Vec<u8> = (0..len)
            .map(|i| ((i.wrapping_mul(37)).wrapping_add(13) & 0xFF) as u8)
            .collect();
        let prod_oneshot = aes_mmo_hash(&data);

        let mut ref_oneshot = CleanRoomAesMmo128::new();
        ref_oneshot.update(&data);
        let ref_oneshot_digest = ref_oneshot.finalize();
        assert_eq!(
            prod_oneshot, ref_oneshot_digest,
            "one-shot mismatch at len={len}"
        );

        for &chunk_size in &[1usize, 3, 17] {
            let mut streamed = CleanRoomAesMmo128::new();
            for chunk in data.chunks(chunk_size) {
                streamed.update(chunk);
            }
            let streamed_digest = streamed.finalize();
            assert_eq!(
                streamed_digest, prod_oneshot,
                "streaming mismatch at len={len}, chunk_size={chunk_size}"
            );
        }
    }
}

/// CR44: `short_to_ieee` rejects poisoning from unauthenticated (`Security=0`) and
/// bad-MIC frames while subsequent authentic frames from the real victim still decrypt.
#[test]
fn cr44_short_to_ieee_rejects_unauthenticated_and_mic_failed_poisoning() {
    let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    let mut host = ZigbeeHost::new(cfg);
    let victim_short = 0x2222;

    // 1. Legitimate initial frame from real victim binds `victim_short -> DEVICE_IEEE`.
    host.permit_join(60, 0);
    let init_frame = build_device_encrypted_spinel(
        victim_short,
        true,
        DEVICE_IEEE,
        None,
        &TEST_NWK_KEY,
        1,
        &sample_aps_data_payload(1),
    );
    let ev = host
        .handle_spinel_rx(&init_frame, 100_000)
        .expect("initial authentic victim frame succeeds");
    assert!(matches!(ev, HostEvent::AttributeReports { .. }));
    assert_eq!(host.short_to_ieee(victim_short), Some(DEVICE_IEEE));

    // 2. Unauthenticated (Security=0) spoofed frame claiming `victim_short -> SPOOF_IEEE`.
    let unauth_nwk = NwkHeader {
        frame_ctrl: NwkFrameControl {
            frame_type: NwkFrameType::Data,
            protocol_version: 2,
            discover_route: zigbee_host::NwkDiscoverRoute::Suppress,
            multicast: false,
            security: false,
            source_route: false,
            dst_ieee: false,
            src_ieee: true,
            end_device_initiator: false,
        },
        dst_addr: COORD_SHORT,
        src_addr: victim_short,
        radius: 10,
        seq_num: 2,
        dst_ieee: None,
        src_ieee: Some(SPOOF_IEEE),
        multicast_ctrl: None,
        source_route: None,
    };
    let mut unauth_bytes = unauth_nwk.encode();
    unauth_bytes.extend_from_slice(&sample_aps_data_payload(2));
    let unauth_spinel = wrap_mac_data_in_spinel(TEST_PAN_ID, 2, victim_short, &unauth_bytes);
    assert_eq!(
        host.handle_spinel_rx(&unauth_spinel, 200_000),
        Err(HostError::Nwk(NwkError::SecurityNotEnabled))
    );
    assert_eq!(
        host.short_to_ieee(victim_short),
        Some(DEVICE_IEEE),
        "unauthenticated frame must not mutate short_to_ieee"
    );

    // 3. Bad-MIC frame claiming `victim_short -> SPOOF_IEEE` (encrypted with attacker key).
    let wrong_key = [0xFFu8; 16];
    let bad_mic_spoof = build_device_encrypted_spinel(
        victim_short,
        true,
        SPOOF_IEEE,
        Some(SPOOF_IEEE),
        &wrong_key,
        2,
        &sample_aps_data_payload(3),
    );
    assert!(matches!(
        host.handle_spinel_rx(&bad_mic_spoof, 300_000),
        Err(HostError::Nwk(NwkError::Crypto(_)))
    ));
    assert_eq!(
        host.short_to_ieee(victim_short),
        Some(DEVICE_IEEE),
        "MIC-failed frame must not mutate short_to_ieee"
    );

    // 4. Subsequent authentic compact-nonce frame (extended_nonce=false, relying on short_to_ieee)
    //    from the real victim continues to decrypt cleanly.
    let victim_followup = build_device_encrypted_spinel(
        victim_short,
        false,
        DEVICE_IEEE,
        None,
        &TEST_NWK_KEY,
        2,
        &sample_aps_data_payload(4),
    );
    let ev2 = host
        .handle_spinel_rx(&victim_followup, 400_000)
        .expect("authentic victim compact-nonce frame must still decrypt");
    assert!(matches!(ev2, HostEvent::AttributeReports { .. }));
    assert_eq!(host.short_to_ieee(victim_short), Some(DEVICE_IEEE));
}

/// CR47: StormShaper opposite-polarity partial group overlap within the 100 ms coalescing window.
#[test]
fn cr47_storm_shaper_opposite_polarity_partial_group_overlap() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let group_id = 0x1001;
    let members = [0x0010u16, 0x0011, 0x0012, 0x0013];
    shaper.register_group(group_id, members);

    // Enqueue `On` for all 4 group members at t = 1_000_000.
    let t0 = 1_000_000u64;
    for &m in &members {
        assert!(shaper.enqueue_light_on_off(m, true, t0));
    }

    // Within the 100 ms coalescing window (t0 + 40 ms), reverse 2 members to `Off`.
    let t_rev = t0 + 40_000;
    assert!(shaper.enqueue_light_on_off(0x0012, false, t_rev));
    assert!(shaper.enqueue_light_on_off(0x0013, false, t_rev));

    // Drain all scheduled transmissions across the coalescing flush and unicast pacing window.
    let mut emitted_cmds: Vec<(u16, OnOffCmd)> = Vec::new();
    let mut groupcast_seen = false;
    let mut now = t0 + 100_000;
    for _ in 0..16 {
        let batch = shaper.tick(now);
        for tx in batch {
            match tx {
                ScheduledTx::GroupcastOnOff { .. } | ScheduledTx::GroupcastZcl { .. } => {
                    groupcast_seen = true;
                }
                ScheduledTx::Unicast(u) => {
                    let (_zcl_hdr, cmd) =
                        parse_zcl_on_off(&u.payload).expect("valid ZCL On/Off unicast");
                    emitted_cmds.push((u.dst_addr, cmd));
                    // ACK immediately so retries are not re-emitted.
                    assert!(shaper.on_aps_ack(u.dst_addr, u.aps_counter));
                }
                ScheduledTx::Broadcast(_) => {}
            }
        }
        now += 100_000;
    }

    assert!(
        !groupcast_seen,
        "partial opposite-polarity overlap must not emit a Groupcast that hits reversed members"
    );

    // Verify exact commands per member:
    // - 0x0010, 0x0011: only On
    // - 0x0012, 0x0013: only Off (zero stale On!)
    let cmds_for = |addr: u16| -> Vec<OnOffCmd> {
        emitted_cmds
            .iter()
            .filter_map(|&(a, c)| (a == addr).then_some(c))
            .collect()
    };
    assert_eq!(cmds_for(0x0010), vec![OnOffCmd::On]);
    assert_eq!(cmds_for(0x0011), vec![OnOffCmd::On]);
    assert_eq!(cmds_for(0x0012), vec![OnOffCmd::Off]);
    assert_eq!(cmds_for(0x0013), vec![OnOffCmd::Off]);
}

/// CR49: IEEE 802.15.4 `macTransactionPersistenceTime` exact boundary (`-1`, `0`, `+1`)
/// and Spinel `PropValueRemove` FPB clearing.
#[test]
fn cr49_mac_transaction_persistence_exact_boundary_minus1_0_plus1() {
    assert_eq!(MAC_TRANSACTION_PERSISTENCE_TIME_US, 7_680_000);
    let t0 = 5_000_000u64;

    // Part A: Expiration at exact boundary `t0 + 7_680_000` (alive at `t0 + 7_679_999`).
    let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    let mut host = ZigbeeHost::new(cfg);
    host.enqueue_indirect_tx_at(DEVICE_IEEE, vec![0xDE, 0xAD, 0xBE, 0xEF], t0);

    // Boundary - 1: still alive, no PropValueRemove emitted.
    let at_minus1 = host.tick(t0 + 7_679_999);
    assert!(
        at_minus1.is_empty(),
        "indirect TX must remain alive at t0 + 7_679_999"
    );

    // Exact boundary (0): expires and emits PropValueRemove(MacSrcMatchExtEntries) to clear FPB.
    let at_boundary = host.tick(t0 + 7_680_000);
    assert!(
        !at_boundary.is_empty(),
        "indirect TX must expire at t0 + 7_680_000 and emit PropValueRemove"
    );
    let mut saw_ext_remove = false;
    for raw in &at_boundary {
        let sp = decode_spinel_frame(raw).expect("valid Spinel frame");
        assert_eq!(sp.header.iid, Iid::Zigbee);
        if sp.cmd == SpinelCmd::PropValueRemove
            && sp.prop == Some(SpinelProp::MacSrcMatchExtEntries)
        {
            assert_eq!(sp.payload, DEVICE_IEEE.to_be_bytes());
            saw_ext_remove = true;
        }
    }
    assert!(
        saw_ext_remove,
        "expiration must emit PropValueRemove for MacSrcMatchExtEntries"
    );

    // Boundary + 1: already purged, no duplicate removal and polling child receives nothing.
    let at_plus1 = host.tick(t0 + 7_680_001);
    assert!(at_plus1.is_empty(), "no duplicate removal at boundary + 1");

    let mut poll_psdu_buf = [0u8; MAX_PSDU_LEN];
    let poll_psdu_len = build_frame(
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
            seq_num: Some(7),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr: Addr::Extended(DEVICE_IEEE),
            aux_security: None,
            header_ies: &[],
            payload: &[MAC_CMD_DATA_REQUEST],
        },
        &mut poll_psdu_buf,
    )
    .expect("MAC Data Request builds");
    let mut poll_sp_buf = [0u8; MAX_PSDU_LEN + 32];
    let poll_sp_len = encode_spinel_frame(
        &SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &poll_psdu_buf[..poll_psdu_len],
        },
        &mut poll_sp_buf,
    )
    .expect("Spinel poll encodes");
    let poll_spinel = &poll_sp_buf[..poll_sp_len];

    let ev_after = host
        .handle_spinel_rx(poll_spinel, t0 + 7_680_001)
        .expect("Data Request handled");
    assert_eq!(
        ev_after,
        HostEvent::IndirectPoll {
            device_ieee: DEVICE_IEEE,
            frame_sent: false,
        }
    );

    // Part B: Verify a child polling at `t0 + 7_679_999` (boundary - 1) DOES receive the frame.
    let cfg_b = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    let mut host_b = ZigbeeHost::new(cfg_b);
    host_b.enqueue_indirect_tx_at(DEVICE_IEEE, vec![0xCA, 0xFE, 0xBA, 0xBE], t0);
    let ev_alive = host_b
        .handle_spinel_rx(poll_spinel, t0 + 7_679_999)
        .expect("Data Request at boundary - 1 handled");
    assert_eq!(
        ev_alive,
        HostEvent::IndirectPoll {
            device_ieee: DEVICE_IEEE,
            frame_sent: true,
        }
    );
}
