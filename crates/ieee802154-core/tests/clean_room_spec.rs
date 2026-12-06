//! Clean-room protocol specification test suite for `ieee802154-core`.
//!
//! Covers P0 specification invariants across IEEE 802.15.4-2003/2006/2015 MAC framing,
//! Auxiliary Security Header, CRC-16-CCITT (802.15.4 FCS & HDLC-Lite PPP FCS-16),
//! AES-128-CCM*, OpenThread Multi-IID Spinel, and HDLC-Lite streaming framing.

use ieee802154_core::aes_ccm::{
    build_nonce, ccm_star_decrypt, ccm_star_decrypt_with_cipher, ccm_star_encrypt,
    ccm_star_encrypt_with_cipher, Aes128, CcmError, SecurityLevel,
};
use ieee802154_core::crc::{
    crc16_ccitt_update_slice, hdlc_fcs, ieee802154_fcs, verify_hdlc_fcs, verify_ieee802154_fcs,
    HDLC_FCS_GOOD, HDLC_FCS_INIT,
};
use ieee802154_core::frame::{
    build_enh_ack, build_frame, build_imm_ack, pan_id_presence, parse_frame, parse_header_prefix,
    Addr, AddrMode, AuxSecurityHeader, CslIe, EnhAckParams, EnhAckSecurity, FrameBuilder,
    FrameControl, FrameError, FrameType, FrameVersion, KeyIdMode, KeyIdentifier, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, decode_uint21, encode_hdlc, encode_spinel_frame, encode_uint21,
    HdlcDecoder, Iid, SpinelCmd, SpinelError, SpinelFrame, SpinelHeader, SpinelProp, HDLC_ESCAPE,
    HDLC_ESCAPE_XOR, HDLC_FLAG, HDLC_VENDOR, HDLC_XOFF, HDLC_XON, MAX_UINT21,
};

/// Append a valid IEEE 802.15.4 FCS to `body` and return the complete frame bytes.
fn with_154_fcs(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(body.len() + 2);
    out.extend_from_slice(body);
    let fcs = ieee802154_fcs(body);
    out.extend_from_slice(&fcs.to_le_bytes());
    out
}

/// Build a valid 64-byte IEEE 802.15.4 frame (62-byte body + 2-byte LE FCS).
fn make_64b_154_frame() -> [u8; 64] {
    let mut buf = [0u8; 64];
    for (i, b) in buf[..62].iter_mut().enumerate() {
        *b = ((i as u32 * 37 + 0x5A) & 0xFF) as u8;
    }
    let fcs = ieee802154_fcs(&buf[..62]);
    buf[62..64].copy_from_slice(&fcs.to_le_bytes());
    buf
}

/// Build a valid 64-byte HDLC-Lite frame body + 2-byte LE PPP FCS-16.
fn make_64b_hdlc_frame() -> [u8; 64] {
    let mut buf = [0u8; 64];
    for (i, b) in buf[..62].iter_mut().enumerate() {
        *b = ((i as u32 * 53 + 0xA5) & 0xFF) as u8;
    }
    let fcs = hdlc_fcs(&buf[..62]);
    buf[62..64].copy_from_slice(&fcs.to_le_bytes());
    buf
}

fn flip_bit(buf: &mut [u8], bit_idx: usize) {
    buf[bit_idx / 8] ^= 1u8 << (bit_idx % 8);
}

// ============================================================================
// 1. CR01: FCF reserved fields strict rejection matrix
// ============================================================================
#[test]
fn cr01_fcf_reserved_fields_strict_rejection_matrix() {
    let flag_combos = [
        (false, false, false),
        (false, false, true),
        (false, true, false),
        (false, true, true),
        (true, false, false),
        (true, false, true),
        (true, true, false),
        (true, true, true),
    ];

    for &(sec_en, ack_req, pan_comp) in &flag_combos {
        let flags_bits: u16 =
            ((sec_en as u16) << 3) | ((ack_req as u16) << 5) | ((pan_comp as u16) << 6);

        // 1a. Reserved frame_type in 4..=7 (with valid version=0, dst=0, src=0)
        for ft in 4u16..=7u16 {
            let raw_fcf = ft | flags_bits;
            assert_eq!(
                FrameControl::from_u16(raw_fcf),
                Err(FrameError::InvalidFrameType),
                "reserved frame_type={ft} must fail (fcf={raw_fcf:#06x})"
            );
            let mut body = [0u8; 16];
            body[0..2].copy_from_slice(&raw_fcf.to_le_bytes());
            assert_eq!(
                parse_header_prefix(&body),
                Err(FrameError::InvalidFrameType)
            );
            let framed = with_154_fcs(&body);
            assert_eq!(parse_frame(&framed), Err(FrameError::InvalidFrameType));
        }

        // 1b. Reserved frame_version = 3 (with valid frame_type=Data, dst=Short, src=Short)
        {
            let raw_fcf = (FrameType::Data as u16)
                | flags_bits
                | ((AddrMode::Short as u16) << 10)
                | (3u16 << 12)
                | ((AddrMode::Short as u16) << 14);
            assert_eq!(
                FrameControl::from_u16(raw_fcf),
                Err(FrameError::InvalidFrameVersion),
                "reserved frame_version=3 must fail (fcf={raw_fcf:#06x})"
            );
            let mut body = [0u8; 16];
            body[0..2].copy_from_slice(&raw_fcf.to_le_bytes());
            assert_eq!(
                parse_header_prefix(&body),
                Err(FrameError::InvalidFrameVersion)
            );
            let framed = with_154_fcs(&body);
            assert_eq!(parse_frame(&framed), Err(FrameError::InvalidFrameVersion));
        }

        // 1c. Reserved dst_addr_mode = 1 (with valid frame_type=Data, version=2015, src=Short)
        {
            let raw_fcf = (FrameType::Data as u16)
                | flags_bits
                | (1u16 << 10)
                | ((FrameVersion::Ieee2015 as u16) << 12)
                | ((AddrMode::Short as u16) << 14);
            assert_eq!(
                FrameControl::from_u16(raw_fcf),
                Err(FrameError::InvalidAddrMode),
                "reserved dst_addr_mode=1 must fail (fcf={raw_fcf:#06x})"
            );
            let mut body = [0u8; 16];
            body[0..2].copy_from_slice(&raw_fcf.to_le_bytes());
            assert_eq!(parse_header_prefix(&body), Err(FrameError::InvalidAddrMode));
            let framed = with_154_fcs(&body);
            assert_eq!(parse_frame(&framed), Err(FrameError::InvalidAddrMode));
        }

        // 1d. Reserved src_addr_mode = 1 (with valid frame_type=Data, version=2015, dst=Short)
        {
            let raw_fcf = (FrameType::Data as u16)
                | flags_bits
                | ((AddrMode::Short as u16) << 10)
                | ((FrameVersion::Ieee2015 as u16) << 12)
                | (1u16 << 14);
            assert_eq!(
                FrameControl::from_u16(raw_fcf),
                Err(FrameError::InvalidAddrMode),
                "reserved src_addr_mode=1 must fail (fcf={raw_fcf:#06x})"
            );
            let mut body = [0u8; 16];
            body[0..2].copy_from_slice(&raw_fcf.to_le_bytes());
            assert_eq!(parse_header_prefix(&body), Err(FrameError::InvalidAddrMode));
            let framed = with_154_fcs(&body);
            assert_eq!(parse_frame(&framed), Err(FrameError::InvalidAddrMode));
        }
    }
}

// ============================================================================
// 2. CR02: PAN ID compression matrix across 2003 / 2006 / 2015
// ============================================================================
#[test]
fn cr02_pan_id_compression_matrix_2003_2006_2015() {
    let addr_for = |mode: AddrMode, is_dst: bool| match mode {
        AddrMode::None => Addr::None,
        AddrMode::Short => Addr::Short(if is_dst { 0x1234 } else { 0x5678 }),
        AddrMode::Extended => Addr::Extended(if is_dst {
            0x0102_0304_0506_0708
        } else {
            0x1112_1314_1516_1718
        }),
    };
    let addr_len = |mode: AddrMode| match mode {
        AddrMode::None => 0usize,
        AddrMode::Short => 2,
        AddrMode::Extended => 8,
    };

    // Spec truth table: (version, dst, src, comp) -> (dst_pan_present, src_pan_present)
    let cases: &[(FrameVersion, AddrMode, AddrMode, bool, bool, bool)] = &[
        // IEEE 802.15.4-2003
        (
            FrameVersion::Ieee2003,
            AddrMode::Short,
            AddrMode::Short,
            false,
            true,
            true,
        ),
        (
            FrameVersion::Ieee2003,
            AddrMode::Short,
            AddrMode::Short,
            true,
            true,
            false,
        ),
        (
            FrameVersion::Ieee2003,
            AddrMode::Extended,
            AddrMode::Extended,
            false,
            true,
            true,
        ),
        (
            FrameVersion::Ieee2003,
            AddrMode::Extended,
            AddrMode::Extended,
            true,
            true,
            false,
        ),
        (
            FrameVersion::Ieee2003,
            AddrMode::Short,
            AddrMode::Extended,
            false,
            true,
            true,
        ),
        (
            FrameVersion::Ieee2003,
            AddrMode::Short,
            AddrMode::Extended,
            true,
            true,
            false,
        ),
        (
            FrameVersion::Ieee2003,
            AddrMode::Extended,
            AddrMode::Short,
            false,
            true,
            true,
        ),
        (
            FrameVersion::Ieee2003,
            AddrMode::Extended,
            AddrMode::Short,
            true,
            true,
            false,
        ),
        (
            FrameVersion::Ieee2003,
            AddrMode::Short,
            AddrMode::None,
            false,
            true,
            false,
        ),
        (
            FrameVersion::Ieee2003,
            AddrMode::Short,
            AddrMode::None,
            true,
            true,
            false,
        ),
        (
            FrameVersion::Ieee2003,
            AddrMode::Extended,
            AddrMode::None,
            false,
            true,
            false,
        ),
        (
            FrameVersion::Ieee2003,
            AddrMode::Extended,
            AddrMode::None,
            true,
            true,
            false,
        ),
        (
            FrameVersion::Ieee2003,
            AddrMode::None,
            AddrMode::Short,
            false,
            false,
            true,
        ),
        (
            FrameVersion::Ieee2003,
            AddrMode::None,
            AddrMode::Short,
            true,
            false,
            true,
        ),
        (
            FrameVersion::Ieee2003,
            AddrMode::None,
            AddrMode::Extended,
            false,
            false,
            true,
        ),
        (
            FrameVersion::Ieee2003,
            AddrMode::None,
            AddrMode::Extended,
            true,
            false,
            true,
        ),
        // IEEE 802.15.4-2006
        (
            FrameVersion::Ieee2006,
            AddrMode::Short,
            AddrMode::Short,
            false,
            true,
            true,
        ),
        (
            FrameVersion::Ieee2006,
            AddrMode::Short,
            AddrMode::Short,
            true,
            true,
            false,
        ),
        (
            FrameVersion::Ieee2006,
            AddrMode::Extended,
            AddrMode::Extended,
            false,
            true,
            true,
        ),
        (
            FrameVersion::Ieee2006,
            AddrMode::Extended,
            AddrMode::Extended,
            true,
            true,
            false,
        ),
        (
            FrameVersion::Ieee2006,
            AddrMode::Short,
            AddrMode::Extended,
            false,
            true,
            true,
        ),
        (
            FrameVersion::Ieee2006,
            AddrMode::Short,
            AddrMode::Extended,
            true,
            true,
            false,
        ),
        (
            FrameVersion::Ieee2006,
            AddrMode::Extended,
            AddrMode::Short,
            false,
            true,
            true,
        ),
        (
            FrameVersion::Ieee2006,
            AddrMode::Extended,
            AddrMode::Short,
            true,
            true,
            false,
        ),
        (
            FrameVersion::Ieee2006,
            AddrMode::Short,
            AddrMode::None,
            false,
            true,
            false,
        ),
        (
            FrameVersion::Ieee2006,
            AddrMode::Short,
            AddrMode::None,
            true,
            true,
            false,
        ),
        (
            FrameVersion::Ieee2006,
            AddrMode::Extended,
            AddrMode::None,
            false,
            true,
            false,
        ),
        (
            FrameVersion::Ieee2006,
            AddrMode::Extended,
            AddrMode::None,
            true,
            true,
            false,
        ),
        (
            FrameVersion::Ieee2006,
            AddrMode::None,
            AddrMode::Short,
            false,
            false,
            true,
        ),
        (
            FrameVersion::Ieee2006,
            AddrMode::None,
            AddrMode::Short,
            true,
            false,
            true,
        ),
        (
            FrameVersion::Ieee2006,
            AddrMode::None,
            AddrMode::Extended,
            false,
            false,
            true,
        ),
        (
            FrameVersion::Ieee2006,
            AddrMode::None,
            AddrMode::Extended,
            true,
            false,
            true,
        ),
        // IEEE 802.15.4-2015 Table 7-2
        (
            FrameVersion::Ieee2015,
            AddrMode::Short,
            AddrMode::Short,
            false,
            true,
            true,
        ),
        (
            FrameVersion::Ieee2015,
            AddrMode::Short,
            AddrMode::Short,
            true,
            true,
            false,
        ),
        (
            FrameVersion::Ieee2015,
            AddrMode::Extended,
            AddrMode::Extended,
            false,
            true,
            false,
        ),
        (
            FrameVersion::Ieee2015,
            AddrMode::Extended,
            AddrMode::Extended,
            true,
            false,
            false,
        ),
        (
            FrameVersion::Ieee2015,
            AddrMode::Short,
            AddrMode::Extended,
            false,
            true,
            true,
        ),
        (
            FrameVersion::Ieee2015,
            AddrMode::Short,
            AddrMode::Extended,
            true,
            true,
            false,
        ),
        (
            FrameVersion::Ieee2015,
            AddrMode::Extended,
            AddrMode::Short,
            false,
            true,
            true,
        ),
        (
            FrameVersion::Ieee2015,
            AddrMode::Extended,
            AddrMode::Short,
            true,
            true,
            false,
        ),
        (
            FrameVersion::Ieee2015,
            AddrMode::Short,
            AddrMode::None,
            false,
            true,
            false,
        ),
        (
            FrameVersion::Ieee2015,
            AddrMode::Short,
            AddrMode::None,
            true,
            false,
            false,
        ),
        (
            FrameVersion::Ieee2015,
            AddrMode::Extended,
            AddrMode::None,
            false,
            true,
            false,
        ),
        (
            FrameVersion::Ieee2015,
            AddrMode::Extended,
            AddrMode::None,
            true,
            false,
            false,
        ),
        (
            FrameVersion::Ieee2015,
            AddrMode::None,
            AddrMode::Short,
            false,
            false,
            true,
        ),
        (
            FrameVersion::Ieee2015,
            AddrMode::None,
            AddrMode::Short,
            true,
            false,
            false,
        ),
        (
            FrameVersion::Ieee2015,
            AddrMode::None,
            AddrMode::Extended,
            false,
            false,
            true,
        ),
        (
            FrameVersion::Ieee2015,
            AddrMode::None,
            AddrMode::Extended,
            true,
            false,
            false,
        ),
        (
            FrameVersion::Ieee2015,
            AddrMode::None,
            AddrMode::None,
            false,
            false,
            false,
        ),
        (
            FrameVersion::Ieee2015,
            AddrMode::None,
            AddrMode::None,
            true,
            true,
            false,
        ),
    ];

    let payload = b"pan-id-matrix";
    for &(ver, dst_mode, src_mode, comp, exp_dst_pan, exp_src_pan) in cases {
        let fcf = FrameControl {
            frame_type: FrameType::Data,
            security_enabled: false,
            frame_pending: false,
            ack_request: false,
            pan_id_compression: comp,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: dst_mode,
            frame_version: ver,
            src_addr_mode: src_mode,
        };

        assert_eq!(
            pan_id_presence(&fcf),
            (exp_dst_pan, exp_src_pan),
            "pan_id_presence mismatch for ver={ver:?}, dst={dst_mode:?}, src={src_mode:?}, comp={comp}"
        );

        let dst_pan = if exp_dst_pan { Some(0xABCD) } else { None };
        let src_pan = if exp_src_pan { Some(0xBEEF) } else { None };
        let dst_addr = addr_for(dst_mode, true);
        let src_addr = addr_for(src_mode, false);

        let fb = FrameBuilder {
            fcf,
            seq_num: Some(0x33),
            dst_pan_id: dst_pan,
            dst_addr,
            src_pan_id: src_pan,
            src_addr,
            aux_security: None,
            header_ies: &[],
            payload,
        };

        let mut buf = [0u8; MAX_PSDU_LEN];
        let written = build_frame(&fb, &mut buf).expect("build_frame must succeed");

        let expected_len = 2 // FCF
            + 1 // DSN
            + if exp_dst_pan { 2 } else { 0 }
            + addr_len(dst_mode)
            + if exp_src_pan { 2 } else { 0 }
            + addr_len(src_mode)
            + payload.len()
            + 2; // FCS
        assert_eq!(
            written, expected_len,
            "wire length mismatch for ver={ver:?}, dst={dst_mode:?}, src={src_mode:?}, comp={comp}"
        );

        let parsed = parse_frame(&buf[..written]).expect("parse_frame must round-trip");
        assert_eq!(parsed.prefix.fcf, fcf);
        assert_eq!(parsed.prefix.seq_num, Some(0x33));
        assert_eq!(parsed.prefix.dst_pan_id, dst_pan);
        assert_eq!(parsed.prefix.dst_addr, dst_addr);
        assert_eq!(parsed.prefix.src_pan_id, src_pan);
        assert_eq!(parsed.prefix.src_addr, src_addr);
        assert_eq!(parsed.payload, payload);

        // Missing required PAN ID must be rejected
        if exp_dst_pan {
            let mut missing = fb.clone();
            missing.dst_pan_id = None;
            assert_eq!(
                build_frame(&missing, &mut buf),
                Err(FrameError::InvalidPanIdCompression)
            );
        }
        if exp_src_pan {
            let mut missing = fb.clone();
            missing.src_pan_id = None;
            assert_eq!(
                build_frame(&missing, &mut buf),
                Err(FrameError::InvalidPanIdCompression)
            );
        }
    }
}

// ============================================================================
// 3. CR03: 2015 Sequence Number Suppression + Imm-Ack vs Enh-Ack codecs
// ============================================================================
#[test]
fn cr03_2015_seq_num_suppression_and_ack_codecs() {
    // 3a. 2015 frame with seq_num_suppression = true, seq_num = None (0 DSN bytes, FCF bit 8 set)
    let fcf_suppressed = FrameControl {
        frame_type: FrameType::Data,
        security_enabled: false,
        frame_pending: false,
        ack_request: false,
        pan_id_compression: true,
        seq_num_suppression: true,
        ie_present: false,
        dst_addr_mode: AddrMode::Short,
        frame_version: FrameVersion::Ieee2015,
        src_addr_mode: AddrMode::Short,
    };
    let fb_suppressed = FrameBuilder {
        fcf: fcf_suppressed,
        seq_num: None,
        dst_pan_id: Some(0xB18F),
        dst_addr: Addr::Short(0x1001),
        src_pan_id: None,
        src_addr: Addr::Short(0x2002),
        aux_security: None,
        header_ies: &[],
        payload: b"no-dsn",
    };
    let mut buf_sup = [0u8; MAX_PSDU_LEN];
    let len_sup = build_frame(&fb_suppressed, &mut buf_sup).unwrap();

    // FCF bit 8 must be set on the wire
    let raw_fcf = u16::from_le_bytes([buf_sup[0], buf_sup[1]]);
    assert_ne!(raw_fcf & (1 << 8), 0, "FCF bit 8 must be set");

    // Compare length against identical frame with DSN present
    let mut fcf_with_dsn = fcf_suppressed;
    fcf_with_dsn.seq_num_suppression = false;
    let mut fb_with_dsn = fb_suppressed.clone();
    fb_with_dsn.fcf = fcf_with_dsn;
    fb_with_dsn.seq_num = Some(0x77);
    let mut buf_dsn = [0u8; MAX_PSDU_LEN];
    let len_dsn = build_frame(&fb_with_dsn, &mut buf_dsn).unwrap();
    assert_eq!(
        len_sup + 1,
        len_dsn,
        "seq_num_suppression must emit exactly 0 DSN bytes"
    );

    let parsed_sup = parse_frame(&buf_sup[..len_sup]).unwrap();
    assert_eq!(parsed_sup.prefix.seq_num, None);
    assert!(parsed_sup.prefix.fcf.seq_num_suppression);
    assert_eq!(parsed_sup.payload, b"no-dsn");

    // 3b. build_imm_ack: exact 5 bytes across seq & frame_pending combinations
    for fp in [false, true] {
        for seq in [0x00u8, 0x42, 0x7F, 0xFF] {
            let ack: [u8; 5] = build_imm_ack(seq, fp);
            assert_eq!(ack.len(), 5);
            let expected_fcf: u16 = (FrameType::Ack as u16) | ((fp as u16) << 4);
            assert_eq!(u16::from_le_bytes([ack[0], ack[1]]), expected_fcf);
            assert_eq!(ack[2], seq);
            assert!(verify_ieee802154_fcs(&ack));

            let parsed = parse_frame(&ack).unwrap();
            assert_eq!(parsed.prefix.fcf.frame_type, FrameType::Ack);
            assert_eq!(parsed.prefix.fcf.frame_version, FrameVersion::Ieee2003);
            assert_eq!(parsed.prefix.fcf.frame_pending, fp);
            assert_eq!(parsed.prefix.seq_num, Some(seq));
            assert_eq!(parsed.prefix.dst_addr, Addr::None);
            assert_eq!(parsed.prefix.src_addr, Addr::None);
            assert!(parsed.payload.is_empty());
        }
    }

    // 3c. build_enh_ack: unsecured (with DSN and with suppressed DSN)
    for seq_opt in [Some(0x5A), None] {
        let params = EnhAckParams {
            seq_num: seq_opt,
            frame_pending: true,
            dst_pan_id: Some(0x1234),
            dst_addr: Addr::Short(0xABCD),
            csl_ie: Some(CslIe {
                csl_phase: 0x0200,
                csl_period: 0x0C80,
            }),
            security: None,
            payload: b"ack-data",
        };
        let mut out = [0u8; MAX_PSDU_LEN];
        let n = build_enh_ack(&params, &mut out).unwrap();
        let parsed = parse_frame(&out[..n]).unwrap();
        assert_eq!(parsed.prefix.fcf.frame_type, FrameType::Ack);
        assert_eq!(parsed.prefix.fcf.frame_version, FrameVersion::Ieee2015);
        assert!(!parsed.prefix.fcf.security_enabled);
        assert_eq!(parsed.prefix.fcf.seq_num_suppression, seq_opt.is_none());
        assert_eq!(parsed.prefix.seq_num, seq_opt);
        assert_eq!(parsed.prefix.dst_pan_id, Some(0x1234));
        assert_eq!(parsed.prefix.dst_addr, Addr::Short(0xABCD));
        assert_eq!(parsed.csl_ie, params.csl_ie);
        assert_eq!(parsed.payload, b"ack-data");
        assert!(parsed.mic.is_empty());
    }

    // 3d. build_enh_ack: secured (version 2015, CCM* MIC & encryption verified)
    let key = [0x42u8; 16];
    let src_ext: u64 = 0x0123_4567_89AB_CDEF;
    for &(sec_level, seq_opt, pt) in &[
        (SecurityLevel::Mic32, Some(0x11), &b""[..]),
        (SecurityLevel::EncMic32, Some(0x22), &b"enh-ack-sec"[..]),
        (
            SecurityLevel::EncMic64,
            None,
            &b"suppressed-dsn-enh-ack"[..],
        ),
        (SecurityLevel::EncMic128, Some(0xFE), &b""[..]),
    ] {
        let aux = AuxSecurityHeader {
            sec_level,
            key_id: KeyIdentifier::KeyIndex(3),
            frame_counter: Some(0x0001_0002),
            asn_in_nonce: false,
        };
        let params = EnhAckParams {
            seq_num: seq_opt,
            frame_pending: false,
            dst_pan_id: None,
            dst_addr: Addr::Extended(0xFEDC_BA98_7654_3210),
            csl_ie: Some(CslIe {
                csl_phase: 123,
                csl_period: 3125,
            }),
            security: Some(EnhAckSecurity {
                key,
                source_ext_addr: src_ext,
                aux_security: aux,
            }),
            payload: pt,
        };
        let mut out = [0u8; MAX_PSDU_LEN];
        let n = build_enh_ack(&params, &mut out).unwrap();
        let parsed = parse_frame(&out[..n]).unwrap();
        assert_eq!(parsed.prefix.fcf.frame_type, FrameType::Ack);
        assert_eq!(parsed.prefix.fcf.frame_version, FrameVersion::Ieee2015);
        assert!(parsed.prefix.fcf.security_enabled);
        assert_eq!(parsed.prefix.seq_num, seq_opt);
        assert_eq!(parsed.aux_security, Some(aux));
        assert_eq!(parsed.mic.len(), sec_level.mic_len());

        let nonce = build_nonce(src_ext, 0x0001_0002, sec_level);
        let mut dec = parsed.payload.to_vec();
        ccm_star_decrypt(
            &key,
            &nonce,
            &out[..parsed.mhr_len],
            &mut dec,
            parsed.mic,
            sec_level,
        )
        .expect("secured Enh-Ack CCM* verification must succeed");
        assert_eq!(dec.as_slice(), pt);
    }
}

// ============================================================================
// 4. CR07: Auxiliary Security Header all KeyIdModes × FC suppression
// ============================================================================
#[test]
fn cr07_aux_sec_hdr_all_key_id_modes_and_fc_suppression() {
    let key_ids: &[(KeyIdentifier, KeyIdMode, usize)] = &[
        (KeyIdentifier::Implicit, KeyIdMode::Implicit, 0),
        (KeyIdentifier::KeyIndex(0x07), KeyIdMode::KeyIndex, 1),
        (
            KeyIdentifier::KeySource4Index {
                key_source: [0x11, 0x22, 0x33, 0x44],
                key_index: 0x05,
            },
            KeyIdMode::KeySource4Index,
            5,
        ),
        (
            KeyIdentifier::KeySource8Index {
                key_source: [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
                key_index: 0x09,
            },
            KeyIdMode::KeySource8Index,
            9,
        ),
    ];

    for &(key_id, expected_mode, key_id_len) in key_ids {
        assert_eq!(key_id.mode(), expected_mode);
        for &fc in &[Some(0xDEAD_BEEFu32), None] {
            for &asn_in_nonce in &[false, true] {
                let hdr = AuxSecurityHeader {
                    sec_level: SecurityLevel::EncMic32,
                    key_id,
                    frame_counter: fc,
                    asn_in_nonce,
                };
                let expected_wire_len = 1 + if fc.is_some() { 4 } else { 0 } + key_id_len;

                let mut buf = [0u8; 16];
                let written = hdr.encode(&mut buf).unwrap();
                assert_eq!(written, expected_wire_len);

                // Verify Security Control byte bit layout
                let sc = buf[0];
                assert_eq!(sc & 0x07, SecurityLevel::EncMic32 as u8);
                assert_eq!((sc >> 3) & 0x03, expected_mode as u8);
                assert_eq!((sc & (1 << 5)) != 0, fc.is_none());
                assert_eq!((sc & (1 << 6)) != 0, asn_in_nonce);

                // Exact round-trip
                let (parsed, consumed) = AuxSecurityHeader::parse(&buf[..written]).unwrap();
                assert_eq!(consumed, expected_wire_len);
                assert_eq!(parsed, hdr);

                // 1-byte-truncated (and every shorter prefix) rejection on parse
                for trunc in 0..expected_wire_len {
                    assert_eq!(
                        AuxSecurityHeader::parse(&buf[..trunc]),
                        Err(FrameError::TooShort),
                        "truncated AuxSecurityHeader (len={trunc} < {expected_wire_len}) must fail"
                    );
                }

                // 1-byte-too-small output buffer rejection on encode
                assert_eq!(
                    hdr.encode(&mut buf[..expected_wire_len - 1]),
                    Err(FrameError::BufferTooSmall)
                );

                // Full frame build/parse round-trip with this AuxSecurityHeader
                let fcf = FrameControl {
                    frame_type: FrameType::Data,
                    security_enabled: true,
                    frame_pending: false,
                    ack_request: false,
                    pan_id_compression: true,
                    seq_num_suppression: false,
                    ie_present: false,
                    dst_addr_mode: AddrMode::Short,
                    frame_version: FrameVersion::Ieee2015,
                    src_addr_mode: AddrMode::Short,
                };
                // Provide 4 dummy MIC bytes + 5 payload bytes
                let fb = FrameBuilder {
                    fcf,
                    seq_num: Some(0x10),
                    dst_pan_id: Some(0x1234),
                    dst_addr: Addr::Short(0x0001),
                    src_pan_id: None,
                    src_addr: Addr::Short(0x0002),
                    aux_security: Some(hdr),
                    header_ies: &[],
                    payload: &[1, 2, 3, 4, 5, 0xAA, 0xBB, 0xCC, 0xDD],
                };
                let mut frame_buf = [0u8; MAX_PSDU_LEN];
                let frame_len = build_frame(&fb, &mut frame_buf).unwrap();
                let parsed_frame = parse_frame(&frame_buf[..frame_len]).unwrap();
                assert_eq!(parsed_frame.aux_security, Some(hdr));
                assert_eq!(parsed_frame.payload, &[1, 2, 3, 4, 5]);
                assert_eq!(parsed_frame.mic, &[0xAA, 0xBB, 0xCC, 0xDD]);
            }
        }
    }
}

// ============================================================================
// 5. CR08: PSDU exact boundaries (5B Imm-Ack, 127B MAX_PSDU_LEN, 128B reject)
// ============================================================================
#[test]
fn cr08_psdu_exact_boundaries_5b_127b_128b() {
    // 5a. Exact 5-byte Imm-Ack
    let ack = build_imm_ack(0xAB, false);
    assert_eq!(ack.len(), 5);
    let parsed_ack = parse_frame(&ack).unwrap();
    assert_eq!(parsed_ack.prefix.fcf.frame_type, FrameType::Ack);
    assert_eq!(parsed_ack.prefix.seq_num, Some(0xAB));

    // Helper FCF: Data, 2015, Short+Short, PAN compression=true -> MHR = 2(FCF)+1(DSN)+2(DstPAN)+2(Dst)+2(Src) = 9B
    let fcf = FrameControl {
        frame_type: FrameType::Data,
        security_enabled: false,
        frame_pending: false,
        ack_request: false,
        pan_id_compression: true,
        seq_num_suppression: false,
        ie_present: false,
        dst_addr_mode: AddrMode::Short,
        frame_version: FrameVersion::Ieee2015,
        src_addr_mode: AddrMode::Short,
    };

    // 5b. Exact 127-byte MAX_PSDU_LEN (9B MHR + 116B payload + 2B FCS = 127B)
    assert_eq!(MAX_PSDU_LEN, 127);
    let payload_116 = [0x5Au8; 116];
    let fb_127 = FrameBuilder {
        fcf,
        seq_num: Some(0x01),
        dst_pan_id: Some(0x1234),
        dst_addr: Addr::Short(0x0001),
        src_pan_id: None,
        src_addr: Addr::Short(0x0002),
        aux_security: None,
        header_ies: &[],
        payload: &payload_116,
    };
    let mut buf_127 = [0u8; MAX_PSDU_LEN];
    let n127 = build_frame(&fb_127, &mut buf_127).unwrap();
    assert_eq!(n127, MAX_PSDU_LEN);
    let parsed_127 = parse_frame(&buf_127[..n127]).unwrap();
    assert_eq!(parsed_127.payload, &payload_116[..]);

    // 5c. 128-byte PSDU MUST be rejected by both build_frame and parse_frame
    let payload_117 = [0xA5u8; 117]; // 9 + 117 + 2 = 128 bytes
    let fb_128 = FrameBuilder {
        fcf,
        seq_num: Some(0x02),
        dst_pan_id: Some(0x1234),
        dst_addr: Addr::Short(0x0001),
        src_pan_id: None,
        src_addr: Addr::Short(0x0002),
        aux_security: None,
        header_ies: &[],
        payload: &payload_117,
    };
    let mut buf_256 = [0u8; 256];
    assert!(
        build_frame(&fb_128, &mut buf_256).is_err(),
        "build_frame must reject 128-byte PSDU (> MAX_PSDU_LEN = 127)"
    );

    // Manually construct a 128-byte PSDU with valid IEEE 802.15.4 FCS
    let mut raw_128 = [0u8; 128];
    raw_128[..9].copy_from_slice(&buf_127[..9]);
    raw_128[9..126].copy_from_slice(&payload_117);
    let fcs_128 = ieee802154_fcs(&raw_128[..126]);
    raw_128[126..128].copy_from_slice(&fcs_128.to_le_bytes());
    assert!(verify_ieee802154_fcs(&raw_128));
    assert!(
        parse_frame(&raw_128).is_err(),
        "parse_frame must reject 128-byte PSDU (> MAX_PSDU_LEN = 127)"
    );
}

// ============================================================================
// 6. CR09: CRC-16-CCITT (802.15.4 & HDLC) residue + 1-bit, 2-bit, <=16-bit burst
// ============================================================================
#[test]
fn cr09_crc16_ccitt_802154_and_hdlc_bit_and_burst_errors() {
    let frame_154 = make_64b_154_frame();
    let frame_hdlc = make_64b_hdlc_frame();
    const TOTAL_BITS: usize = 64 * 8;

    // Valid FCS residues
    assert_eq!(ieee802154_fcs(&frame_154), 0x0000);
    assert!(verify_ieee802154_fcs(&frame_154));
    assert_eq!(
        crc16_ccitt_update_slice(HDLC_FCS_INIT, &frame_hdlc),
        HDLC_FCS_GOOD
    );
    assert!(verify_hdlc_fcs(&frame_hdlc));

    // Every 1-bit flip (512 cases)
    for b0 in 0..TOTAL_BITS {
        let mut f1 = frame_154;
        flip_bit(&mut f1, b0);
        assert!(
            !verify_ieee802154_fcs(&f1),
            "802.15.4 FCS failed to reject 1-bit flip at bit {b0}"
        );

        let mut f2 = frame_hdlc;
        flip_bit(&mut f2, b0);
        assert!(
            !verify_hdlc_fcs(&f2),
            "HDLC FCS failed to reject 1-bit flip at bit {b0}"
        );
    }

    // Every 2-bit flip (512 * 511 / 2 = 130,816 cases)
    for b0 in 0..TOTAL_BITS {
        for b1 in (b0 + 1)..TOTAL_BITS {
            let mut f1 = frame_154;
            flip_bit(&mut f1, b0);
            flip_bit(&mut f1, b1);
            assert!(
                !verify_ieee802154_fcs(&f1),
                "802.15.4 FCS failed to reject 2-bit flip ({b0}, {b1})"
            );

            let mut f2 = frame_hdlc;
            flip_bit(&mut f2, b0);
            flip_bit(&mut f2, b1);
            assert!(
                !verify_hdlc_fcs(&f2),
                "HDLC FCS failed to reject 2-bit flip ({b0}, {b1})"
            );
        }
    }

    // Every contiguous burst of length 1..=16 at every bit position
    for burst_len in 1usize..=16 {
        for start in 0..=(TOTAL_BITS - burst_len) {
            let mut f1 = frame_154;
            let mut f2 = frame_hdlc;
            for offset in 0..burst_len {
                flip_bit(&mut f1, start + offset);
                flip_bit(&mut f2, start + offset);
            }
            assert!(
                !verify_ieee802154_fcs(&f1),
                "802.15.4 FCS failed on burst len={burst_len} at bit {start}"
            );
            assert!(
                !verify_hdlc_fcs(&f2),
                "HDLC FCS failed on burst len={burst_len} at bit {start}"
            );
        }
    }

    // Exhaustive non-zero 16-bit burst patterns (all 65,535 masks) at start, middle, and end
    for &start_bit in &[0usize, 248, TOTAL_BITS - 16] {
        for mask in 1u16..=u16::MAX {
            let mut f1 = frame_154;
            let mut f2 = frame_hdlc;
            for bit in 0..16 {
                if (mask & (1u16 << bit)) != 0 {
                    flip_bit(&mut f1, start_bit + bit);
                    flip_bit(&mut f2, start_bit + bit);
                }
            }
            assert!(
                !verify_ieee802154_fcs(&f1),
                "802.15.4 FCS failed on 16-bit mask={mask:#06x} at bit {start_bit}"
            );
            assert!(
                !verify_hdlc_fcs(&f2),
                "HDLC FCS failed on 16-bit mask={mask:#06x} at bit {start_bit}"
            );
        }
    }
}

// ============================================================================
// 7. CR10 & CR11: CCM* all 8 levels × zero-len + exhaustive single-bit tamper
// ============================================================================
#[test]
fn cr10_cr11_ccm_star_all_8_levels_zero_len_and_exhaustive_bit_tamper() {
    let key: [u8; 16] = [
        0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE,
        0xCF,
    ];
    let aes = Aes128::new(&key);
    let levels = [
        SecurityLevel::None,
        SecurityLevel::Mic32,
        SecurityLevel::Mic64,
        SecurityLevel::Mic128,
        SecurityLevel::Enc,
        SecurityLevel::EncMic32,
        SecurityLevel::EncMic64,
        SecurityLevel::EncMic128,
    ];

    let aad_nonempty: [u8; 19] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F,
        0x10, 0x11, 0x12, 0x13,
    ];
    let pt_nonempty: [u8; 23] = [
        0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE, 0xAF,
        0xB0, 0xB1, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6, 0xB7,
    ];

    // 7a. All 8 security levels × (empty/non-empty AAD) × (empty/non-empty payload)
    for &level in &levels {
        let nonce = build_nonce(0xACDE_4800_0000_0001, 0x0000_0005, level);
        let mic_len = level.mic_len();

        for aad in [&[][..], &aad_nonempty[..]] {
            for pt in [&[][..], &pt_nonempty[..]] {
                let mut ct = pt.to_vec();
                let mut mic = [0u8; 16];
                let written = ccm_star_encrypt(&key, &nonce, aad, &mut ct, level, &mut mic)
                    .expect("ccm_star_encrypt must succeed");
                assert_eq!(written, mic_len);

                // Verify pre-expanded cipher produces identical output
                let mut ct2 = pt.to_vec();
                let mut mic2 = [0u8; 16];
                let written2 =
                    ccm_star_encrypt_with_cipher(&aes, &nonce, aad, &mut ct2, level, &mut mic2)
                        .unwrap();
                assert_eq!(written2, mic_len);
                assert_eq!(ct2, ct);
                assert_eq!(&mic2[..mic_len], &mic[..mic_len]);

                if !level.is_encrypted() {
                    assert_eq!(
                        ct.as_slice(),
                        pt,
                        "unencrypted level must not alter payload"
                    );
                } else if !pt.is_empty() {
                    assert_ne!(ct.as_slice(), pt, "encrypted level must transform payload");
                }

                // Round-trip decrypt (both entry points)
                let mut dec = ct.clone();
                ccm_star_decrypt(&key, &nonce, aad, &mut dec, &mic[..mic_len], level)
                    .expect("ccm_star_decrypt must succeed");
                assert_eq!(dec.as_slice(), pt);

                let mut dec2 = ct.clone();
                ccm_star_decrypt_with_cipher(&aes, &nonce, aad, &mut dec2, &mic[..mic_len], level)
                    .expect("ccm_star_decrypt_with_cipher must succeed");
                assert_eq!(dec2.as_slice(), pt);
            }
        }
    }

    // 7b. Exhaustive single-bit tamper across AAD, ciphertext, nonce, and MIC
    // for all 6 authenticated security levels; verify Err(AuthFailed) and zero plaintext leaked.
    let auth_levels = [
        SecurityLevel::Mic32,
        SecurityLevel::Mic64,
        SecurityLevel::Mic128,
        SecurityLevel::EncMic32,
        SecurityLevel::EncMic64,
        SecurityLevel::EncMic128,
    ];
    let zeros = [0u8; 23];

    for &level in &auth_levels {
        let nonce = build_nonce(0xACDE_4800_0000_0001, 0x0000_0099, level);
        let mic_len = level.mic_len();
        let mut ct = pt_nonempty;
        let mut mic = [0u8; 16];
        ccm_star_encrypt(&key, &nonce, &aad_nonempty, &mut ct, level, &mut mic).unwrap();

        // Flip every bit of AAD
        for bit in 0..(aad_nonempty.len() * 8) {
            let mut bad_aad = aad_nonempty;
            flip_bit(&mut bad_aad, bit);
            let mut buf = ct;
            let res = ccm_star_decrypt(&key, &nonce, &bad_aad, &mut buf, &mic[..mic_len], level);
            assert_eq!(
                res,
                Err(CcmError::AuthFailed),
                "AAD bit {bit} tamper not rejected for {level:?}"
            );
            if level.is_encrypted() {
                assert_eq!(
                    buf, zeros,
                    "plaintext leaked on AAD bit {bit} tamper for {level:?}"
                );
            }
        }

        // Flip every bit of ciphertext/payload
        for bit in 0..(ct.len() * 8) {
            let mut buf = ct;
            flip_bit(&mut buf, bit);
            let res = ccm_star_decrypt(
                &key,
                &nonce,
                &aad_nonempty,
                &mut buf,
                &mic[..mic_len],
                level,
            );
            assert_eq!(
                res,
                Err(CcmError::AuthFailed),
                "ciphertext bit {bit} tamper not rejected for {level:?}"
            );
            if level.is_encrypted() {
                assert_eq!(
                    buf, zeros,
                    "plaintext leaked on ciphertext bit {bit} tamper for {level:?}"
                );
            }
        }

        // Flip every bit of nonce
        for bit in 0..(nonce.len() * 8) {
            let mut bad_nonce = nonce;
            flip_bit(&mut bad_nonce, bit);
            let mut buf = ct;
            let res = ccm_star_decrypt(
                &key,
                &bad_nonce,
                &aad_nonempty,
                &mut buf,
                &mic[..mic_len],
                level,
            );
            assert_eq!(
                res,
                Err(CcmError::AuthFailed),
                "nonce bit {bit} tamper not rejected for {level:?}"
            );
            if level.is_encrypted() {
                assert_eq!(
                    buf, zeros,
                    "plaintext leaked on nonce bit {bit} tamper for {level:?}"
                );
            }
        }

        // Flip every bit of MIC
        for bit in 0..(mic_len * 8) {
            let mut bad_mic = mic;
            flip_bit(&mut bad_mic[..mic_len], bit);
            let mut buf = ct;
            let res = ccm_star_decrypt(
                &key,
                &nonce,
                &aad_nonempty,
                &mut buf,
                &bad_mic[..mic_len],
                level,
            );
            assert_eq!(
                res,
                Err(CcmError::AuthFailed),
                "MIC bit {bit} tamper not rejected for {level:?}"
            );
            if level.is_encrypted() {
                assert_eq!(
                    buf, zeros,
                    "plaintext leaked on MIC bit {bit} tamper for {level:?}"
                );
            }
        }
    }
}

// ============================================================================
// 8. CR13 & CR14: Spinel uint21 boundaries + Multi-IID headers & flag checks
// ============================================================================
#[test]
fn cr13_cr14_spinel_uint21_boundaries_and_multi_iid_flags() {
    // 8a. Canonical uint21 boundary values
    let boundaries: &[(u32, &[u8])] = &[
        (0, &[0x00]),
        (127, &[0x7F]),
        (128, &[0x80, 0x01]),
        (16_383, &[0xFF, 0x7F]),
        (16_384, &[0x80, 0x80, 0x01]),
        (MAX_UINT21, &[0xFF, 0xFF, 0x7F]),
    ];
    for &(val, expected_wire) in boundaries {
        let mut buf = [0u8; 4];
        let n = encode_uint21(val, &mut buf).unwrap();
        assert_eq!(&buf[..n], expected_wire, "uint21 wire mismatch for {val}");
        let (decoded, consumed) = decode_uint21(&buf[..n]).unwrap();
        assert_eq!(decoded, val);
        assert_eq!(consumed, n);
    }

    // Out-of-range encode rejection
    let mut buf = [0u8; 4];
    assert_eq!(
        encode_uint21(MAX_UINT21 + 1, &mut buf),
        Err(SpinelError::InvalidUint21)
    );
    assert_eq!(
        encode_uint21(u32::MAX, &mut buf),
        Err(SpinelError::InvalidUint21)
    );

    // 4-byte (continuation bit set on 3rd byte) rejection
    for bad_4b in [
        &[0x80u8, 0x80, 0x80, 0x00][..],
        &[0xFF, 0xFF, 0xFF, 0x01][..],
        &[0x80, 0x80, 0x80][..],
    ] {
        assert_eq!(
            decode_uint21(bad_4b),
            Err(SpinelError::InvalidUint21),
            "4-byte uint21 {bad_4b:02X?} must be rejected"
        );
    }

    // Non-canonical overlong uint21 encodings MUST be rejected
    for overlong in [
        &[0x80u8, 0x00][..],     // 0 encoded in 2 bytes
        &[0xFF, 0x00][..],       // 127 encoded in 2 bytes
        &[0x80, 0x80, 0x00][..], // 0 encoded in 3 bytes
        &[0xFF, 0xFF, 0x00][..], // 16383 encoded in 3 bytes
    ] {
        assert_eq!(
            decode_uint21(overlong),
            Err(SpinelError::InvalidUint21),
            "overlong uint21 {overlong:02X?} must be rejected"
        );
    }

    // Truncated uint21 rejection
    assert_eq!(decode_uint21(&[]), Err(SpinelError::TooShort));
    assert_eq!(decode_uint21(&[0x80]), Err(SpinelError::TooShort));
    assert_eq!(decode_uint21(&[0x80, 0x80]), Err(SpinelError::TooShort));

    // 8b. All 4 IIDs (0..=3) × all 16 TIDs (0..=15)
    let iids = [Iid::Thread, Iid::Zigbee, Iid::Control, Iid::Reserved];
    for (iid_idx, &iid) in iids.iter().enumerate() {
        assert_eq!(Iid::from_u8(iid_idx as u8), iid);
        for tid in 0u8..=15 {
            let hdr = SpinelHeader::new(iid, tid);
            let wire_byte = hdr.to_byte();
            assert_eq!(wire_byte, 0x80 | ((iid_idx as u8) << 4) | tid);
            assert_eq!(SpinelHeader::from_byte(wire_byte), Ok(hdr));

            let frame = SpinelFrame {
                header: hdr,
                cmd: SpinelCmd::PropValueGet,
                prop: Some(SpinelProp::PhyChan),
                payload: &[tid, iid_idx as u8],
            };
            let mut raw = [0u8; 32];
            let n = encode_spinel_frame(&frame, &mut raw).unwrap();
            let decoded = decode_spinel_frame(&raw[..n]).unwrap();
            assert_eq!(decoded, frame);
        }
    }

    // 8c. Every byte with flag bits (top 2 bits) != 0b10 MUST be rejected
    for b in 0u8..=255 {
        if (b & 0xC0) != 0x80 {
            assert_eq!(
                SpinelHeader::from_byte(b),
                Err(SpinelError::InvalidHeader),
                "header byte {b:#04x} with invalid flag bits must be rejected"
            );
            assert_eq!(
                decode_spinel_frame(&[b, SpinelCmd::Reset as u8]),
                Err(SpinelError::InvalidHeader)
            );
        }
    }
}

// ============================================================================
// 9. CR18 & CR19: HDLC special bytes in body & FCS, abort, shared flag, overflow
// ============================================================================
#[test]
fn cr18_cr19_hdlc_all_5_special_bytes_in_payload_and_fcs_plus_abort_and_overflow() {
    let specials = [HDLC_FLAG, HDLC_ESCAPE, HDLC_XON, HDLC_XOFF, HDLC_VENDOR];

    let assert_no_unescaped_specials = |wire: &[u8]| {
        assert!(wire.len() >= 4);
        assert_eq!(wire[0], HDLC_FLAG);
        assert_eq!(wire[wire.len() - 1], HDLC_FLAG);
        let inner = &wire[1..wire.len() - 1];
        let mut i = 0;
        while i < inner.len() {
            let b = inner[i];
            if b == HDLC_ESCAPE {
                assert!(i + 1 < inner.len(), "dangling escape before closing flag");
                let unescaped = inner[i + 1] ^ HDLC_ESCAPE_XOR;
                assert!(
                    specials.contains(&unescaped),
                    "unexpected escaped byte {unescaped:#04x}"
                );
                i += 2;
            } else {
                assert!(
                    !specials.contains(&b),
                    "unescaped special byte {b:#04x} found inside HDLC frame"
                );
                i += 1;
            }
        }
    };

    // 9a. Craft payloads containing all 5 special bytes whose computed 2-byte FCS-16
    // also exercises every single one of the 5 special bytes in both low and high FCS byte.
    for &target in &specials {
        for fcs_byte_idx in 0..2 {
            let mut payload = [
                HDLC_FLAG,
                HDLC_ESCAPE,
                HDLC_XON,
                HDLC_XOFF,
                HDLC_VENDOR,
                0,
                0,
            ];
            let mut found = false;
            for salt in 0u16..=u16::MAX {
                payload[5..7].copy_from_slice(&salt.to_le_bytes());
                let fcs_le = hdlc_fcs(&payload).to_le_bytes();
                if fcs_le[fcs_byte_idx] == target {
                    found = true;
                    break;
                }
            }
            assert!(
                found,
                "failed to craft payload with FCS[{fcs_byte_idx}] == {target:#04x}"
            );

            let mut wire = [0u8; 64];
            let n = encode_hdlc(&payload, &mut wire).unwrap();
            assert_no_unescaped_specials(&wire[..n]);

            // Decode via push_byte
            let mut dec = HdlcDecoder::<64>::new();
            let mut decoded = None;
            for &b in &wire[..n] {
                if let Some(res) = dec.push_byte(b) {
                    decoded = Some(res.unwrap().to_vec());
                }
            }
            assert_eq!(decoded.as_deref(), Some(&payload[..]));

            // Decode via push_slice
            let mut dec_s = HdlcDecoder::<64>::new();
            let (consumed, res) = dec_s.push_slice(&wire[..n]);
            assert_eq!(consumed, n);
            assert_eq!(res.unwrap().unwrap(), &payload[..]);
        }
    }

    // 9b. `0x7D 0x7E` abort immediately followed by a valid frame with NO extra flag
    let valid_payload = [0x81u8, 0x06, 0x21, 0x7E, 0x7D, 0x11, 0x13, 0xF8];
    let mut valid_wire = [0u8; 64];
    let valid_n = encode_hdlc(&valid_payload, &mut valid_wire).unwrap();

    let mut abort_stream = Vec::new();
    abort_stream.extend_from_slice(&[HDLC_FLAG, 0x81, 0x02, 0xAA, HDLC_ESCAPE, HDLC_FLAG]);
    // Immediately append valid frame WITHOUT its leading 0x7E
    abort_stream.extend_from_slice(&valid_wire[1..valid_n]);

    // Check push_byte
    {
        let mut dec = HdlcDecoder::<64>::new();
        let mut events: Vec<Result<Vec<u8>, SpinelError>> = Vec::new();
        for &b in &abort_stream {
            if let Some(res) = dec.push_byte(b) {
                events.push(res.map(|s| s.to_vec()));
            }
        }
        assert_eq!(events.len(), 2);
        assert_eq!(events[0], Err(SpinelError::InvalidEscape));
        assert_eq!(events[1], Ok(valid_payload.to_vec()));
    }

    // Check push_slice
    {
        let mut dec = HdlcDecoder::<64>::new();
        let (c1, r1) = dec.push_slice(&abort_stream);
        assert_eq!(r1, Some(Err(SpinelError::InvalidEscape)));
        let (c2, r2) = dec.push_slice(&abort_stream[c1..]);
        assert_eq!(c1 + c2, abort_stream.len());
        assert_eq!(r2.unwrap().unwrap(), &valid_payload[..]);
    }

    // 9c. Shared single 0x7E between two frames
    let p1 = [0x81u8, 0x02, 0x21, 0x0F];
    let p2 = [0x92u8, 0x03, 0x36, 0x34, 0x12];
    let mut w1 = [0u8; 32];
    let mut w2 = [0u8; 32];
    let n1 = encode_hdlc(&p1, &mut w1).unwrap();
    let n2 = encode_hdlc(&p2, &mut w2).unwrap();

    let mut shared = Vec::new();
    shared.extend_from_slice(&w1[..n1]);
    shared.extend_from_slice(&w2[1..n2]); // share single 0x7E

    {
        let mut dec = HdlcDecoder::<64>::new();
        let mut frames = Vec::new();
        for &b in &shared {
            if let Some(res) = dec.push_byte(b) {
                frames.push(res.unwrap().to_vec());
            }
        }
        assert_eq!(frames, vec![p1.to_vec(), p2.to_vec()]);
    }
    {
        let mut dec = HdlcDecoder::<64>::new();
        let (c1, r1) = dec.push_slice(&shared);
        assert_eq!(r1.unwrap().unwrap(), &p1[..]);
        let (c2, r2) = dec.push_slice(&shared[c1..]);
        assert_eq!(c1 + c2, shared.len());
        assert_eq!(r2.unwrap().unwrap(), &p2[..]);
    }

    // 9d. Exact MAX_FRAME_LEN maximally escaped frame (decoder capacity N = 256 -> max payload = 254B)
    const DEC_CAP: usize = 256;
    const MAX_PAYLOAD: usize = DEC_CAP - 2;
    let mut max_payload = [0u8; MAX_PAYLOAD];
    for (i, b) in max_payload.iter_mut().enumerate() {
        *b = specials[i % specials.len()];
    }
    let mut max_wire = [0u8; 2 * (MAX_PAYLOAD + 2) + 2];
    let max_n = encode_hdlc(&max_payload, &mut max_wire).unwrap();
    assert_no_unescaped_specials(&max_wire[..max_n]);
    assert!(max_n >= 2 * MAX_PAYLOAD + 4);

    {
        let mut dec = HdlcDecoder::<DEC_CAP>::new();
        let mut got = None;
        for &b in &max_wire[..max_n] {
            if let Some(res) = dec.push_byte(b) {
                got = Some(res.unwrap().to_vec());
            }
        }
        assert_eq!(got.as_deref(), Some(&max_payload[..]));
    }
    {
        let mut dec = HdlcDecoder::<DEC_CAP>::new();
        let (consumed, res) = dec.push_slice(&max_wire[..max_n]);
        assert_eq!(consumed, max_n);
        assert_eq!(res.unwrap().unwrap(), &max_payload[..]);
    }

    // 1 byte over capacity (255B payload + 2B FCS = 257 > 256) must overflow
    let over_payload = [HDLC_FLAG; MAX_PAYLOAD + 1];
    let mut over_wire = [0u8; 2 * (MAX_PAYLOAD + 3) + 2];
    let over_n = encode_hdlc(&over_payload, &mut over_wire).unwrap();
    {
        let mut dec = HdlcDecoder::<DEC_CAP>::new();
        let (consumed, res) = dec.push_slice(&over_wire[..over_n]);
        assert_eq!(consumed, over_n);
        assert_eq!(res, Some(Err(SpinelError::FrameTooLong)));
    }

    // 9e. 100 consecutive overflow frames followed by clean recovery
    let big_payload = [0x42u8; 100];
    let mut big_wire = [0u8; 256];
    let big_n = encode_hdlc(&big_payload, &mut big_wire).unwrap();

    // Via push_byte
    {
        let mut dec = HdlcDecoder::<64>::new();
        for i in 0..100 {
            let mut got = None;
            for &b in &big_wire[..big_n] {
                if let Some(res) = dec.push_byte(b) {
                    got = Some(res.map(|s| s.to_vec()));
                }
            }
            assert_eq!(
                got,
                Some(Err(SpinelError::FrameTooLong)),
                "overflow frame #{i} must report FrameTooLong"
            );
        }
        // Clean recovery on next valid frame
        let mut recovered = None;
        for &b in &valid_wire[..valid_n] {
            if let Some(res) = dec.push_byte(b) {
                recovered = Some(res.unwrap().to_vec());
            }
        }
        assert_eq!(recovered.as_deref(), Some(&valid_payload[..]));
    }

    // Via push_slice
    {
        let mut dec = HdlcDecoder::<64>::new();
        for i in 0..100 {
            let (consumed, res) = dec.push_slice(&big_wire[..big_n]);
            assert_eq!(consumed, big_n);
            assert_eq!(
                res,
                Some(Err(SpinelError::FrameTooLong)),
                "push_slice overflow frame #{i} must report FrameTooLong"
            );
        }
        let (consumed, res) = dec.push_slice(&valid_wire[..valid_n]);
        assert_eq!(consumed, valid_n);
        assert_eq!(res.unwrap().unwrap(), &valid_payload[..]);
    }
}
