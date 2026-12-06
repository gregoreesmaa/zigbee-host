//! CRC-16 routines for IEEE 802.15.4 FCS and HDLC-Lite (RFC 1662 PPP FCS-16).
//!
//! Both CRCs use the reflected CCITT polynomial `0x8408` (reverse of `0x1021`),
//! differing in initialization and final XOR:
//! - IEEE 802.15.4 FCS (CRC-16/KERMIT): init `0x0000`, final XOR `0x0000`.
//! - HDLC-Lite PPP FCS-16 (CRC-16/IBM-SDLC / X-25): init `0xFFFF`, final XOR `0xFFFF`,
//!   good check residue `0xF0B8`.

/// Reflected CRC-16-CCITT polynomial (`x^16 + x^12 + x^5 + 1` bit-reversed).
pub const CRC16_CCITT_POLY_REFLECTED: u16 = 0x8408;

/// Initial value for HDLC-Lite PPP FCS-16.
pub const HDLC_FCS_INIT: u16 = 0xFFFF;

/// Good check residue when feeding an HDLC frame payload plus its 2-byte
/// little-endian FCS through [`hdlc_fcs_update`] starting from [`HDLC_FCS_INIT`].
pub const HDLC_FCS_GOOD: u16 = 0xF0B8;

/// Compile-time slice-by-8 lookup tables for reflected CRC-16-CCITT (poly `0x8408`, 4 KB ROM).
#[cfg(not(feature = "small-crc"))]
const CRC16_SLICE8: [[u16; 256]; 8] = build_slice8_tables();

/// Build the 8×256 slice-by-8 reflected CRC-16-CCITT lookup tables at compile time.
#[cfg(not(feature = "small-crc"))]
const fn build_slice8_tables() -> [[u16; 256]; 8] {
    let mut tables = [[0u16; 256]; 8];

    let mut i = 0;
    while i < 256 {
        let mut c = i as u16;
        let mut bit = 0;
        while bit < 8 {
            if (c & 1) != 0 {
                c = (c >> 1) ^ CRC16_CCITT_POLY_REFLECTED;
            } else {
                c >>= 1;
            }
            bit += 1;
        }
        tables[0][i] = c;
        i += 1;
    }

    let mut s = 1;
    while s < 8 {
        let mut idx = 0;
        while idx < 256 {
            let prev = tables[s - 1][idx];
            tables[s][idx] = (prev >> 8) ^ tables[0][(prev & 0xFF) as usize];
            idx += 1;
        }
        s += 1;
    }

    tables
}

/// Compile-time 256-entry lookup table for reflected CRC-16-CCITT (poly `0x8408`, 512 B ROM).
#[cfg(feature = "small-crc")]
const CRC16_TABLE: [u16; 256] = build_crc16_table();

/// Build the 256-entry reflected CRC-16-CCITT lookup table at compile time.
#[cfg(feature = "small-crc")]
const fn build_crc16_table() -> [u16; 256] {
    let mut table = [0u16; 256];
    let mut i = 0;
    while i < 256 {
        let mut c = i as u16;
        let mut bit = 0;
        while bit < 8 {
            if (c & 1) != 0 {
                c = (c >> 1) ^ CRC16_CCITT_POLY_REFLECTED;
            } else {
                c >>= 1;
            }
            bit += 1;
        }
        table[i] = c;
        i += 1;
    }
    table
}

/// Update a running reflected CRC-16-CCITT (poly `0x8408`) with a single byte
/// using a 256-entry lookup table.
#[inline]
pub const fn crc16_ccitt_update(crc: u16, byte: u8) -> u16 {
    #[cfg(not(feature = "small-crc"))]
    {
        (crc >> 8) ^ CRC16_SLICE8[0][((crc as u8) ^ byte) as usize]
    }
    #[cfg(feature = "small-crc")]
    {
        (crc >> 8) ^ CRC16_TABLE[((crc as u8) ^ byte) as usize]
    }
}

/// Update a running reflected CRC-16-CCITT (poly `0x8408`) over a byte slice
/// using slice-by-8 lookup tables (8 bytes per iteration + 4-byte & 1-byte tails).
#[cfg(not(feature = "small-crc"))]
#[inline]
pub const fn crc16_ccitt_update_slice(mut crc: u16, mut data: &[u8]) -> u16 {
    while let [b0, b1, b2, b3, b4, b5, b6, b7, rest @ ..] = data {
        let hi = (CRC16_SLICE8[5][*b2 as usize] ^ CRC16_SLICE8[4][*b3 as usize])
            ^ (CRC16_SLICE8[3][*b4 as usize] ^ CRC16_SLICE8[2][*b5 as usize])
            ^ (CRC16_SLICE8[1][*b6 as usize] ^ CRC16_SLICE8[0][*b7 as usize]);
        let d0 = (crc as u8) ^ *b0;
        let d1 = ((crc >> 8) as u8) ^ *b1;
        crc = hi ^ (CRC16_SLICE8[7][d0 as usize] ^ CRC16_SLICE8[6][d1 as usize]);
        data = rest;
    }
    if let [b0, b1, b2, b3, rest @ ..] = data {
        let hi = CRC16_SLICE8[1][*b2 as usize] ^ CRC16_SLICE8[0][*b3 as usize];
        let d0 = (crc as u8) ^ *b0;
        let d1 = ((crc >> 8) as u8) ^ *b1;
        crc = hi ^ (CRC16_SLICE8[3][d0 as usize] ^ CRC16_SLICE8[2][d1 as usize]);
        data = rest;
    }
    while let [b, rest @ ..] = data {
        crc = crc16_ccitt_update(crc, *b);
        data = rest;
    }
    crc
}

/// Update a running reflected CRC-16-CCITT (poly `0x8408`) over a byte slice
/// using the compact 512-byte lookup table (`small-crc` feature).
#[cfg(feature = "small-crc")]
#[inline]
pub const fn crc16_ccitt_update_slice(mut crc: u16, mut data: &[u8]) -> u16 {
    while let [b, rest @ ..] = data {
        crc = crc16_ccitt_update(crc, *b);
        data = rest;
    }
    crc
}

/// Compute the IEEE 802.15.4 FCS (CRC-16-CCITT Kermit: poly `0x8408`, init `0x0000`).
///
/// The resulting `u16` is transmitted little-endian (LSB first) at the end of
/// an IEEE 802.15.4 MAC frame.
#[inline]
pub const fn ieee802154_fcs(data: &[u8]) -> u16 {
    crc16_ccitt_update_slice(0x0000, data)
}

/// Update an IEEE 802.15.4 FCS with a single byte.
#[inline]
pub const fn ieee802154_fcs_update(crc: u16, byte: u8) -> u16 {
    crc16_ccitt_update(crc, byte)
}

/// Verify an IEEE 802.15.4 frame that includes its trailing 2-byte little-endian FCS.
#[inline]
pub fn verify_ieee802154_fcs(frame_with_fcs: &[u8]) -> bool {
    if frame_with_fcs.len() < 2 {
        return false;
    }
    let body_len = frame_with_fcs.len() - 2;
    let expected = u16::from_le_bytes([frame_with_fcs[body_len], frame_with_fcs[body_len + 1]]);
    ieee802154_fcs(&frame_with_fcs[..body_len]) == expected
}

/// Update a running HDLC-Lite PPP FCS-16 (poly `0x8408`) with a single byte.
///
/// Start from [`HDLC_FCS_INIT`] (`0xFFFF`). After feeding all payload bytes,
/// XOR the running value with `0xFFFF` to obtain the transmitted FCS.
/// When verifying payload + 2-byte LE FCS, the final running value (without XOR)
/// equals [`HDLC_FCS_GOOD`] (`0xF0B8`).
#[inline]
pub const fn hdlc_fcs_update(fcs: u16, byte: u8) -> u16 {
    crc16_ccitt_update(fcs, byte)
}

/// Compute the HDLC-Lite PPP FCS-16 over `data` (init `0xFFFF`, final XOR `0xFFFF`).
#[inline]
pub const fn hdlc_fcs(data: &[u8]) -> u16 {
    crc16_ccitt_update_slice(HDLC_FCS_INIT, data) ^ 0xFFFF
}

/// Verify an HDLC-Lite frame buffer containing payload + 2-byte little-endian FCS.
#[inline]
pub fn verify_hdlc_fcs(data_with_fcs: &[u8]) -> bool {
    if data_with_fcs.len() < 2 {
        return false;
    }
    crc16_ccitt_update_slice(HDLC_FCS_INIT, data_with_fcs) == HDLC_FCS_GOOD
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kermit_standard_check_value() {
        // Standard CRC-16/KERMIT check value for "123456789" is 0x2189.
        assert_eq!(ieee802154_fcs(b"123456789"), 0x2189);
    }

    #[test]
    fn ieee802154_real_beacon_request_frame() {
        // Real IEEE 802.15.4 Beacon Request:
        // FCF=0x0803 (MacCmd, DstShort), Seq=0x00, DstPAN=0xFFFF, DstAddr=0xFFFF, Cmd=0x07
        // Over-the-air IEEE 802.15.4 FCS (CRC-16/KERMIT): 0x2938 -> [0x38, 0x29] LE.
        let frame_with_fcs = [0x03, 0x08, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0x07, 0x38, 0x29];
        assert_eq!(ieee802154_fcs(&frame_with_fcs[..8]), 0x2938);
        assert!(verify_ieee802154_fcs(&frame_with_fcs));

        // Flip 1 bit -> must fail
        let mut corrupted = frame_with_fcs;
        corrupted[3] ^= 0x01;
        assert!(!verify_ieee802154_fcs(&corrupted));
    }

    #[test]
    fn ieee802154_real_imm_ack_frame() {
        // Real IEEE 802.15.4 Imm-Ack: FCF=0x0002, Seq=0x01, FCS=0x2198 (98 21 LE) -> verify roundtrip
        let body = [0x02, 0x00, 0x01];
        let fcs = ieee802154_fcs(&body);
        let fcs_le = fcs.to_le_bytes();
        let frame = [body[0], body[1], body[2], fcs_le[0], fcs_le[1]];
        assert!(verify_ieee802154_fcs(&frame));
        assert!(!verify_ieee802154_fcs(&[0x02])); // too short
    }

    #[test]
    fn hdlc_ppp_standard_check_and_residue() {
        // Standard CRC-16/IBM-SDLC (X-25 / RFC 1662 PPP FCS-16) for "123456789" is 0x906E.
        let payload = b"123456789";
        let fcs = hdlc_fcs(payload);
        assert_eq!(fcs, 0x906E);

        let mut buf = [0u8; 11];
        buf[..9].copy_from_slice(payload);
        buf[9..11].copy_from_slice(&fcs.to_le_bytes());
        assert!(verify_hdlc_fcs(&buf));

        // Corrupt a byte -> must fail
        buf[4] ^= 0x80;
        assert!(!verify_hdlc_fcs(&buf));
        assert!(!verify_hdlc_fcs(&[0x00]));
    }

    #[test]
    fn nibble_lut_matches_bit_by_bit_reference() {
        fn bit_by_bit(mut crc: u16, byte: u8) -> u16 {
            crc ^= byte as u16;
            for _ in 0..8 {
                if (crc & 1) != 0 {
                    crc = (crc >> 1) ^ CRC16_CCITT_POLY_REFLECTED;
                } else {
                    crc >>= 1;
                }
            }
            crc
        }

        for init in [0x0000u16, 0xFFFF, 0x1234, 0xA55A, 0xF0B8] {
            for b in 0u8..=255 {
                assert_eq!(crc16_ccitt_update(init, b), bit_by_bit(init, b));
            }
        }
    }

    #[test]
    fn slice8_matches_bit_by_bit_across_lengths_0_to_131() {
        fn bit_by_bit_slice(mut crc: u16, data: &[u8]) -> u16 {
            for &byte in data {
                crc ^= byte as u16;
                for _ in 0..8 {
                    if (crc & 1) != 0 {
                        crc = (crc >> 1) ^ CRC16_CCITT_POLY_REFLECTED;
                    } else {
                        crc >>= 1;
                    }
                }
            }
            crc
        }

        let mut buf = [0u8; 131];
        for (i, b) in buf.iter_mut().enumerate() {
            *b = ((i as u32 * 73 + 19) & 0xFF) as u8;
        }

        for init in [0x0000u16, HDLC_FCS_INIT, 0x1234, 0xA55A] {
            for len in 0..=131 {
                let slice = &buf[..len];
                assert_eq!(
                    crc16_ccitt_update_slice(init, slice),
                    bit_by_bit_slice(init, slice),
                    "mismatch for init=0x{:04X}, len={}",
                    init,
                    len
                );
            }
        }
    }
}
