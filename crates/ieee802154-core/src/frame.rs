//! Full IEEE 802.15.4-2015 MAC frame parser & builder (`#![no_std]`).
//!
//! Includes:
//! - Legacy (2003/2006) and 2015 PAN ID compression tables
//! - Auxiliary Security Header (security levels 0..7, key ID modes 0..3)
//! - Header IEs including Thread CSL IE (`0x1A`) and Header Termination 1/2 (`0x7E`/`0x7F`)
//! - Fast mid-frame [`parse_header_prefix`] for radio `BCMATCH` ISR inspection
//! - Full [`parse_frame`], [`build_frame`], [`build_imm_ack`], and encrypted/CSL [`build_enh_ack`]

use crate::aes_ccm::{
    build_nonce, ccm_star_encrypt_with_backend, Aes128, CcmError, KeyedAes128Cipher, SecurityLevel,
};
use crate::crc::{ieee802154_fcs, verify_ieee802154_fcs};
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

/// Maximum IEEE 802.15.4 PHY PSDU length (127 bytes, including 2-byte FCS).
pub const MAX_PSDU_LEN: usize = 127;

/// Header IE Element ID for Thread CSL IE (IEEE 802.15.4-2015 Table 7-7).
pub const IE_ID_CSL: u8 = 0x1A;
/// Header IE Element ID for Header Termination 1 (followed by Payload IEs).
pub const IE_ID_HEADER_TERM_1: u8 = 0x7E;
/// Header IE Element ID for Header Termination 2 (followed by MAC payload).
pub const IE_ID_HEADER_TERM_2: u8 = 0x7F;

/// Errors returned by IEEE 802.15.4 frame parsing or building.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrameError {
    /// Input slice is too short for the expected header/body/FCS.
    TooShort,
    /// Frame length exceeds [`MAX_PSDU_LEN`] (127 bytes, including 2-byte FCS).
    TooLong,
    /// Trailing 2-byte IEEE 802.15.4 FCS mismatch.
    InvalidFcs,
    /// Unsupported or reserved frame type bits.
    InvalidFrameType,
    /// Unsupported or reserved frame version bits.
    InvalidFrameVersion,
    /// Reserved addressing mode (`0b01`).
    InvalidAddrMode,
    /// Invalid PAN ID presence combination for the frame's addressing modes/version.
    InvalidPanIdCompression,
    /// Malformed Auxiliary Security Header.
    InvalidSecurityHeader,
    /// Malformed Header IE (e.g., Payload IE bit set in Header IE list, or truncated).
    InvalidIe,
    /// Output buffer is too small to hold the encoded frame.
    BufferTooSmall,
    /// Underlying AES-128-CCM* error.
    Crypto(CcmError),
}

impl From<CcmError> for FrameError {
    fn from(e: CcmError) -> Self {
        Self::Crypto(e)
    }
}

impl core::fmt::Display for FrameError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TooShort => f.write_str("IEEE 802.15.4 frame too short"),
            Self::TooLong => f.write_str("IEEE 802.15.4 frame exceeds maximum PSDU length"),
            Self::InvalidFcs => f.write_str("IEEE 802.15.4 FCS mismatch"),
            Self::InvalidFrameType => f.write_str("invalid IEEE 802.15.4 frame type"),
            Self::InvalidFrameVersion => f.write_str("invalid IEEE 802.15.4 frame version"),
            Self::InvalidAddrMode => f.write_str("invalid IEEE 802.15.4 addressing mode"),
            Self::InvalidPanIdCompression => {
                f.write_str("invalid IEEE 802.15.4 PAN ID compression combination")
            }
            Self::InvalidSecurityHeader => f.write_str("malformed Auxiliary Security Header"),
            Self::InvalidIe => f.write_str("malformed Header IE"),
            Self::BufferTooSmall => f.write_str("output buffer too small for encoded frame"),
            Self::Crypto(e) => write!(f, "AES-128-CCM* error: {e}"),
        }
    }
}

impl core::error::Error for FrameError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Crypto(e) => Some(e),
            _ => None,
        }
    }
}

/// IEEE 802.15.4 MAC Frame Type (FCF bits 0..3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameType {
    Beacon = 0,
    Data = 1,
    Ack = 2,
    MacCommand = 3,
}

impl FrameType {
    #[inline(always)]
    pub const fn from_u8(v: u8) -> Result<Self, FrameError> {
        match v {
            0 => Ok(Self::Beacon),
            1 => Ok(Self::Data),
            2 => Ok(Self::Ack),
            3 => Ok(Self::MacCommand),
            _ => Err(FrameError::InvalidFrameType),
        }
    }
}

/// IEEE 802.15.4 MAC Frame Version (FCF bits 12..14).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FrameVersion {
    Ieee2003 = 0,
    Ieee2006 = 1,
    Ieee2015 = 2,
}

impl FrameVersion {
    #[inline(always)]
    pub const fn from_u8(v: u8) -> Result<Self, FrameError> {
        match v {
            0 => Ok(Self::Ieee2003),
            1 => Ok(Self::Ieee2006),
            2 => Ok(Self::Ieee2015),
            _ => Err(FrameError::InvalidFrameVersion),
        }
    }
}

/// IEEE 802.15.4 Addressing Mode (FCF bits 10..12 / 14..16).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum AddrMode {
    None = 0,
    Short = 2,
    Extended = 3,
}

impl AddrMode {
    #[inline(always)]
    pub const fn from_u8(v: u8) -> Result<Self, FrameError> {
        match v {
            0 => Ok(Self::None),
            2 => Ok(Self::Short),
            3 => Ok(Self::Extended),
            _ => Err(FrameError::InvalidAddrMode),
        }
    }
}

/// IEEE 802.15.4 MAC address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Addr {
    None,
    Short(u16),
    Extended(u64),
}

impl Addr {
    #[inline(always)]
    pub const fn mode(self) -> AddrMode {
        match self {
            Self::None => AddrMode::None,
            Self::Short(_) => AddrMode::Short,
            Self::Extended(_) => AddrMode::Extended,
        }
    }
}

/// Decoded 16-bit IEEE 802.15.4 Frame Control Field (FCF).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FrameControl {
    pub frame_type: FrameType,
    pub security_enabled: bool,
    pub frame_pending: bool,
    pub ack_request: bool,
    pub pan_id_compression: bool,
    pub seq_num_suppression: bool,
    pub ie_present: bool,
    pub dst_addr_mode: AddrMode,
    pub frame_version: FrameVersion,
    pub src_addr_mode: AddrMode,
}

impl FrameControl {
    /// Decode a 16-bit little-endian FCF value.
    #[inline]
    pub fn from_u16(raw: u16) -> Result<Self, FrameError> {
        let frame_type = FrameType::from_u8((raw & 0x0007) as u8)?;
        let security_enabled = (raw & (1 << 3)) != 0;
        let frame_pending = (raw & (1 << 4)) != 0;
        let ack_request = (raw & (1 << 5)) != 0;
        let pan_id_compression = (raw & (1 << 6)) != 0;
        let seq_num_suppression = (raw & (1 << 8)) != 0;
        let ie_present = (raw & (1 << 9)) != 0;
        let dst_addr_mode = AddrMode::from_u8(((raw >> 10) & 0x03) as u8)?;
        let frame_version = FrameVersion::from_u8(((raw >> 12) & 0x03) as u8)?;
        let src_addr_mode = AddrMode::from_u8(((raw >> 14) & 0x03) as u8)?;

        Ok(Self {
            frame_type,
            security_enabled,
            frame_pending,
            ack_request,
            pan_id_compression,
            seq_num_suppression,
            ie_present,
            dst_addr_mode,
            frame_version,
            src_addr_mode,
        })
    }

    /// Encode into a 16-bit FCF value (transmitted little-endian).
    #[inline]
    pub const fn to_u16(&self) -> u16 {
        (self.frame_type as u16)
            | ((self.security_enabled as u16) << 3)
            | ((self.frame_pending as u16) << 4)
            | ((self.ack_request as u16) << 5)
            | ((self.pan_id_compression as u16) << 6)
            | ((self.seq_num_suppression as u16) << 8)
            | ((self.ie_present as u16) << 9)
            | ((self.dst_addr_mode as u16) << 10)
            | ((self.frame_version as u16) << 12)
            | ((self.src_addr_mode as u16) << 14)
    }
}

/// Bit index (`0..64`) into [`DST_PAN_MASK`] / [`SRC_PAN_MASK`] for branchless PAN ID lookup.
#[inline(always)]
const fn pan_id_bit_index(
    is_2015: bool,
    dst: AddrMode,
    src: AddrMode,
    pan_id_compression: bool,
) -> u32 {
    ((is_2015 as u32) << 5)
        | ((dst as u32) << 3)
        | ((src as u32) << 1)
        | (pan_id_compression as u32)
}

const fn build_pan_id_masks() -> (u64, u64) {
    let mut dst_mask = 0u64;
    let mut src_mask = 0u64;
    let modes = [AddrMode::None, AddrMode::Short, AddrMode::Extended];
    let mut d_i = 0;
    while d_i < 3 {
        let dst = modes[d_i];
        let mut s_i = 0;
        while s_i < 3 {
            let src = modes[s_i];
            let mut c_i = 0;
            while c_i < 2 {
                let comp = c_i != 0;
                // Legacy 2003/2006 (is_2015 = false)
                let (d_leg, s_leg) = match (dst, src) {
                    (AddrMode::None, AddrMode::None) => (false, false),
                    (AddrMode::None, _) => (false, true),
                    (_, AddrMode::None) => (true, false),
                    (_, _) => (true, !comp),
                };
                let idx_leg = pan_id_bit_index(false, dst, src, comp);
                if d_leg {
                    dst_mask |= 1u64 << idx_leg;
                }
                if s_leg {
                    src_mask |= 1u64 << idx_leg;
                }

                // IEEE 802.15.4-2015 Table 7-2 (is_2015 = true)
                let (d_15, s_15) = match (dst, src, comp) {
                    (AddrMode::None, AddrMode::None, false) => (false, false),
                    (AddrMode::None, AddrMode::None, true) => (true, false),
                    (AddrMode::Short | AddrMode::Extended, AddrMode::None, false) => (true, false),
                    (AddrMode::Short | AddrMode::Extended, AddrMode::None, true) => (false, false),
                    (AddrMode::None, AddrMode::Short | AddrMode::Extended, false) => (false, true),
                    (AddrMode::None, AddrMode::Short | AddrMode::Extended, true) => (false, false),
                    (AddrMode::Extended, AddrMode::Extended, false) => (true, false),
                    (AddrMode::Extended, AddrMode::Extended, true) => (false, false),
                    (AddrMode::Short, AddrMode::Short, false)
                    | (AddrMode::Short, AddrMode::Extended, false)
                    | (AddrMode::Extended, AddrMode::Short, false) => (true, true),
                    (AddrMode::Short, AddrMode::Short, true)
                    | (AddrMode::Short, AddrMode::Extended, true)
                    | (AddrMode::Extended, AddrMode::Short, true) => (true, false),
                };
                let idx_15 = pan_id_bit_index(true, dst, src, comp);
                if d_15 {
                    dst_mask |= 1u64 << idx_15;
                }
                if s_15 {
                    src_mask |= 1u64 << idx_15;
                }

                c_i += 1;
            }
            s_i += 1;
        }
        d_i += 1;
    }
    (dst_mask, src_mask)
}

const PAN_ID_MASKS: (u64, u64) = build_pan_id_masks();
const DST_PAN_MASK: u64 = PAN_ID_MASKS.0;
const SRC_PAN_MASK: u64 = PAN_ID_MASKS.1;

/// Determine `(dst_pan_present, src_pan_present)` according to IEEE 802.15.4-2015
/// Table 7-2 (for `FrameVersion::Ieee2015`) or legacy 2003/2006 rules.
#[inline(always)]
pub const fn pan_id_presence(fcf: &FrameControl) -> (bool, bool) {
    let idx = pan_id_bit_index(
        matches!(fcf.frame_version, FrameVersion::Ieee2015),
        fcf.dst_addr_mode,
        fcf.src_addr_mode,
        fcf.pan_id_compression,
    );
    (
        ((DST_PAN_MASK >> idx) & 1) != 0,
        ((SRC_PAN_MASK >> idx) & 1) != 0,
    )
}

/// Compute the required `pan_id_compression` bit for a desired address & PAN ID presence.
pub const fn compute_pan_id_compression(
    version: FrameVersion,
    dst: AddrMode,
    src: AddrMode,
    dst_pan_present: bool,
    src_pan_present: bool,
) -> Result<bool, FrameError> {
    match version {
        FrameVersion::Ieee2003 | FrameVersion::Ieee2006 => {
            match (dst, src, dst_pan_present, src_pan_present) {
                (AddrMode::None, AddrMode::None, false, false) => Ok(false),
                (AddrMode::None, AddrMode::Short | AddrMode::Extended, false, true) => Ok(false),
                (AddrMode::Short | AddrMode::Extended, AddrMode::None, true, false) => Ok(false),
                (
                    AddrMode::Short | AddrMode::Extended,
                    AddrMode::Short | AddrMode::Extended,
                    true,
                    true,
                ) => Ok(false),
                (
                    AddrMode::Short | AddrMode::Extended,
                    AddrMode::Short | AddrMode::Extended,
                    true,
                    false,
                ) => Ok(true),
                _ => Err(FrameError::InvalidPanIdCompression),
            }
        }
        FrameVersion::Ieee2015 => match (dst, src, dst_pan_present, src_pan_present) {
            (AddrMode::None, AddrMode::None, false, false) => Ok(false),
            (AddrMode::None, AddrMode::None, true, false) => Ok(true),
            (AddrMode::Short | AddrMode::Extended, AddrMode::None, true, false) => Ok(false),
            (AddrMode::Short | AddrMode::Extended, AddrMode::None, false, false) => Ok(true),
            (AddrMode::None, AddrMode::Short | AddrMode::Extended, false, true) => Ok(false),
            (AddrMode::None, AddrMode::Short | AddrMode::Extended, false, false) => Ok(true),
            (AddrMode::Extended, AddrMode::Extended, true, false) => Ok(false),
            (AddrMode::Extended, AddrMode::Extended, false, false) => Ok(true),
            (AddrMode::Short, AddrMode::Short, true, true)
            | (AddrMode::Short, AddrMode::Extended, true, true)
            | (AddrMode::Extended, AddrMode::Short, true, true) => Ok(false),
            (AddrMode::Short, AddrMode::Short, true, false)
            | (AddrMode::Short, AddrMode::Extended, true, false)
            | (AddrMode::Extended, AddrMode::Short, true, false) => Ok(true),
            _ => Err(FrameError::InvalidPanIdCompression),
        },
    }
}

/// Key Identifier Mode in the Auxiliary Security Header (bits 3..5 of Security Control).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum KeyIdMode {
    Implicit = 0,
    KeyIndex = 1,
    KeySource4Index = 2,
    KeySource8Index = 3,
}

impl KeyIdMode {
    #[inline(always)]
    pub const fn from_u8(v: u8) -> Result<Self, FrameError> {
        match v {
            0 => Ok(Self::Implicit),
            1 => Ok(Self::KeyIndex),
            2 => Ok(Self::KeySource4Index),
            3 => Ok(Self::KeySource8Index),
            _ => Err(FrameError::InvalidSecurityHeader),
        }
    }
}

/// Key Identifier field of the Auxiliary Security Header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyIdentifier {
    Implicit,
    KeyIndex(u8),
    KeySource4Index { key_source: [u8; 4], key_index: u8 },
    KeySource8Index { key_source: [u8; 8], key_index: u8 },
}

impl KeyIdentifier {
    #[inline(always)]
    pub const fn mode(&self) -> KeyIdMode {
        match self {
            Self::Implicit => KeyIdMode::Implicit,
            Self::KeyIndex(_) => KeyIdMode::KeyIndex,
            Self::KeySource4Index { .. } => KeyIdMode::KeySource4Index,
            Self::KeySource8Index { .. } => KeyIdMode::KeySource8Index,
        }
    }

    #[inline(always)]
    pub const fn key_index(&self) -> Option<u8> {
        match self {
            Self::Implicit => None,
            Self::KeyIndex(idx)
            | Self::KeySource4Index { key_index: idx, .. }
            | Self::KeySource8Index { key_index: idx, .. } => Some(*idx),
        }
    }
}

/// IEEE 802.15.4 Auxiliary Security Header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuxSecurityHeader {
    pub sec_level: SecurityLevel,
    pub key_id: KeyIdentifier,
    pub frame_counter: Option<u32>,
    pub asn_in_nonce: bool,
}

impl AuxSecurityHeader {
    /// Parse an Auxiliary Security Header from `bytes` using IEEE 802.15.4-2015 rules,
    /// returning `(header, bytes_consumed)`.
    #[inline]
    pub fn parse(bytes: &[u8]) -> Result<(Self, usize), FrameError> {
        Self::parse_for_version(bytes, FrameVersion::Ieee2015)
    }

    /// Parse an Auxiliary Security Header from `bytes` according to `frame_version`,
    /// returning `(header, bytes_consumed)`.
    ///
    /// Per IEEE 802.15.4-2006 §7.6.2.1, bits 5-6 of Security Control (`fc_suppressed` and
    /// `asn_in_nonce`) are reserved and ignored on [`FrameVersion::Ieee2006`] (always reading
    /// the 4-byte frame counter). [`FrameVersion::Ieee2003`] has no Auxiliary Security Header
    /// and is rejected with [`FrameError::InvalidSecurityHeader`].
    #[inline]
    pub fn parse_for_version(
        bytes: &[u8],
        frame_version: FrameVersion,
    ) -> Result<(Self, usize), FrameError> {
        if frame_version == FrameVersion::Ieee2003 {
            return Err(FrameError::InvalidSecurityHeader);
        }
        let Some((&sc, mut rem)) = bytes.split_first() else {
            return Err(FrameError::TooShort);
        };
        let sec_level =
            SecurityLevel::from_u8(sc & 0x07).ok_or(FrameError::InvalidSecurityHeader)?;
        let key_id_mode = KeyIdMode::from_u8((sc >> 3) & 0x03)?;
        let is_2015 = frame_version == FrameVersion::Ieee2015;
        let fc_suppressed = is_2015 && (sc & (1 << 5)) != 0;
        let asn_in_nonce = is_2015 && (sc & (1 << 6)) != 0;

        let frame_counter = if fc_suppressed {
            None
        } else {
            let Some((fc_bytes, next)) = rem.split_first_chunk::<4>() else {
                return Err(FrameError::TooShort);
            };
            rem = next;
            Some(u32::from_le_bytes(*fc_bytes))
        };

        let key_id = match key_id_mode {
            KeyIdMode::Implicit => KeyIdentifier::Implicit,
            KeyIdMode::KeyIndex => {
                let Some((&idx, next)) = rem.split_first() else {
                    return Err(FrameError::TooShort);
                };
                rem = next;
                KeyIdentifier::KeyIndex(idx)
            }
            KeyIdMode::KeySource4Index => {
                let Some((ks, next)) = rem.split_first_chunk::<4>() else {
                    return Err(FrameError::TooShort);
                };
                let Some((&idx, next)) = next.split_first() else {
                    return Err(FrameError::TooShort);
                };
                rem = next;
                KeyIdentifier::KeySource4Index {
                    key_source: *ks,
                    key_index: idx,
                }
            }
            KeyIdMode::KeySource8Index => {
                let Some((ks, next)) = rem.split_first_chunk::<8>() else {
                    return Err(FrameError::TooShort);
                };
                let Some((&idx, next)) = next.split_first() else {
                    return Err(FrameError::TooShort);
                };
                rem = next;
                KeyIdentifier::KeySource8Index {
                    key_source: *ks,
                    key_index: idx,
                }
            }
        };

        Ok((
            Self {
                sec_level,
                key_id,
                frame_counter,
                asn_in_nonce,
            },
            bytes.len() - rem.len(),
        ))
    }

    /// Encoded byte length of this Auxiliary Security Header.
    #[inline]
    const fn encoded_len(&self) -> usize {
        let key_len = match self.key_id {
            KeyIdentifier::Implicit => 0,
            KeyIdentifier::KeyIndex(_) => 1,
            KeyIdentifier::KeySource4Index { .. } => 5,
            KeyIdentifier::KeySource8Index { .. } => 9,
        };
        1 + if self.frame_counter.is_some() { 4 } else { 0 } + key_len
    }

    /// Encode this Auxiliary Security Header into `out`, returning bytes written.
    #[inline]
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, FrameError> {
        let fc_suppressed = self.frame_counter.is_none();
        let sc: u8 = (self.sec_level as u8)
            | ((self.key_id.mode() as u8) << 3)
            | ((fc_suppressed as u8) << 5)
            | ((self.asn_in_nonce as u8) << 6);

        let total = self.encoded_len();
        if out.len() < total {
            return Err(FrameError::BufferTooSmall);
        }

        let mut pos = 0;
        out[pos] = sc;
        pos += 1;
        if let Some(fc) = self.frame_counter {
            out[pos..pos + 4].copy_from_slice(&fc.to_le_bytes());
            pos += 4;
        }
        match self.key_id {
            KeyIdentifier::Implicit => {}
            KeyIdentifier::KeyIndex(idx) => {
                out[pos] = idx;
                pos += 1;
            }
            KeyIdentifier::KeySource4Index {
                key_source,
                key_index,
            } => {
                out[pos..pos + 4].copy_from_slice(&key_source);
                out[pos + 4] = key_index;
                pos += 5;
            }
            KeyIdentifier::KeySource8Index {
                key_source,
                key_index,
            } => {
                out[pos..pos + 8].copy_from_slice(&key_source);
                out[pos + 8] = key_index;
                pos += 9;
            }
        }
        Ok(pos)
    }
}

/// Thread CSL Header Information Element (`element_id = 0x1A`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CslIe {
    pub csl_phase: u16,
    pub csl_period: u16,
}

/// Parsed Header Information Element.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeaderIe<'a> {
    Csl(CslIe),
    HeaderTermination1,
    HeaderTermination2,
    Unknown { element_id: u8, data: &'a [u8] },
}

/// Encode a single Header IE into `out`, returning bytes written.
#[inline]
pub fn encode_header_ie(ie: HeaderIe<'_>, out: &mut [u8]) -> Result<usize, FrameError> {
    match ie {
        HeaderIe::Csl(csl) => {
            if out.len() < 6 {
                return Err(FrameError::BufferTooSmall);
            }
            let desc: u16 = 4 | ((IE_ID_CSL as u16) << 7);
            out[0..2].copy_from_slice(&desc.to_le_bytes());
            out[2..4].copy_from_slice(&csl.csl_phase.to_le_bytes());
            out[4..6].copy_from_slice(&csl.csl_period.to_le_bytes());
            Ok(6)
        }
        HeaderIe::HeaderTermination1 => {
            if out.len() < 2 {
                return Err(FrameError::BufferTooSmall);
            }
            let desc: u16 = (IE_ID_HEADER_TERM_1 as u16) << 7;
            out[0..2].copy_from_slice(&desc.to_le_bytes());
            Ok(2)
        }
        HeaderIe::HeaderTermination2 => {
            if out.len() < 2 {
                return Err(FrameError::BufferTooSmall);
            }
            let desc: u16 = (IE_ID_HEADER_TERM_2 as u16) << 7;
            out[0..2].copy_from_slice(&desc.to_le_bytes());
            Ok(2)
        }
        HeaderIe::Unknown { element_id, data } => {
            if data.len() > 127 {
                return Err(FrameError::InvalidIe);
            }
            let total = 2 + data.len();
            if out.len() < total {
                return Err(FrameError::BufferTooSmall);
            }
            let desc: u16 = (data.len() as u16) | ((element_id as u16) << 7);
            out[0..2].copy_from_slice(&desc.to_le_bytes());
            out[2..total].copy_from_slice(data);
            Ok(total)
        }
    }
}

/// Fast mid-frame MAC header prefix parsed by [`parse_header_prefix`] during `BCMATCH`.
///
/// Does not require the payload, security header, or FCS to have arrived yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeaderPrefix {
    pub fcf: FrameControl,
    pub seq_num: Option<u8>,
    pub dst_pan_id: Option<u16>,
    pub dst_addr: Addr,
    pub src_pan_id: Option<u16>,
    pub src_addr: Addr,
    /// Byte offset immediately after the addressing fields.
    pub header_len: usize,
}

/// Fast mid-frame MAC header parser for radio `BCMATCH` inspection.
///
/// Extracts FCF, sequence number, PAN IDs, and destination/source addresses
/// without requiring the payload or FCS to be present.
#[inline]
pub fn parse_header_prefix(bytes: &[u8]) -> Result<HeaderPrefix, FrameError> {
    if bytes.len() > MAX_PSDU_LEN {
        return Err(FrameError::TooLong);
    }
    let Some((fcf_bytes, mut rem)) = bytes.split_first_chunk::<2>() else {
        return Err(FrameError::TooShort);
    };
    let fcf = FrameControl::from_u16(u16::from_le_bytes(*fcf_bytes))?;

    let seq_suppressed = fcf.frame_version == FrameVersion::Ieee2015 && fcf.seq_num_suppression;
    let seq_num = if seq_suppressed {
        None
    } else {
        let Some((&s, next)) = rem.split_first() else {
            return Err(FrameError::TooShort);
        };
        rem = next;
        Some(s)
    };

    let (dst_pan_present, src_pan_present) = pan_id_presence(&fcf);

    let dst_pan_id = if dst_pan_present {
        let Some((pan_bytes, next)) = rem.split_first_chunk::<2>() else {
            return Err(FrameError::TooShort);
        };
        rem = next;
        Some(u16::from_le_bytes(*pan_bytes))
    } else {
        None
    };

    let dst_addr = match fcf.dst_addr_mode {
        AddrMode::None => Addr::None,
        AddrMode::Short => {
            let Some((addr_bytes, next)) = rem.split_first_chunk::<2>() else {
                return Err(FrameError::TooShort);
            };
            rem = next;
            Addr::Short(u16::from_le_bytes(*addr_bytes))
        }
        AddrMode::Extended => {
            let Some((addr_bytes, next)) = rem.split_first_chunk::<8>() else {
                return Err(FrameError::TooShort);
            };
            rem = next;
            Addr::Extended(u64::from_le_bytes(*addr_bytes))
        }
    };

    let src_pan_id = if src_pan_present {
        let Some((pan_bytes, next)) = rem.split_first_chunk::<2>() else {
            return Err(FrameError::TooShort);
        };
        rem = next;
        Some(u16::from_le_bytes(*pan_bytes))
    } else {
        None
    };

    let src_addr = match fcf.src_addr_mode {
        AddrMode::None => Addr::None,
        AddrMode::Short => {
            let Some((addr_bytes, next)) = rem.split_first_chunk::<2>() else {
                return Err(FrameError::TooShort);
            };
            rem = next;
            Addr::Short(u16::from_le_bytes(*addr_bytes))
        }
        AddrMode::Extended => {
            let Some((addr_bytes, next)) = rem.split_first_chunk::<8>() else {
                return Err(FrameError::TooShort);
            };
            rem = next;
            Addr::Extended(u64::from_le_bytes(*addr_bytes))
        }
    };

    Ok(HeaderPrefix {
        fcf,
        seq_num,
        dst_pan_id,
        dst_addr,
        src_pan_id,
        src_addr,
        header_len: bytes.len() - rem.len(),
    })
}

/// Fully parsed IEEE 802.15.4 MAC frame (with verified FCS).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParsedFrame<'a> {
    pub prefix: HeaderPrefix,
    pub aux_security: Option<AuxSecurityHeader>,
    pub csl_ie: Option<CslIe>,
    pub has_payload_ies: bool,
    /// Total length of the MHR (including Aux Security Header and Header IEs).
    /// Useful as the CCM* AAD slice `&frame[..mhr_len]`.
    pub mhr_len: usize,
    /// MAC payload (excluding MHR, MIC, and FCS).
    pub payload: &'a [u8],
    /// Trailing MIC slice (empty if unsecured or `mic_len == 0`).
    pub mic: &'a [u8],
    /// Verified 16-bit FCS.
    pub fcs: u16,
}

/// Parse a complete IEEE 802.15.4 MAC frame (including trailing 2-byte FCS).
pub fn parse_frame(bytes: &[u8]) -> Result<ParsedFrame<'_>, FrameError> {
    if bytes.len() < 4 {
        return Err(FrameError::TooShort);
    }
    if bytes.len() > MAX_PSDU_LEN {
        return Err(FrameError::TooLong);
    }
    if !verify_ieee802154_fcs(bytes) {
        return Err(FrameError::InvalidFcs);
    }
    parse_frame_without_fcs_check(bytes)
}

/// Parse a complete IEEE 802.15.4 MAC frame (including a 2-byte trailing FCS slot)
/// **without** verifying the trailing FCS bytes.
///
/// Useful on the TX security hot path where the host supplies placeholder FCS bytes
/// that will be overwritten after CCM* encryption and final FCS computation.
pub fn parse_frame_without_fcs_check(bytes: &[u8]) -> Result<ParsedFrame<'_>, FrameError> {
    if bytes.len() < 4 {
        return Err(FrameError::TooShort);
    }
    if bytes.len() > MAX_PSDU_LEN {
        return Err(FrameError::TooLong);
    }
    let body_end = bytes.len() - 2;
    let fcs = u16::from_le_bytes([bytes[body_end], bytes[body_end + 1]]);
    let body = &bytes[..body_end];

    let prefix = parse_header_prefix(body)?;
    let mut pos = prefix.header_len;

    let aux_security = if prefix.fcf.security_enabled {
        if prefix.fcf.frame_version == FrameVersion::Ieee2003 {
            return Err(FrameError::InvalidSecurityHeader);
        }
        let (aux, consumed) =
            AuxSecurityHeader::parse_for_version(&body[pos..], prefix.fcf.frame_version)?;
        pos += consumed;
        Some(aux)
    } else {
        None
    };

    let mic_len = aux_security.map_or(0, |a| a.sec_level.mic_len());
    if body.len() < pos + mic_len {
        return Err(FrameError::TooShort);
    }
    let payload_end = body.len() - mic_len;
    let mic = &body[payload_end..];

    let mut csl_ie = None;
    let mut has_payload_ies = false;

    if prefix.fcf.frame_version == FrameVersion::Ieee2015 && prefix.fcf.ie_present {
        while pos < payload_end {
            if pos + 2 > payload_end {
                return Err(FrameError::InvalidIe);
            }
            let desc = u16::from_le_bytes([body[pos], body[pos + 1]]);
            let ie_type = (desc >> 15) & 1;
            if ie_type != 0 {
                return Err(FrameError::InvalidIe);
            }
            let len = (desc & 0x007F) as usize;
            let elem_id = ((desc >> 7) & 0x00FF) as u8;
            pos += 2;
            if pos + len > payload_end {
                return Err(FrameError::InvalidIe);
            }
            let ie_data = &body[pos..pos + len];
            pos += len;

            match elem_id {
                IE_ID_CSL => {
                    if len < 4 {
                        return Err(FrameError::InvalidIe);
                    }
                    csl_ie = Some(CslIe {
                        csl_phase: u16::from_le_bytes([ie_data[0], ie_data[1]]),
                        csl_period: u16::from_le_bytes([ie_data[2], ie_data[3]]),
                    });
                }
                IE_ID_HEADER_TERM_1 => {
                    if len != 0 {
                        return Err(FrameError::InvalidIe);
                    }
                    has_payload_ies = true;
                    break;
                }
                IE_ID_HEADER_TERM_2 => {
                    if len != 0 {
                        return Err(FrameError::InvalidIe);
                    }
                    break;
                }
                _ => {}
            }
        }
    }

    let mhr_len = pos;
    let payload = &body[mhr_len..payload_end];

    Ok(ParsedFrame {
        prefix,
        aux_security,
        csl_ie,
        has_payload_ies,
        mhr_len,
        payload,
        mic,
        fcs,
    })
}

/// Parameters for building an arbitrary IEEE 802.15.4 MAC frame.
#[derive(Clone, Debug)]
pub struct FrameBuilder<'a> {
    pub fcf: FrameControl,
    pub seq_num: Option<u8>,
    pub dst_pan_id: Option<u16>,
    pub dst_addr: Addr,
    pub src_pan_id: Option<u16>,
    pub src_addr: Addr,
    pub aux_security: Option<AuxSecurityHeader>,
    pub header_ies: &'a [HeaderIe<'a>],
    pub payload: &'a [u8],
}

/// Build an IEEE 802.15.4 MAC frame into `out`, appending the 2-byte FCS.
///
/// Returns the total frame length in bytes (including FCS).
pub fn build_frame(frame: &FrameBuilder<'_>, out: &mut [u8]) -> Result<usize, FrameError> {
    if frame.dst_addr.mode() != frame.fcf.dst_addr_mode
        || frame.src_addr.mode() != frame.fcf.src_addr_mode
    {
        return Err(FrameError::InvalidAddrMode);
    }
    if frame.fcf.ie_present && frame.fcf.frame_version != FrameVersion::Ieee2015 {
        return Err(FrameError::InvalidIe);
    }
    if frame.fcf.seq_num_suppression && frame.fcf.frame_version != FrameVersion::Ieee2015 {
        return Err(FrameError::InvalidFrameVersion);
    }

    let seq_suppressed = frame.fcf.seq_num_suppression;
    let seq = if !seq_suppressed {
        Some(frame.seq_num.ok_or(FrameError::TooShort)?)
    } else {
        None
    };

    let (dst_pan_present, src_pan_present) = pan_id_presence(&frame.fcf);
    let dst_pan = if dst_pan_present {
        Some(
            frame
                .dst_pan_id
                .ok_or(FrameError::InvalidPanIdCompression)?,
        )
    } else {
        None
    };
    let src_pan = if src_pan_present {
        Some(
            frame
                .src_pan_id
                .ok_or(FrameError::InvalidPanIdCompression)?,
        )
    } else {
        None
    };

    let aux = if frame.fcf.security_enabled {
        if frame.fcf.frame_version == FrameVersion::Ieee2003 {
            return Err(FrameError::InvalidSecurityHeader);
        }
        let aux = frame
            .aux_security
            .as_ref()
            .ok_or(FrameError::InvalidSecurityHeader)?;
        if frame.fcf.frame_version == FrameVersion::Ieee2006
            && (aux.frame_counter.is_none() || aux.asn_in_nonce)
        {
            return Err(FrameError::InvalidSecurityHeader);
        }
        Some(aux)
    } else {
        None
    };

    let dst_addr_len = match frame.dst_addr {
        Addr::None => 0,
        Addr::Short(_) => 2,
        Addr::Extended(_) => 8,
    };
    let src_addr_len = match frame.src_addr {
        Addr::None => 0,
        Addr::Short(_) => 2,
        Addr::Extended(_) => 8,
    };
    let header_len: usize = 2
        + usize::from(seq.is_some())
        + if dst_pan.is_some() { 2 } else { 0 }
        + dst_addr_len
        + if src_pan.is_some() { 2 } else { 0 }
        + src_addr_len
        + aux.map_or(0, AuxSecurityHeader::encoded_len);

    let mut ie_total_len: usize = 0;
    if frame.fcf.ie_present {
        for &ie in frame.header_ies {
            let ie_len = match ie {
                HeaderIe::Csl(_) => 6,
                HeaderIe::HeaderTermination1 | HeaderIe::HeaderTermination2 => 2,
                HeaderIe::Unknown { data, .. } => {
                    if data.len() > 127 {
                        return Err(FrameError::InvalidIe);
                    }
                    2 + data.len()
                }
            };
            ie_total_len = ie_total_len
                .checked_add(ie_len)
                .ok_or(FrameError::TooLong)?;
        }
    }

    let total = header_len
        .checked_add(ie_total_len)
        .and_then(|n| n.checked_add(frame.payload.len()))
        .and_then(|n| n.checked_add(2))
        .ok_or(FrameError::TooLong)?;
    if total > MAX_PSDU_LEN {
        return Err(FrameError::TooLong);
    }
    if out.len() < total {
        return Err(FrameError::BufferTooSmall);
    }
    let out = &mut out[..total];

    let mut pos = 0;
    out[pos..pos + 2].copy_from_slice(&frame.fcf.to_u16().to_le_bytes());
    pos += 2;

    if let Some(seq) = seq {
        out[pos] = seq;
        pos += 1;
    }

    if let Some(pan) = dst_pan {
        out[pos..pos + 2].copy_from_slice(&pan.to_le_bytes());
        pos += 2;
    }

    match frame.dst_addr {
        Addr::None => {}
        Addr::Short(a) => {
            out[pos..pos + 2].copy_from_slice(&a.to_le_bytes());
            pos += 2;
        }
        Addr::Extended(a) => {
            out[pos..pos + 8].copy_from_slice(&a.to_le_bytes());
            pos += 8;
        }
    }

    if let Some(pan) = src_pan {
        out[pos..pos + 2].copy_from_slice(&pan.to_le_bytes());
        pos += 2;
    }

    match frame.src_addr {
        Addr::None => {}
        Addr::Short(a) => {
            out[pos..pos + 2].copy_from_slice(&a.to_le_bytes());
            pos += 2;
        }
        Addr::Extended(a) => {
            out[pos..pos + 8].copy_from_slice(&a.to_le_bytes());
            pos += 8;
        }
    }

    if let Some(aux) = aux {
        pos += aux.encode(&mut out[pos..])?;
    }

    if frame.fcf.ie_present {
        for &ie in frame.header_ies {
            pos += encode_header_ie(ie, &mut out[pos..])?;
        }
    }
    out[pos..pos + frame.payload.len()].copy_from_slice(frame.payload);
    pos += frame.payload.len();

    let fcs = ieee802154_fcs(&out[..pos]);
    out[pos..pos + 2].copy_from_slice(&fcs.to_le_bytes());
    pos += 2;

    Ok(pos)
}

/// Build a 5-byte IEEE 802.15.4 Immediate Acknowledgment (Imm-Ack) frame with FCS.
#[inline]
pub fn build_imm_ack(seq: u8, frame_pending: bool) -> [u8; 5] {
    const CRC_IMM_ACK_NO_FP: u16 = crate::crc::crc16_ccitt_update(
        crate::crc::crc16_ccitt_update(0x0000, FrameType::Ack as u8),
        0x00,
    );
    const CRC_IMM_ACK_FP: u16 = crate::crc::crc16_ccitt_update(
        crate::crc::crc16_ccitt_update(0x0000, (FrameType::Ack as u8) | (1 << 4)),
        0x00,
    );
    let (fcf0, prefix_crc) = if frame_pending {
        ((FrameType::Ack as u8) | (1 << 4), CRC_IMM_ACK_FP)
    } else {
        (FrameType::Ack as u8, CRC_IMM_ACK_NO_FP)
    };
    let crc = crate::crc::crc16_ccitt_update(prefix_crc, seq);
    let fcs = crc.to_le_bytes();
    [fcf0, 0x00, seq, fcs[0], fcs[1]]
}

/// Build a 5-byte IEEE 802.15.4 Immediate Acknowledgment (Imm-Ack) frame with
/// zeroed 2-byte FCS placeholder, skipping software CRC when hardware FCS insertion is active.
#[inline]
pub fn build_imm_ack_no_fcs(seq: u8, frame_pending: bool) -> [u8; 5] {
    let fcf0: u8 = (FrameType::Ack as u8) | ((frame_pending as u8) << 4);
    [fcf0, 0x00, seq, 0x00, 0x00]
}

/// Optional security parameters for an IEEE 802.15.4-2015 Enhanced Acknowledgment.
#[derive(Clone)]
pub struct EnhAckSecurity {
    pub key: [u8; 16],
    pub source_ext_addr: u64,
    pub aux_security: AuxSecurityHeader,
}

impl PartialEq for EnhAckSecurity {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.key.ct_eq(&other.key))
            && self.source_ext_addr == other.source_ext_addr
            && self.aux_security == other.aux_security
    }
}

impl Eq for EnhAckSecurity {}

impl Drop for EnhAckSecurity {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

impl core::fmt::Debug for EnhAckSecurity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("EnhAckSecurity")
            .field("key", &"[REDACTED]")
            .field("source_ext_addr", &self.source_ext_addr)
            .field("aux_security", &self.aux_security)
            .finish()
    }
}

/// Security metadata for an IEEE 802.15.4-2015 Enhanced Acknowledgment using a
/// pre-cached [`crate::aes_ccm::Aes128BlockCipher`] without copying or zeroizing the 16-byte key on
/// the 192 us SIFS ISR stack.
#[derive(Clone, Copy, Debug)]
pub struct EnhAckCachedSecurity<'a, C> {
    pub cipher: &'a C,
    pub source_ext_addr: u64,
    pub aux_security: AuxSecurityHeader,
}

/// Parameters for building an IEEE 802.15.4-2015 Enhanced Acknowledgment (Enh-Ack)
/// with a pre-cached cipher reference (zero 16-byte key copy or drop-zeroize).
#[derive(Clone, Copy, Debug)]
pub struct CachedEnhAckParams<'a, C, S = Option<u8>> {
    pub seq_num: S,
    pub frame_pending: bool,
    pub dst_pan_id: Option<u16>,
    pub dst_addr: Addr,
    pub csl_ie: Option<CslIe>,
    pub security: Option<EnhAckCachedSecurity<'a, C>>,
    pub payload: &'a [u8],
}

/// Parameters for building an IEEE 802.15.4-2015 Enhanced Acknowledgment (Enh-Ack).
///
/// `seq_num` defaults to `Option<u8>` (`None` sets `fcf.seq_num_suppression = true` and omits
/// the sequence number byte per IEEE 802.15.4-2015); callers may also pass a bare `u8` directly.
#[derive(Clone, Debug)]
pub struct EnhAckParams<'a, S = Option<u8>> {
    pub seq_num: S,
    pub frame_pending: bool,
    pub dst_pan_id: Option<u16>,
    pub dst_addr: Addr,
    pub csl_ie: Option<CslIe>,
    pub security: Option<EnhAckSecurity>,
    pub payload: &'a [u8],
}

/// Build an IEEE 802.15.4-2015 Enhanced Acknowledgment (Enh-Ack) frame into `out`.
///
/// Supports optional Thread CSL IE (`0x1A`) and AES-128-CCM* authentication/encryption,
/// appending the MIC (if secured) and trailing 2-byte IEEE 802.15.4 FCS.
#[inline]
pub fn build_enh_ack<S: Copy + Into<Option<u8>>>(
    params: &EnhAckParams<'_, S>,
    out: &mut [u8],
) -> Result<usize, FrameError> {
    build_enh_ack_with_cipher(params, None, out)
}

/// Build an IEEE 802.15.4-2015 Enhanced Acknowledgment (Enh-Ack) frame into `out`,
/// optionally reusing a pre-expanded [`Aes128`] cipher.
///
/// When `aes` is `Some` and `params.security` is `Some`, uses `aes` directly without
/// re-expanding `sec.key`. When `aes` is `None`, expands `sec.key` on demand.
#[inline]
pub fn build_enh_ack_with_cipher<S: Copy + Into<Option<u8>>>(
    params: &EnhAckParams<'_, S>,
    aes: Option<&Aes128>,
    out: &mut [u8],
) -> Result<usize, FrameError> {
    build_enh_ack_with_backend(params, aes, out)
}

/// Cold-outlined fallback that expands `key` on demand so the ~192-byte expanded
/// key schedule is not allocated on the ISR stack when a pre-expanded cipher is provided.
#[cold]
#[inline(never)]
fn ccm_star_encrypt_from_key_cold<C: KeyedAes128Cipher>(
    key: &[u8; 16],
    nonce: &[u8; 13],
    aad: &[u8],
    payload: &mut [u8],
    sec_level: SecurityLevel,
    mic_out: &mut [u8],
) -> Result<usize, CcmError> {
    let tmp_cipher = C::from_key(key);
    ccm_star_encrypt_with_backend(&tmp_cipher, nonce, aad, payload, sec_level, mic_out)
}

/// Build an IEEE 802.15.4-2015 Enhanced Acknowledgment (Enh-Ack) frame into `out`,
/// optionally using any generic [`KeyedAes128Cipher`] backend (e.g. hardware AES accelerator).
///
/// When `aes` is `Some` and `params.security` is `Some`, uses `aes` directly without
/// re-expanding `sec.key`. When `aes` is `None`, expands `sec.key` on demand using `C::from_key`.
#[inline]
pub fn build_enh_ack_with_backend<S: Copy + Into<Option<u8>>, C: KeyedAes128Cipher>(
    params: &EnhAckParams<'_, S>,
    aes: Option<&C>,
    out: &mut [u8],
) -> Result<usize, FrameError> {
    build_enh_ack_with_backend_opt_fcs(params, aes, false, out)
}

/// Build an IEEE 802.15.4-2015 Enhanced Acknowledgment (Enh-Ack) frame into `out`
/// using a pre-cached [`KeyedAes128Cipher`] reference, avoiding the 16-byte key copy
/// and double-zeroization of [`EnhAckSecurity`] on the 192 us SIFS ISR stack.
pub fn build_enh_ack_with_cached_cipher_opt_fcs<
    S: Copy + Into<Option<u8>>,
    C: KeyedAes128Cipher,
>(
    params: &CachedEnhAckParams<'_, C, S>,
    skip_fcs: bool,
    out: &mut [u8],
) -> Result<usize, FrameError> {
    let sec_info = params
        .security
        .as_ref()
        .map(|s| (s.source_ext_addr, &s.aux_security, None::<&[u8; 16]>));
    let aes = params.security.as_ref().map(|s| s.cipher);
    build_enh_ack_core::<S, C>(
        params.seq_num,
        params.frame_pending,
        params.dst_pan_id,
        params.dst_addr,
        params.csl_ie,
        sec_info,
        aes,
        params.payload,
        skip_fcs,
        out,
    )
}

/// Build an IEEE 802.15.4-2015 Enhanced Acknowledgment (Enh-Ack) frame into `out`,
/// optionally using any generic [`KeyedAes128Cipher`] backend and optionally skipping
/// software FCS computation (`skip_fcs = true` writes `[0x00, 0x00]` for hardware FCS).
pub fn build_enh_ack_with_backend_opt_fcs<S: Copy + Into<Option<u8>>, C: KeyedAes128Cipher>(
    params: &EnhAckParams<'_, S>,
    aes: Option<&C>,
    skip_fcs: bool,
    out: &mut [u8],
) -> Result<usize, FrameError> {
    let sec_info = params
        .security
        .as_ref()
        .map(|s| (s.source_ext_addr, &s.aux_security, Some(&s.key)));
    build_enh_ack_core::<S, C>(
        params.seq_num,
        params.frame_pending,
        params.dst_pan_id,
        params.dst_addr,
        params.csl_ie,
        sec_info,
        aes,
        params.payload,
        skip_fcs,
        out,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_enh_ack_core<S: Copy + Into<Option<u8>>, C: KeyedAes128Cipher>(
    seq_num_in: S,
    frame_pending: bool,
    dst_pan_id: Option<u16>,
    dst_addr: Addr,
    csl_ie: Option<CslIe>,
    security: Option<(u64, &AuxSecurityHeader, Option<&[u8; 16]>)>,
    aes: Option<&C>,
    payload: &[u8],
    skip_fcs: bool,
    out: &mut [u8],
) -> Result<usize, FrameError> {
    let seq_num: Option<u8> = seq_num_in.into();
    let seq_num_suppression = seq_num.is_none();

    let sec_fc = if let Some((_, aux, _)) = security {
        if aux.asn_in_nonce {
            return Err(FrameError::InvalidSecurityHeader);
        }
        Some(aux.frame_counter.ok_or(FrameError::InvalidSecurityHeader)?)
    } else {
        None
    };

    let pan_id_compression = compute_pan_id_compression(
        FrameVersion::Ieee2015,
        dst_addr.mode(),
        AddrMode::None,
        dst_pan_id.is_some(),
        false,
    )?;

    let ie_present = csl_ie.is_some();
    let fcf = FrameControl {
        frame_type: FrameType::Ack,
        security_enabled: security.is_some(),
        frame_pending,
        ack_request: false,
        pan_id_compression,
        seq_num_suppression,
        ie_present,
        dst_addr_mode: dst_addr.mode(),
        frame_version: FrameVersion::Ieee2015,
        src_addr_mode: AddrMode::None,
    };

    let seq_len = if seq_num_suppression { 0 } else { 1 };
    let dst_pan_len = if dst_pan_id.is_some() { 2 } else { 0 };
    let dst_addr_len = match dst_addr {
        Addr::None => 0,
        Addr::Short(_) => 2,
        Addr::Extended(_) => 8,
    };
    let aux_len = if let Some((_, aux, _)) = security {
        let key_len = match aux.key_id {
            KeyIdentifier::Implicit => 0,
            KeyIdentifier::KeyIndex(_) => 1,
            KeyIdentifier::KeySource4Index { .. } => 5,
            KeyIdentifier::KeySource8Index { .. } => 9,
        };
        1 + 4 + key_len
    } else {
        0
    };
    let ie_len = if csl_ie.is_some() {
        6 + if !payload.is_empty() { 2 } else { 0 }
    } else {
        0
    };
    let mhr_len: usize = 2 + seq_len + dst_pan_len + dst_addr_len + aux_len + ie_len;
    let mic_len = security.map_or(0, |(_, aux, _)| aux.sec_level.mic_len());
    let total_len = mhr_len
        .checked_add(payload.len())
        .and_then(|n| n.checked_add(mic_len + 2))
        .ok_or(FrameError::TooLong)?;
    if total_len > MAX_PSDU_LEN {
        return Err(FrameError::TooLong);
    }

    if out.len() < total_len {
        return Err(FrameError::BufferTooSmall);
    }
    let out = &mut out[..total_len];

    // Build MHR (FCF + optional Seq + optional DstPAN + DstAddr + AuxSec + Header IEs)
    let mut pos = 0;
    out[0..2].copy_from_slice(&fcf.to_u16().to_le_bytes());
    pos += 2;
    if let Some(seq) = seq_num {
        out[pos] = seq;
        pos += 1;
    }

    if let Some(pan) = dst_pan_id {
        out[pos..pos + 2].copy_from_slice(&pan.to_le_bytes());
        pos += 2;
    }

    match dst_addr {
        Addr::None => {}
        Addr::Short(a) => {
            out[pos..pos + 2].copy_from_slice(&a.to_le_bytes());
            pos += 2;
        }
        Addr::Extended(a) => {
            out[pos..pos + 8].copy_from_slice(&a.to_le_bytes());
            pos += 8;
        }
    }

    if let Some((_, aux, _)) = security {
        pos += aux.encode(&mut out[pos..])?;
    }

    if let Some(csl) = csl_ie {
        pos += encode_header_ie(HeaderIe::Csl(csl), &mut out[pos..])?;
        if !payload.is_empty() {
            pos += encode_header_ie(HeaderIe::HeaderTermination2, &mut out[pos..])?;
        }
    }

    if !payload.is_empty() {
        out[pos..pos + payload.len()].copy_from_slice(payload);
        pos += payload.len();
    }

    if let (Some((source_ext_addr, aux, key_opt)), Some(fc)) = (security, sec_fc) {
        let nonce = build_nonce(source_ext_addr, fc, aux.sec_level);
        let (aad_slice, rest) = out.split_at_mut(mhr_len);
        let (payload_slice, after_payload) = rest.split_at_mut(payload.len());
        let written_mic = if let Some(cipher) = aes {
            ccm_star_encrypt_with_backend(
                cipher,
                &nonce,
                aad_slice,
                payload_slice,
                aux.sec_level,
                &mut after_payload[..mic_len],
            )?
        } else if let Some(key) = key_opt {
            ccm_star_encrypt_from_key_cold::<C>(
                key,
                &nonce,
                aad_slice,
                payload_slice,
                aux.sec_level,
                &mut after_payload[..mic_len],
            )?
        } else {
            return Err(FrameError::InvalidSecurityHeader);
        };
        pos += written_mic;
    }

    if skip_fcs {
        out[pos] = 0;
        out[pos + 1] = 0;
    } else {
        let fcs = ieee802154_fcs(&out[..pos]);
        out[pos..pos + 2].copy_from_slice(&fcs.to_le_bytes());
    }
    pos += 2;

    Ok(pos)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::aes_ccm::ccm_star_decrypt;

    #[test]
    fn imm_ack_build_and_parse() {
        let ack = build_imm_ack(0x42, true);
        let parsed = parse_frame(&ack).unwrap();
        assert_eq!(parsed.prefix.fcf.frame_type, FrameType::Ack);
        assert!(parsed.prefix.fcf.frame_pending);
        assert!(!parsed.prefix.fcf.ack_request);
        assert_eq!(parsed.prefix.seq_num, Some(0x42));
        assert_eq!(parsed.prefix.dst_addr, Addr::None);
        assert_eq!(parsed.prefix.src_addr, Addr::None);
        assert!(parsed.payload.is_empty());
    }

    #[test]
    fn pan_id_compression_2015_table_roundtrip() {
        let modes = [AddrMode::None, AddrMode::Short, AddrMode::Extended];
        for &dst in &modes {
            for &src in &modes {
                for comp in [false, true] {
                    let fcf = FrameControl {
                        frame_type: FrameType::Data,
                        security_enabled: false,
                        frame_pending: false,
                        ack_request: false,
                        pan_id_compression: comp,
                        seq_num_suppression: false,
                        ie_present: false,
                        dst_addr_mode: dst,
                        frame_version: FrameVersion::Ieee2015,
                        src_addr_mode: src,
                    };
                    let (dst_pan, src_pan) = pan_id_presence(&fcf);
                    let recomputed = compute_pan_id_compression(
                        FrameVersion::Ieee2015,
                        dst,
                        src,
                        dst_pan,
                        src_pan,
                    )
                    .unwrap();
                    assert_eq!(recomputed, comp);
                }
            }
        }
    }

    #[test]
    fn bcmatch_prefix_parsing_without_payload_or_fcs() {
        // Build a full Zigbee 2006 Data frame, then slice off payload+FCS to simulate BCMATCH
        let fcf = FrameControl {
            frame_type: FrameType::Data,
            security_enabled: false,
            frame_pending: false,
            ack_request: true,
            pan_id_compression: true,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2006,
            src_addr_mode: AddrMode::Short,
        };
        let fb = FrameBuilder {
            fcf,
            seq_num: Some(0x7A),
            dst_pan_id: Some(0x1234),
            dst_addr: Addr::Short(0x0000),
            src_pan_id: None,
            src_addr: Addr::Short(0xABCD),
            aux_security: None,
            header_ies: &[],
            payload: b"hello-zigbee-nwk",
        };
        let mut buf = [0u8; 64];
        let len = build_frame(&fb, &mut buf).unwrap();

        // Only first 9 bytes (FCF=2, Seq=1, DstPAN=2, DstAddr=2, SrcAddr=2) have arrived
        let prefix = parse_header_prefix(&buf[..9]).unwrap();
        assert_eq!(prefix.header_len, 9);
        assert_eq!(prefix.fcf.frame_type, FrameType::Data);
        assert!(prefix.fcf.ack_request);
        assert_eq!(prefix.seq_num, Some(0x7A));
        assert_eq!(prefix.dst_pan_id, Some(0x1234));
        assert_eq!(prefix.dst_addr, Addr::Short(0x0000));
        assert_eq!(prefix.src_pan_id, None);
        assert_eq!(prefix.src_addr, Addr::Short(0xABCD));

        // Full frame parses cleanly
        let parsed = parse_frame(&buf[..len]).unwrap();
        assert_eq!(parsed.payload, b"hello-zigbee-nwk");
    }

    #[test]
    fn enh_ack_2015_with_csl_ie_and_ccm_star_security() {
        let key = [
            0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
            0xff, 0x00,
        ];
        let src_ext: u64 = 0xdead_beef_cafe_babe;
        let aux = AuxSecurityHeader {
            sec_level: SecurityLevel::EncMic32,
            key_id: KeyIdentifier::KeyIndex(1),
            frame_counter: Some(0x0000_0042),
            asn_in_nonce: false,
        };
        let csl = CslIe {
            csl_phase: 0x0123,
            csl_period: 0x0C80,
        };

        let params = EnhAckParams {
            seq_num: 0x99,
            frame_pending: true,
            dst_pan_id: Some(0xB18F),
            dst_addr: Addr::Short(0x1400),
            csl_ie: Some(csl),
            security: Some(EnhAckSecurity {
                key,
                source_ext_addr: src_ext,
                aux_security: aux,
            }),
            payload: &[],
        };

        let mut buf = [0u8; 64];
        let len = build_enh_ack(&params, &mut buf).unwrap();

        // Pre-expanded cipher path must produce byte-for-byte identical output.
        let aes = Aes128::new(&key);
        let mut buf_cached = [0u8; 64];
        let len_cached = build_enh_ack_with_cipher(&params, Some(&aes), &mut buf_cached).unwrap();
        assert_eq!(len_cached, len);
        assert_eq!(&buf_cached[..len_cached], &buf[..len]);

        let parsed = parse_frame(&buf[..len]).unwrap();
        assert_eq!(parsed.prefix.fcf.frame_type, FrameType::Ack);
        assert_eq!(parsed.prefix.fcf.frame_version, FrameVersion::Ieee2015);
        assert!(parsed.prefix.fcf.security_enabled);
        assert!(parsed.prefix.fcf.frame_pending);
        assert!(parsed.prefix.fcf.ie_present);
        assert_eq!(parsed.prefix.seq_num, Some(0x99));
        assert_eq!(parsed.prefix.dst_pan_id, Some(0xB18F));
        assert_eq!(parsed.prefix.dst_addr, Addr::Short(0x1400));
        assert_eq!(parsed.aux_security, Some(aux));
        assert_eq!(parsed.csl_ie, Some(csl));
        assert_eq!(parsed.mic.len(), 4);
        assert!(parsed.payload.is_empty());

        // Verify CCM* MIC using parsed MHR as AAD
        let nonce = build_nonce(src_ext, 0x42, SecurityLevel::EncMic32);
        let mut empty_payload = [];
        ccm_star_decrypt(
            &key,
            &nonce,
            &buf[..parsed.mhr_len],
            &mut empty_payload,
            parsed.mic,
            SecurityLevel::EncMic32,
        )
        .unwrap();
    }

    #[test]
    fn frame_with_csl_ie_and_ht2_and_payload() {
        let fcf = FrameControl {
            frame_type: FrameType::Data,
            security_enabled: false,
            frame_pending: false,
            ack_request: true,
            pan_id_compression: true,
            seq_num_suppression: false,
            ie_present: true,
            dst_addr_mode: AddrMode::Extended,
            frame_version: FrameVersion::Ieee2015,
            src_addr_mode: AddrMode::Extended,
        };
        let ies = [
            HeaderIe::Csl(CslIe {
                csl_phase: 500,
                csl_period: 3125,
            }),
            HeaderIe::HeaderTermination2,
        ];
        let fb = FrameBuilder {
            fcf,
            seq_num: Some(7),
            dst_pan_id: None, // 2015 Ext+Ext with pan_id_compression=true -> no PAN IDs
            dst_addr: Addr::Extended(0x0102_0304_0506_0708),
            src_pan_id: None,
            src_addr: Addr::Extended(0x1112_1314_1516_1718),
            aux_security: None,
            header_ies: &ies,
            payload: b"thread-6lowpan",
        };
        let mut buf = [0u8; 127];
        let len = build_frame(&fb, &mut buf).unwrap();
        let parsed = parse_frame(&buf[..len]).unwrap();
        assert_eq!(parsed.prefix.dst_pan_id, None);
        assert_eq!(parsed.prefix.src_pan_id, None);
        assert_eq!(
            parsed.prefix.dst_addr,
            Addr::Extended(0x0102_0304_0506_0708)
        );
        assert_eq!(
            parsed.prefix.src_addr,
            Addr::Extended(0x1112_1314_1516_1718)
        );
        assert_eq!(
            parsed.csl_ie,
            Some(CslIe {
                csl_phase: 500,
                csl_period: 3125
            })
        );
        assert_eq!(parsed.payload, b"thread-6lowpan");
    }

    #[test]
    fn enh_ack_2015_seq_num_suppression_and_pan_id_compression() {
        let key = [0x42u8; 16];
        let src_ext: u64 = 0x1122_3344_5566_7788;
        let aux = AuxSecurityHeader {
            sec_level: SecurityLevel::EncMic32,
            key_id: KeyIdentifier::KeyIndex(3),
            frame_counter: Some(0x0000_0007),
            asn_in_nonce: false,
        };
        let params: EnhAckParams<'_> = EnhAckParams {
            seq_num: None,
            frame_pending: false,
            dst_pan_id: None,
            dst_addr: Addr::Extended(0xAABB_CCDD_EEFF_0011),
            csl_ie: Some(CslIe {
                csl_phase: 100,
                csl_period: 500,
            }),
            security: Some(EnhAckSecurity {
                key,
                source_ext_addr: src_ext,
                aux_security: aux,
            }),
            payload: &[],
        };
        let mut buf = [0u8; 64];
        let len = build_enh_ack(&params, &mut buf).unwrap();
        let parsed = parse_frame(&buf[..len]).unwrap();
        assert_eq!(parsed.prefix.fcf.frame_type, FrameType::Ack);
        assert_eq!(parsed.prefix.fcf.frame_version, FrameVersion::Ieee2015);
        assert!(parsed.prefix.fcf.seq_num_suppression);
        assert!(parsed.prefix.fcf.pan_id_compression);
        assert_eq!(parsed.prefix.seq_num, None);
        assert_eq!(parsed.prefix.dst_pan_id, None);
        assert_eq!(
            parsed.prefix.dst_addr,
            Addr::Extended(0xAABB_CCDD_EEFF_0011)
        );
        assert_eq!(parsed.mic.len(), 4);

        // Verify CCM* MIC with suppressed seq_num and compressed PAN ID.
        let nonce = build_nonce(src_ext, 7, SecurityLevel::EncMic32);
        let mut empty = [];
        ccm_star_decrypt(
            &key,
            &nonce,
            &buf[..parsed.mhr_len],
            &mut empty,
            parsed.mic,
            SecurityLevel::EncMic32,
        )
        .unwrap();
    }

    #[test]
    fn enh_ack_2015_supports_multiple_security_levels() {
        let key = [0x99u8; 16];
        let src_ext: u64 = 0xCAFE_BABE_0000_0001;
        for level in [
            SecurityLevel::Mic32,
            SecurityLevel::Mic64,
            SecurityLevel::EncMic32,
            SecurityLevel::EncMic64,
            SecurityLevel::EncMic128,
        ] {
            let aux = AuxSecurityHeader {
                sec_level: level,
                key_id: KeyIdentifier::KeyIndex(1),
                frame_counter: Some(55),
                asn_in_nonce: false,
            };
            let params: EnhAckParams<'_> = EnhAckParams {
                seq_num: Some(0x33),
                frame_pending: true,
                dst_pan_id: None,
                dst_addr: Addr::Short(0x1234),
                csl_ie: None,
                security: Some(EnhAckSecurity {
                    key,
                    source_ext_addr: src_ext,
                    aux_security: aux,
                }),
                payload: &[],
            };
            let mut buf = [0u8; 64];
            let len = build_enh_ack(&params, &mut buf).unwrap();
            let parsed = parse_frame(&buf[..len]).unwrap();
            assert_eq!(parsed.aux_security.unwrap().sec_level, level);
            assert_eq!(parsed.mic.len(), level.mic_len());
            assert_eq!(parsed.prefix.dst_pan_id, None);
            assert!(parsed.prefix.fcf.pan_id_compression);

            let nonce = build_nonce(src_ext, 55, level);
            let mut empty = [];
            ccm_star_decrypt(
                &key,
                &nonce,
                &buf[..parsed.mhr_len],
                &mut empty,
                parsed.mic,
                level,
            )
            .unwrap();
        }
    }

    #[test]
    fn build_frame_rejects_mismatched_addr_modes() {
        let base_fcf = FrameControl {
            frame_type: FrameType::Data,
            security_enabled: false,
            frame_pending: false,
            ack_request: false,
            pan_id_compression: true,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2006,
            src_addr_mode: AddrMode::Short,
        };
        let mut buf = [0u8; 64];

        // Mismatched dst_addr mode (FCF says Short, dst_addr is Extended).
        let bad_dst = FrameBuilder {
            fcf: base_fcf,
            seq_num: Some(1),
            dst_pan_id: Some(0x1234),
            dst_addr: Addr::Extended(0x0102_0304_0506_0708),
            src_pan_id: None,
            src_addr: Addr::Short(0xABCD),
            aux_security: None,
            header_ies: &[],
            payload: b"test",
        };
        assert_eq!(
            build_frame(&bad_dst, &mut buf),
            Err(FrameError::InvalidAddrMode)
        );

        // Mismatched src_addr mode (FCF says Short, src_addr is None).
        let bad_src = FrameBuilder {
            fcf: base_fcf,
            seq_num: Some(1),
            dst_pan_id: Some(0x1234),
            dst_addr: Addr::Short(0x0000),
            src_pan_id: None,
            src_addr: Addr::None,
            aux_security: None,
            header_ies: &[],
            payload: b"test",
        };
        assert_eq!(
            build_frame(&bad_src, &mut buf),
            Err(FrameError::InvalidAddrMode)
        );
    }

    #[test]
    fn build_frame_rejects_ie_present_on_non_2015() {
        let mut buf = [0u8; 64];
        for version in [FrameVersion::Ieee2003, FrameVersion::Ieee2006] {
            let fcf = FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: true,
                dst_addr_mode: AddrMode::Short,
                frame_version: version,
                src_addr_mode: AddrMode::Short,
            };
            let fb = FrameBuilder {
                fcf,
                seq_num: Some(1),
                dst_pan_id: Some(0x1234),
                dst_addr: Addr::Short(0x0001),
                src_pan_id: None,
                src_addr: Addr::Short(0x0002),
                aux_security: None,
                header_ies: &[HeaderIe::HeaderTermination2],
                payload: b"abc",
            };
            assert_eq!(build_frame(&fb, &mut buf), Err(FrameError::InvalidIe));
        }
    }

    #[test]
    fn parse_frame_rejects_nonzero_len_header_termination_ies() {
        let fcf = FrameControl {
            frame_type: FrameType::Data,
            security_enabled: false,
            frame_pending: false,
            ack_request: false,
            pan_id_compression: true,
            seq_num_suppression: false,
            ie_present: true,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2015,
            src_addr_mode: AddrMode::Short,
        };
        let mut buf = [0u8; 64];

        for elem_id in [IE_ID_HEADER_TERM_1, IE_ID_HEADER_TERM_2] {
            let mut pos = 0;
            buf[pos..pos + 2].copy_from_slice(&fcf.to_u16().to_le_bytes());
            pos += 2;
            buf[pos] = 0x05; // seq
            pos += 1;
            buf[pos..pos + 2].copy_from_slice(&0x1234u16.to_le_bytes()); // dst PAN
            pos += 2;
            buf[pos..pos + 2].copy_from_slice(&0x0001u16.to_le_bytes()); // dst addr
            pos += 2;
            buf[pos..pos + 2].copy_from_slice(&0x0002u16.to_le_bytes()); // src addr
            pos += 2;

            // Header Termination IE with non-zero length (len = 1, 1 byte body).
            let desc: u16 = 1 | ((elem_id as u16) << 7);
            buf[pos..pos + 2].copy_from_slice(&desc.to_le_bytes());
            pos += 2;
            buf[pos] = 0xAA;
            pos += 1;

            let fcs = ieee802154_fcs(&buf[..pos]);
            buf[pos..pos + 2].copy_from_slice(&fcs.to_le_bytes());
            pos += 2;

            assert_eq!(parse_frame(&buf[..pos]), Err(FrameError::InvalidIe));
        }

        // Valid zero-length HT1 sets has_payload_ies = true.
        let fb_ht1 = FrameBuilder {
            fcf,
            seq_num: Some(0x05),
            dst_pan_id: Some(0x1234),
            dst_addr: Addr::Short(0x0001),
            src_pan_id: None,
            src_addr: Addr::Short(0x0002),
            aux_security: None,
            header_ies: &[HeaderIe::HeaderTermination1],
            payload: b"pie",
        };
        let len = build_frame(&fb_ht1, &mut buf).unwrap();
        let parsed = parse_frame(&buf[..len]).unwrap();
        assert!(parsed.has_payload_ies);
        assert_eq!(parsed.payload, b"pie");
    }

    #[test]
    fn enh_ack_security_constant_time_partial_eq() {
        let aux = AuxSecurityHeader {
            sec_level: SecurityLevel::EncMic32,
            key_id: KeyIdentifier::KeyIndex(1),
            frame_counter: Some(42),
            asn_in_nonce: false,
        };
        let base = EnhAckSecurity {
            key: [0x11u8; 16],
            source_ext_addr: 0x0102_0304_0506_0708,
            aux_security: aux,
        };
        let same = base.clone();
        assert_eq!(base, same);

        let mut diff_key = base.clone();
        diff_key.key[15] ^= 0x01;
        assert_ne!(base, diff_key);

        let mut diff_addr = base.clone();
        diff_addr.source_ext_addr ^= 1;
        assert_ne!(base, diff_addr);

        let mut diff_aux = base.clone();
        diff_aux.aux_security.frame_counter = Some(43);
        assert_ne!(base, diff_aux);
    }

    #[test]
    fn build_frame_checks_exact_buffer_capacity_for_payload_and_fcs() {
        let fcf = FrameControl {
            frame_type: FrameType::Data,
            security_enabled: false,
            frame_pending: false,
            ack_request: false,
            pan_id_compression: true,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2006,
            src_addr_mode: AddrMode::Short,
        };
        let fb = FrameBuilder {
            fcf,
            seq_num: Some(1),
            dst_pan_id: Some(0x1234),
            dst_addr: Addr::Short(0x0001),
            src_pan_id: None,
            src_addr: Addr::Short(0x0002),
            aux_security: None,
            header_ies: &[],
            payload: b"hello",
        };
        // MHR = 9 bytes, payload = 5 bytes, FCS = 2 bytes => total = 16 bytes.
        let mut exact = [0u8; 16];
        assert_eq!(build_frame(&fb, &mut exact), Ok(16));

        let mut short_by_1 = [0u8; 15];
        assert_eq!(
            build_frame(&fb, &mut short_by_1),
            Err(FrameError::BufferTooSmall)
        );
    }

    struct SplitMix64(u64);

    impl SplitMix64 {
        fn next_u64(&mut self) -> u64 {
            self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = self.0;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            z ^ (z >> 31)
        }

        fn next_bool(&mut self) -> bool {
            (self.next_u64() & 1) != 0
        }

        fn fill_bytes(&mut self, dst: &mut [u8]) {
            for chunk in dst.chunks_mut(8) {
                let v = self.next_u64().to_le_bytes();
                chunk.copy_from_slice(&v[..chunk.len()]);
            }
        }
    }

    #[test]
    fn parse_header_prefix_byte_by_byte_truncation_all_addr_modes() {
        let modes = [AddrMode::None, AddrMode::Short, AddrMode::Extended];
        let versions = [FrameVersion::Ieee2006, FrameVersion::Ieee2015];

        for version in versions {
            for dst_mode in modes {
                for src_mode in modes {
                    for comp in [false, true] {
                        let fcf = FrameControl {
                            frame_type: FrameType::Data,
                            security_enabled: false,
                            frame_pending: false,
                            ack_request: false,
                            pan_id_compression: comp,
                            seq_num_suppression: false,
                            ie_present: false,
                            dst_addr_mode: dst_mode,
                            frame_version: version,
                            src_addr_mode: src_mode,
                        };
                        let (dst_pan_present, src_pan_present) = pan_id_presence(&fcf);
                        let dst_addr = match dst_mode {
                            AddrMode::None => Addr::None,
                            AddrMode::Short => Addr::Short(0x1234),
                            AddrMode::Extended => Addr::Extended(0x0102_0304_0506_0708),
                        };
                        let src_addr = match src_mode {
                            AddrMode::None => Addr::None,
                            AddrMode::Short => Addr::Short(0x5678),
                            AddrMode::Extended => Addr::Extended(0x1112_1314_1516_1718),
                        };
                        let fb = FrameBuilder {
                            fcf,
                            seq_num: Some(0x55),
                            dst_pan_id: dst_pan_present.then_some(0xBEEF),
                            dst_addr,
                            src_pan_id: src_pan_present.then_some(0xCAFE),
                            src_addr,
                            aux_security: None,
                            header_ies: &[],
                            payload: b"payload",
                        };
                        let mut buf = [0u8; 64];
                        let len = build_frame(&fb, &mut buf).unwrap();
                        let full = parse_header_prefix(&buf[..len]).unwrap();
                        assert_eq!(full.dst_addr, dst_addr);
                        assert_eq!(full.src_addr, src_addr);
                        assert_eq!(full.dst_pan_id, fb.dst_pan_id);
                        assert_eq!(full.src_pan_id, fb.src_pan_id);

                        // Every strict prefix 0..header_len must return TooShort.
                        for trunc in 0..full.header_len {
                            assert_eq!(
                                parse_header_prefix(&buf[..trunc]),
                                Err(FrameError::TooShort),
                                "version={version:?} dst={dst_mode:?} src={src_mode:?} comp={comp} trunc={trunc}"
                            );
                        }
                        // Exact header_len slice must succeed and match full parse.
                        assert_eq!(parse_header_prefix(&buf[..full.header_len]), Ok(full));
                    }
                }
            }
        }
    }

    #[test]
    fn aux_security_header_all_key_id_modes_flags_roundtrip_and_truncation() {
        let key_ids = [
            KeyIdentifier::Implicit,
            KeyIdentifier::KeyIndex(0x07),
            KeyIdentifier::KeySource4Index {
                key_source: [0x11, 0x22, 0x33, 0x44],
                key_index: 0x09,
            },
            KeyIdentifier::KeySource8Index {
                key_source: [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
                key_index: 0xFE,
            },
        ];

        for key_id in key_ids {
            for frame_counter in [None, Some(0xDEAD_BEEF)] {
                for asn_in_nonce in [false, true] {
                    for sec_level_raw in 0u8..=7 {
                        let sec_level = SecurityLevel::from_u8(sec_level_raw).unwrap();
                        let aux = AuxSecurityHeader {
                            sec_level,
                            key_id,
                            frame_counter,
                            asn_in_nonce,
                        };
                        let mut buf = [0u8; 32];
                        let n = aux.encode(&mut buf).unwrap();
                        let (parsed, consumed) = AuxSecurityHeader::parse(&buf[..n]).unwrap();
                        assert_eq!(parsed, aux);
                        assert_eq!(consumed, n);

                        // Truncation on both encode and parse for every 0..n
                        for trunc in 0..n {
                            assert_eq!(
                                aux.encode(&mut buf[..trunc]),
                                Err(FrameError::BufferTooSmall)
                            );
                            assert_eq!(
                                AuxSecurityHeader::parse(&buf[..trunc]),
                                Err(FrameError::TooShort)
                            );
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn parse_frame_adversarial_edge_cases_and_encrypted_enh_ack_payload() {
        let with_fcs = |body: &[u8]| -> ([u8; 64], usize) {
            let mut out = [0u8; 64];
            out[..body.len()].copy_from_slice(body);
            let fcs = ieee802154_fcs(body);
            out[body.len()..body.len() + 2].copy_from_slice(&fcs.to_le_bytes());
            (out, body.len() + 2)
        };

        // 1. Reserved FrameType 4..=7
        for ft in 4u16..=7 {
            let body = [ft.to_le_bytes()[0], ft.to_le_bytes()[1], 0x01];
            let (frame, len) = with_fcs(&body);
            assert_eq!(
                parse_frame(&frame[..len]),
                Err(FrameError::InvalidFrameType)
            );
        }

        // 2. Reserved FrameVersion 3 (FCF bits 12..14 = 0b11)
        let fcf_bad_ver: u16 = (FrameType::Data as u16) | (3u16 << 12);
        let body = [
            fcf_bad_ver.to_le_bytes()[0],
            fcf_bad_ver.to_le_bytes()[1],
            0x01,
        ];
        let (frame, len) = with_fcs(&body);
        assert_eq!(
            parse_frame(&frame[..len]),
            Err(FrameError::InvalidFrameVersion)
        );

        // 3. Reserved AddrMode 1 (both dst_addr_mode and src_addr_mode)
        for shift in [10u16, 14u16] {
            let fcf_bad_addr: u16 = (FrameType::Data as u16) | (1u16 << shift);
            let body = [
                fcf_bad_addr.to_le_bytes()[0],
                fcf_bad_addr.to_le_bytes()[1],
                0x01,
            ];
            let (frame, len) = with_fcs(&body);
            assert_eq!(parse_frame(&frame[..len]), Err(FrameError::InvalidAddrMode));
        }

        // Helper for 2015 IE-present header (FCF=2, Seq=1, DstPAN=2, DstShort=2, SrcShort=2 -> 9B)
        let ie_fcf = FrameControl {
            frame_type: FrameType::Data,
            security_enabled: false,
            frame_pending: false,
            ack_request: false,
            pan_id_compression: true,
            seq_num_suppression: false,
            ie_present: true,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2015,
            src_addr_mode: AddrMode::Short,
        };
        let mut base = [0u8; 32];
        base[0..2].copy_from_slice(&ie_fcf.to_u16().to_le_bytes());
        base[2] = 0x10;
        base[3..5].copy_from_slice(&0x1234u16.to_le_bytes());
        base[5..7].copy_from_slice(&0x0001u16.to_le_bytes());
        base[7..9].copy_from_slice(&0x0002u16.to_le_bytes());

        // 4. Payload IE bit (bit 15 = 1) in Header IE list
        let mut pie_body = base;
        let pie_desc: u16 = 0x8000 | ((IE_ID_CSL as u16) << 7) | 4;
        pie_body[9..11].copy_from_slice(&pie_desc.to_le_bytes());
        pie_body[11..15].copy_from_slice(&[1, 2, 3, 4]);
        let (frame, len) = with_fcs(&pie_body[..15]);
        assert_eq!(parse_frame(&frame[..len]), Err(FrameError::InvalidIe));

        // 5. Truncated CSL IE: (a) length field < 4, (b) length field = 4 but only 2 bytes present,
        //    (c) 1-byte truncated IE descriptor
        let mut csl_short_len = base;
        let desc_len2: u16 = 2 | ((IE_ID_CSL as u16) << 7);
        csl_short_len[9..11].copy_from_slice(&desc_len2.to_le_bytes());
        csl_short_len[11..13].copy_from_slice(&[0x11, 0x22]);
        let (frame, len) = with_fcs(&csl_short_len[..13]);
        assert_eq!(parse_frame(&frame[..len]), Err(FrameError::InvalidIe));

        let mut csl_trunc_body = base;
        let desc_len4: u16 = 4 | ((IE_ID_CSL as u16) << 7);
        csl_trunc_body[9..11].copy_from_slice(&desc_len4.to_le_bytes());
        csl_trunc_body[11..13].copy_from_slice(&[0x11, 0x22]);
        let (frame, len) = with_fcs(&csl_trunc_body[..13]);
        assert_eq!(parse_frame(&frame[..len]), Err(FrameError::InvalidIe));

        let mut ie_1byte_desc = base;
        ie_1byte_desc[9] = 0x04;
        let (frame, len) = with_fcs(&ie_1byte_desc[..10]);
        assert_eq!(parse_frame(&frame[..len]), Err(FrameError::InvalidIe));

        // 6. build_enh_ack with non-empty encrypted payload + CSL IE
        let key = [0x3Cu8; 16];
        let src_ext = 0x0102_0304_0506_0708u64;
        let aux = AuxSecurityHeader {
            sec_level: SecurityLevel::EncMic32,
            key_id: KeyIdentifier::KeyIndex(2),
            frame_counter: Some(0x0000_0123),
            asn_in_nonce: false,
        };
        let csl = CslIe {
            csl_phase: 0x0456,
            csl_period: 0x0800,
        };
        let orig_payload = b"enh-ack-encrypted-payload";
        let params: EnhAckParams<'_> = EnhAckParams {
            seq_num: Some(0xAB),
            frame_pending: true,
            dst_pan_id: Some(0xFACE),
            dst_addr: Addr::Short(0x4321),
            csl_ie: Some(csl),
            security: Some(EnhAckSecurity {
                key,
                source_ext_addr: src_ext,
                aux_security: aux,
            }),
            payload: orig_payload,
        };
        let mut ack_buf = [0u8; 127];
        let ack_len = build_enh_ack(&params, &mut ack_buf).unwrap();
        let parsed = parse_frame(&ack_buf[..ack_len]).unwrap();
        assert_eq!(parsed.csl_ie, Some(csl));
        assert_eq!(parsed.aux_security, Some(aux));
        assert_eq!(parsed.payload.len(), orig_payload.len());
        assert_ne!(parsed.payload, orig_payload);
        assert_eq!(parsed.mic.len(), 4);

        let mut decrypted = [0u8; 64];
        decrypted[..parsed.payload.len()].copy_from_slice(parsed.payload);
        let nonce = build_nonce(src_ext, 0x0123, SecurityLevel::EncMic32);
        ccm_star_decrypt(
            &key,
            &nonce,
            &ack_buf[..parsed.mhr_len],
            &mut decrypted[..parsed.payload.len()],
            parsed.mic,
            SecurityLevel::EncMic32,
        )
        .unwrap();
        assert_eq!(&decrypted[..orig_payload.len()], orig_payload);
    }

    #[test]
    fn frame_property_roundtrip_and_fuzz_no_panics() {
        let mut rng = SplitMix64(0x1504_F4A3_E000_2026);
        let versions = [
            FrameVersion::Ieee2003,
            FrameVersion::Ieee2006,
            FrameVersion::Ieee2015,
        ];
        let types = [
            FrameType::Beacon,
            FrameType::Data,
            FrameType::Ack,
            FrameType::MacCommand,
        ];
        let modes = [AddrMode::None, AddrMode::Short, AddrMode::Extended];

        // 1. 2,000 random valid frames: build_frame -> parse_frame + parse_header_prefix parity.
        for _ in 0..2_000 {
            let version = versions[(rng.next_u64() as usize) % versions.len()];
            let frame_type = types[(rng.next_u64() as usize) % types.len()];
            let dst_mode = modes[(rng.next_u64() as usize) % modes.len()];
            let src_mode = modes[(rng.next_u64() as usize) % modes.len()];
            let pan_id_compression = rng.next_bool();
            let seq_num_suppression = version == FrameVersion::Ieee2015 && rng.next_bool();
            let security_enabled = version != FrameVersion::Ieee2003 && rng.next_bool();
            let ie_present = version == FrameVersion::Ieee2015 && rng.next_bool();

            let fcf = FrameControl {
                frame_type,
                security_enabled,
                frame_pending: rng.next_bool(),
                ack_request: rng.next_bool(),
                pan_id_compression,
                seq_num_suppression,
                ie_present,
                dst_addr_mode: dst_mode,
                frame_version: version,
                src_addr_mode: src_mode,
            };
            let (dst_pan_present, src_pan_present) = pan_id_presence(&fcf);

            let dst_addr = match dst_mode {
                AddrMode::None => Addr::None,
                AddrMode::Short => Addr::Short(rng.next_u64() as u16),
                AddrMode::Extended => Addr::Extended(rng.next_u64()),
            };
            let src_addr = match src_mode {
                AddrMode::None => Addr::None,
                AddrMode::Short => Addr::Short(rng.next_u64() as u16),
                AddrMode::Extended => Addr::Extended(rng.next_u64()),
            };

            let aux_security = if security_enabled {
                let sec_level = SecurityLevel::from_u8((rng.next_u64() & 7) as u8).unwrap();
                let key_id = match rng.next_u64() & 3 {
                    0 => KeyIdentifier::Implicit,
                    1 => KeyIdentifier::KeyIndex(rng.next_u64() as u8),
                    2 => KeyIdentifier::KeySource4Index {
                        key_source: (rng.next_u64() as u32).to_le_bytes(),
                        key_index: (rng.next_u64() >> 32) as u8,
                    },
                    _ => KeyIdentifier::KeySource8Index {
                        key_source: rng.next_u64().to_le_bytes(),
                        key_index: rng.next_u64() as u8,
                    },
                };
                let frame_counter = if version == FrameVersion::Ieee2015 && rng.next_bool() {
                    None
                } else {
                    Some(rng.next_u64() as u32)
                };
                Some(AuxSecurityHeader {
                    sec_level,
                    key_id,
                    frame_counter,
                    asn_in_nonce: version == FrameVersion::Ieee2015 && rng.next_bool(),
                })
            } else {
                None
            };

            let mic_len = aux_security.map_or(0, |a| a.sec_level.mic_len());
            let plain_len = (rng.next_u64() as usize) % 32;
            let mut body_payload = [0u8; 48];
            rng.fill_bytes(&mut body_payload[..plain_len + mic_len]);

            let mut ie_storage = [HeaderIe::HeaderTermination2; 3];
            let mut ie_count = 0usize;
            let mut expected_csl = None;
            let mut expected_has_pie = false;
            if ie_present {
                if rng.next_bool() {
                    let csl = CslIe {
                        csl_phase: rng.next_u64() as u16,
                        csl_period: rng.next_u64() as u16,
                    };
                    ie_storage[ie_count] = HeaderIe::Csl(csl);
                    ie_count += 1;
                    expected_csl = Some(csl);
                }
                if plain_len > 0 || rng.next_bool() {
                    if rng.next_bool() {
                        ie_storage[ie_count] = HeaderIe::HeaderTermination1;
                        expected_has_pie = true;
                    } else {
                        ie_storage[ie_count] = HeaderIe::HeaderTermination2;
                    }
                    ie_count += 1;
                }
            }

            let seq_num = if seq_num_suppression {
                None
            } else {
                Some(rng.next_u64() as u8)
            };
            let fb = FrameBuilder {
                fcf,
                seq_num,
                dst_pan_id: dst_pan_present.then_some(rng.next_u64() as u16),
                dst_addr,
                src_pan_id: src_pan_present.then_some(rng.next_u64() as u16),
                src_addr,
                aux_security,
                header_ies: &ie_storage[..ie_count],
                payload: &body_payload[..plain_len + mic_len],
            };

            let mut wire = [0u8; 160];
            let len = build_frame(&fb, &mut wire).unwrap();
            let parsed = parse_frame(&wire[..len]).unwrap();

            assert_eq!(parsed.prefix.fcf, fcf);
            assert_eq!(parsed.prefix.seq_num, seq_num);
            assert_eq!(parsed.prefix.dst_pan_id, fb.dst_pan_id);
            assert_eq!(parsed.prefix.dst_addr, dst_addr);
            assert_eq!(parsed.prefix.src_pan_id, fb.src_pan_id);
            assert_eq!(parsed.prefix.src_addr, src_addr);
            assert_eq!(parsed.aux_security, aux_security);
            assert_eq!(parsed.csl_ie, expected_csl);
            assert_eq!(parsed.has_payload_ies, expected_has_pie);
            assert_eq!(parsed.payload, &body_payload[..plain_len]);
            assert_eq!(parsed.mic, &body_payload[plain_len..plain_len + mic_len]);

            // parse_header_prefix parity on exact prefix slice
            let prefix_only = parse_header_prefix(&wire[..parsed.prefix.header_len]).unwrap();
            assert_eq!(prefix_only, parsed.prefix);
        }

        // 2. 5,000 arbitrary byte slices asserting no panics.
        let mut fuzz_buf = [0u8; 140];
        for _ in 0..5_000 {
            let n = (rng.next_u64() as usize) % (fuzz_buf.len() + 1);
            rng.fill_bytes(&mut fuzz_buf[..n]);
            let _ = parse_header_prefix(&fuzz_buf[..n]);
            let _ = parse_frame(&fuzz_buf[..n]);
        }
    }

    #[test]
    fn enh_ack_enforces_max_psdu_len() {
        // MHR = 2(FCF) + 1(Seq) + 2(DstPAN) + 2(DstShort) = 7B; FCS = 2B => max payload = 118B
        let payload_118 = [0x3Cu8; 118];
        let params_127 = EnhAckParams {
            seq_num: Some(0x55),
            frame_pending: false,
            dst_pan_id: Some(0x1234),
            dst_addr: Addr::Short(0x0001),
            csl_ie: None,
            security: None,
            payload: &payload_118,
        };
        let mut out = [0u8; 256];
        let n = build_enh_ack_with_cipher(&params_127, None, &mut out).unwrap();
        assert_eq!(n, MAX_PSDU_LEN);
        assert!(parse_frame(&out[..n]).is_ok());

        let payload_119 = [0x3Cu8; 119]; // 7 + 119 + 2 = 128 > MAX_PSDU_LEN
        let params_128 = EnhAckParams {
            payload: &payload_119,
            ..params_127
        };
        assert_eq!(
            build_enh_ack_with_cipher(&params_128, None, &mut out),
            Err(FrameError::TooLong)
        );
    }

    #[test]
    fn max_psdu_len_enforced_in_prefix_and_oversized_header_ies() {
        // parse_header_prefix rejects slices exceeding MAX_PSDU_LEN (127 bytes).
        let oversized = [0u8; MAX_PSDU_LEN + 1];
        assert_eq!(parse_header_prefix(&oversized), Err(FrameError::TooLong));

        // build_frame with oversized header_ies into a MAX_PSDU_LEN buffer returns TooLong,
        // not BufferTooSmall.
        let fcf = FrameControl {
            frame_type: FrameType::Data,
            security_enabled: false,
            frame_pending: false,
            ack_request: false,
            pan_id_compression: false,
            seq_num_suppression: false,
            ie_present: true,
            dst_addr_mode: AddrMode::None,
            frame_version: FrameVersion::Ieee2015,
            src_addr_mode: AddrMode::None,
        };
        let ie_data = [0xABu8; 64];
        let header_ies = [
            HeaderIe::Unknown {
                element_id: 0x2A,
                data: &ie_data,
            },
            HeaderIe::Unknown {
                element_id: 0x2B,
                data: &ie_data,
            },
        ];
        // 2 (FCF) + 1 (Seq) + 2*(2+64) (Header IEs) + 2 (FCS) = 137 > 127
        let fb = FrameBuilder {
            fcf,
            seq_num: Some(1),
            dst_pan_id: None,
            dst_addr: Addr::None,
            src_pan_id: None,
            src_addr: Addr::None,
            aux_security: None,
            header_ies: &header_ies,
            payload: &[],
        };
        let mut out = [0u8; MAX_PSDU_LEN];
        assert_eq!(build_frame(&fb, &mut out), Err(FrameError::TooLong));
    }

    #[test]
    fn enh_ack_rejects_asn_in_nonce_and_supports_custom_backend() {
        let key = [0x33u8; 16];
        let mut out = [0u8; MAX_PSDU_LEN];

        // TSCH `asn_in_nonce == true` must be rejected with InvalidSecurityHeader.
        let bad_params = EnhAckParams {
            seq_num: Some(0x12),
            frame_pending: false,
            dst_pan_id: Some(0x1234),
            dst_addr: Addr::Short(0x5678),
            csl_ie: None,
            security: Some(EnhAckSecurity {
                key,
                source_ext_addr: 0x0102_0304_0506_0708,
                aux_security: AuxSecurityHeader {
                    sec_level: SecurityLevel::EncMic32,
                    key_id: KeyIdentifier::KeyIndex(1),
                    frame_counter: Some(42),
                    asn_in_nonce: true,
                },
            }),
            payload: &[],
        };
        assert_eq!(
            build_enh_ack(&bad_params, &mut out),
            Err(FrameError::InvalidSecurityHeader)
        );

        // Generic backend wrapper produces byte-identical Enh-Ack to software Aes128.
        struct CustomBackend(Aes128);
        impl crate::aes_ccm::Aes128BlockCipher for CustomBackend {
            fn encrypt_block(&self, block: &mut [u8; 16]) {
                self.0.encrypt_block(block);
            }
        }
        impl KeyedAes128Cipher for CustomBackend {
            fn from_key(key: &[u8; 16]) -> Self {
                Self(Aes128::from_key(key))
            }
        }
        let ok_params = EnhAckParams {
            security: Some(EnhAckSecurity {
                key,
                source_ext_addr: 0x0102_0304_0506_0708,
                aux_security: AuxSecurityHeader {
                    sec_level: SecurityLevel::EncMic32,
                    key_id: KeyIdentifier::KeyIndex(1),
                    frame_counter: Some(42),
                    asn_in_nonce: false,
                },
            }),
            ..bad_params
        };
        let mut ref_out = [0u8; MAX_PSDU_LEN];
        let ref_len = build_enh_ack(&ok_params, &mut ref_out).unwrap();
        let backend = CustomBackend(Aes128::new(&key));
        let custom_len = build_enh_ack_with_backend(&ok_params, Some(&backend), &mut out).unwrap();
        assert_eq!(custom_len, ref_len);
        assert_eq!(&out[..custom_len], &ref_out[..ref_len]);
    }

    #[test]
    fn parse_frame_rejects_ieee2003_secured_frame() {
        let fcf = FrameControl {
            frame_type: FrameType::Data,
            security_enabled: true,
            frame_pending: false,
            ack_request: false,
            pan_id_compression: true,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2003,
            src_addr_mode: AddrMode::Short,
        };
        let mut frame = [0u8; 32];
        let fcf_bytes = fcf.to_u16().to_le_bytes();
        frame[0..2].copy_from_slice(&fcf_bytes);
        frame[2] = 0x42; // seq
        frame[3..5].copy_from_slice(&0x1234u16.to_le_bytes()); // dst PAN
        frame[5..7].copy_from_slice(&0x0001u16.to_le_bytes()); // dst short
        frame[7..9].copy_from_slice(&0x0002u16.to_le_bytes()); // src short
                                                               // Fake AuxSec (EncMic32, KeyIndex(1), fc=1) + 4-byte MIC
        frame[9] = (SecurityLevel::EncMic32 as u8) | ((KeyIdMode::KeyIndex as u8) << 3);
        frame[10..14].copy_from_slice(&1u32.to_le_bytes());
        frame[14] = 1;
        let body_len = 15 + 4;
        let fcs = crate::crc::ieee802154_fcs(&frame[..body_len]);
        frame[body_len..body_len + 2].copy_from_slice(&fcs.to_le_bytes());
        let total = body_len + 2;

        assert_eq!(
            parse_frame(&frame[..total]),
            Err(FrameError::InvalidSecurityHeader)
        );
        assert_eq!(
            parse_frame_without_fcs_check(&frame[..total]),
            Err(FrameError::InvalidSecurityHeader)
        );
        assert_eq!(
            AuxSecurityHeader::parse_for_version(&frame[9..15], FrameVersion::Ieee2003),
            Err(FrameError::InvalidSecurityHeader)
        );
    }

    #[test]
    fn parse_frame_ieee2006_ignores_reserved_aux_sec_bits_5_and_6() {
        let fcf = FrameControl {
            frame_type: FrameType::Data,
            security_enabled: true,
            frame_pending: false,
            ack_request: false,
            pan_id_compression: true,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2006,
            src_addr_mode: AddrMode::Short,
        };
        let mut frame = [0u8; 32];
        let fcf_bytes = fcf.to_u16().to_le_bytes();
        frame[0..2].copy_from_slice(&fcf_bytes);
        frame[2] = 0x55; // seq
        frame[3..5].copy_from_slice(&0xBEEFu16.to_le_bytes()); // dst PAN
        frame[5..7].copy_from_slice(&0x1111u16.to_le_bytes()); // dst short
        frame[7..9].copy_from_slice(&0x2222u16.to_le_bytes()); // src short
                                                               // Security Control with bits 5 (fc_suppressed) and 6 (asn_in_nonce) set — reserved in 2006!
        let sc = (SecurityLevel::EncMic32 as u8)
            | ((KeyIdMode::KeyIndex as u8) << 3)
            | (1 << 5)
            | (1 << 6);
        frame[9] = sc;
        frame[10..14].copy_from_slice(&0x0102_0304u32.to_le_bytes()); // 4-byte FC
        frame[14] = 7; // key index
        frame[15..17].copy_from_slice(&[0xAA, 0xBB]); // 2-byte payload
        frame[17..21].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]); // 4-byte MIC
        let body_len = 21;
        let fcs = crate::crc::ieee802154_fcs(&frame[..body_len]);
        frame[body_len..body_len + 2].copy_from_slice(&fcs.to_le_bytes());
        let total = body_len + 2;

        let parsed = parse_frame(&frame[..total]).unwrap();
        let aux = parsed.aux_security.unwrap();
        assert_eq!(aux.sec_level, SecurityLevel::EncMic32);
        assert_eq!(aux.frame_counter, Some(0x0102_0304));
        assert_eq!(aux.key_id, KeyIdentifier::KeyIndex(7));
        assert!(!aux.asn_in_nonce);
        assert_eq!(parsed.payload, &[0xAA, 0xBB]);
        assert_eq!(parsed.mic, &[0xDE, 0xAD, 0xBE, 0xEF]);

        // Same AuxSec bytes parsed with 2015 rules would treat bit 5 as fc_suppressed and bit 6 as asn_in_nonce.
        let (aux_2015, consumed_2015) =
            AuxSecurityHeader::parse_for_version(&frame[9..15], FrameVersion::Ieee2015).unwrap();
        assert_eq!(aux_2015.frame_counter, None);
        assert!(aux_2015.asn_in_nonce);
        assert_eq!(consumed_2015, 2);
    }

    #[test]
    fn build_frame_rejects_invalid_legacy_security_and_preserves_out_on_too_long() {
        let valid_aux = AuxSecurityHeader {
            sec_level: SecurityLevel::EncMic32,
            key_id: KeyIdentifier::KeyIndex(1),
            frame_counter: Some(42),
            asn_in_nonce: false,
        };
        let mut out = [0xA5u8; 64];

        // 1. Ieee2003 with security_enabled == true is rejected.
        let fb_2003 = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: true,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(1),
            dst_pan_id: Some(0x1234),
            dst_addr: Addr::Short(0x0001),
            src_pan_id: None,
            src_addr: Addr::Short(0x0002),
            aux_security: Some(valid_aux),
            header_ies: &[],
            payload: &[0x11, 0x22],
        };
        assert_eq!(
            build_frame(&fb_2003, &mut out),
            Err(FrameError::InvalidSecurityHeader)
        );
        assert_eq!(out, [0xA5u8; 64]);

        // 2. Ieee2006 with fc_suppressed (frame_counter == None) is rejected.
        let fb_2006_fc_suppressed = FrameBuilder {
            fcf: FrameControl {
                frame_version: FrameVersion::Ieee2006,
                ..fb_2003.fcf
            },
            aux_security: Some(AuxSecurityHeader {
                frame_counter: None,
                ..valid_aux
            }),
            ..fb_2003.clone()
        };
        assert_eq!(
            build_frame(&fb_2006_fc_suppressed, &mut out),
            Err(FrameError::InvalidSecurityHeader)
        );
        assert_eq!(out, [0xA5u8; 64]);

        // 3. Ieee2006 with asn_in_nonce == true is rejected.
        let fb_2006_asn = FrameBuilder {
            fcf: FrameControl {
                frame_version: FrameVersion::Ieee2006,
                ..fb_2003.fcf
            },
            aux_security: Some(AuxSecurityHeader {
                asn_in_nonce: true,
                ..valid_aux
            }),
            ..fb_2003.clone()
        };
        assert_eq!(
            build_frame(&fb_2006_asn, &mut out),
            Err(FrameError::InvalidSecurityHeader)
        );
        assert_eq!(out, [0xA5u8; 64]);

        // 4. Oversized frame into a small buffer returns TooLong (not BufferTooSmall)
        //    and does not mutate `out`.
        let oversized_payload = [0x5Au8; MAX_PSDU_LEN];
        let fb_oversized = FrameBuilder {
            fcf: FrameControl {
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
            },
            seq_num: Some(7),
            dst_pan_id: Some(0x1234),
            dst_addr: Addr::Short(0x0001),
            src_pan_id: None,
            src_addr: Addr::Short(0x0002),
            aux_security: None,
            header_ies: &[],
            payload: &oversized_payload,
        };
        let mut small_out = [0xCCu8; 4];
        assert_eq!(
            build_frame(&fb_oversized, &mut small_out),
            Err(FrameError::TooLong)
        );
        assert_eq!(small_out, [0xCCu8; 4]);
    }

    #[test]
    fn parse_frame_ignores_ie_present_on_legacy_versions() {
        for version in [FrameVersion::Ieee2003, FrameVersion::Ieee2006] {
            let fcf = FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: true, // Reserved bit 9 in 2003/2006; must be ignored by parser.
                dst_addr_mode: AddrMode::Short,
                frame_version: version,
                src_addr_mode: AddrMode::Short,
            };
            let mut frame = [0u8; 20];
            frame[0..2].copy_from_slice(&fcf.to_u16().to_le_bytes());
            frame[2] = 0x33;
            frame[3..5].copy_from_slice(&0x1234u16.to_le_bytes());
            frame[5..7].copy_from_slice(&0x0001u16.to_le_bytes());
            frame[7..9].copy_from_slice(&0x0002u16.to_le_bytes());
            // Bytes that would fail Header IE parsing (bit 15 = 1, Payload IE type) if IEs were parsed.
            frame[9..13].copy_from_slice(&[0xFF, 0xFF, 0xAA, 0xBB]);
            let fcs = crate::crc::ieee802154_fcs(&frame[..13]);
            frame[13..15].copy_from_slice(&fcs.to_le_bytes());

            let parsed = parse_frame(&frame[..15]).unwrap();
            assert_eq!(parsed.prefix.fcf.frame_version, version);
            assert!(parsed.prefix.fcf.ie_present);
            assert_eq!(parsed.csl_ie, None);
            assert!(!parsed.has_payload_ies);
            assert_eq!(parsed.mhr_len, 9);
            assert_eq!(parsed.payload, &[0xFF, 0xFF, 0xAA, 0xBB]);
        }
    }

    #[test]
    fn parse_frame_6byte_csl_ie_and_preceding_header_ie() {
        let fcf = FrameControl {
            frame_type: FrameType::Data,
            security_enabled: false,
            frame_pending: false,
            ack_request: false,
            pan_id_compression: true,
            seq_num_suppression: false,
            ie_present: true,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2015,
            src_addr_mode: AddrMode::Short,
        };
        let mut frame = [0u8; 64];
        frame[0..2].copy_from_slice(&fcf.to_u16().to_le_bytes());
        frame[2] = 0x77;
        frame[3..5].copy_from_slice(&0xABCDu16.to_le_bytes());
        frame[5..7].copy_from_slice(&0x1111u16.to_le_bytes());
        frame[7..9].copy_from_slice(&0x2222u16.to_le_bytes());
        let mut pos = 9;

        // Preceding unknown Header IE (element_id = 0x2A, len = 3)
        pos += encode_header_ie(
            HeaderIe::Unknown {
                element_id: 0x2A,
                data: &[0x10, 0x20, 0x30],
            },
            &mut frame[pos..],
        )
        .unwrap();

        // 6-byte CSL IE (csl_phase = 0x0123, csl_period = 0x0456, 2-byte Rendezvous Time = 0x0789)
        let csl_desc: u16 = 6 | ((IE_ID_CSL as u16) << 7);
        frame[pos..pos + 2].copy_from_slice(&csl_desc.to_le_bytes());
        frame[pos + 2..pos + 4].copy_from_slice(&0x0123u16.to_le_bytes());
        frame[pos + 4..pos + 6].copy_from_slice(&0x0456u16.to_le_bytes());
        frame[pos + 6..pos + 8].copy_from_slice(&0x0789u16.to_le_bytes());
        pos += 8;

        // Header Termination 2 followed by MAC payload
        pos += encode_header_ie(HeaderIe::HeaderTermination2, &mut frame[pos..]).unwrap();
        let expected_mhr_len = pos;
        frame[pos..pos + 3].copy_from_slice(&[0xDE, 0xAD, 0x01]);
        pos += 3;

        let fcs = crate::crc::ieee802154_fcs(&frame[..pos]);
        frame[pos..pos + 2].copy_from_slice(&fcs.to_le_bytes());
        pos += 2;

        let parsed = parse_frame(&frame[..pos]).unwrap();
        assert_eq!(
            parsed.csl_ie,
            Some(CslIe {
                csl_phase: 0x0123,
                csl_period: 0x0456,
            })
        );
        assert!(!parsed.has_payload_ies);
        assert_eq!(parsed.mhr_len, expected_mhr_len);
        assert_eq!(parsed.payload, &[0xDE, 0xAD, 0x01]);
    }

    #[test]
    fn imm_ack_precomputed_crc_and_no_fcs_parity() {
        for frame_pending in [false, true] {
            for seq in 0u8..=255 {
                let with_fcs = build_imm_ack(seq, frame_pending);
                let expected_fcs = ieee802154_fcs(&with_fcs[..3]).to_le_bytes();
                assert_eq!(&with_fcs[3..5], &expected_fcs);
                assert!(verify_ieee802154_fcs(&with_fcs));

                let no_fcs = build_imm_ack_no_fcs(seq, frame_pending);
                assert_eq!(&no_fcs[..3], &with_fcs[..3]);
                assert_eq!(&no_fcs[3..5], &[0x00, 0x00]);
            }
        }
    }

    #[test]
    fn enh_ack_opt_fcs_and_cold_key_fallback_parity() {
        let key = [0x5Au8; 16];
        let aes = Aes128::new(&key);
        let params = EnhAckParams {
            seq_num: Some(0x33),
            frame_pending: true,
            dst_pan_id: Some(0x1234),
            dst_addr: Addr::Short(0x5678),
            csl_ie: Some(CslIe {
                csl_phase: 0x0102,
                csl_period: 0x0304,
            }),
            security: Some(EnhAckSecurity {
                key,
                source_ext_addr: 0x0102_0304_0506_0708,
                aux_security: AuxSecurityHeader {
                    sec_level: SecurityLevel::EncMic32,
                    key_id: KeyIdentifier::KeyIndex(1),
                    frame_counter: Some(0x0000_0042),
                    asn_in_nonce: false,
                },
            }),
            payload: &[],
        };

        let mut with_fcs_cached = [0u8; 64];
        let len_cached =
            build_enh_ack_with_backend(&params, Some(&aes), &mut with_fcs_cached).unwrap();

        let mut with_fcs_cold = [0u8; 64];
        let len_cold =
            build_enh_ack_with_backend::<_, Aes128>(&params, None, &mut with_fcs_cold).unwrap();
        assert_eq!(len_cached, len_cold);
        assert_eq!(&with_fcs_cached[..len_cached], &with_fcs_cold[..len_cold]);

        let mut no_fcs_cached = [0xFFu8; 64];
        let len_no_fcs =
            build_enh_ack_with_backend_opt_fcs(&params, Some(&aes), true, &mut no_fcs_cached)
                .unwrap();
        assert_eq!(len_no_fcs, len_cached);
        assert_eq!(
            &no_fcs_cached[..len_no_fcs - 2],
            &with_fcs_cached[..len_cached - 2]
        );
        assert_eq!(&no_fcs_cached[len_no_fcs - 2..len_no_fcs], &[0x00, 0x00]);

        let parsed = parse_frame_without_fcs_check(&no_fcs_cached[..len_no_fcs]).unwrap();
        assert_eq!(parsed.prefix.seq_num, Some(0x33));
        assert_eq!(parsed.fcs, 0x0000);
        assert_eq!(parsed.mic.len(), 4);
    }

    #[test]
    fn pan_id_presence_bitmask_exhaustive_parity() {
        fn reference_pan_id_presence(fcf: &FrameControl) -> (bool, bool) {
            match fcf.frame_version {
                FrameVersion::Ieee2003 | FrameVersion::Ieee2006 => {
                    match (fcf.dst_addr_mode, fcf.src_addr_mode) {
                        (AddrMode::None, AddrMode::None) => (false, false),
                        (AddrMode::None, _) => (false, true),
                        (_, AddrMode::None) => (true, false),
                        (_, _) => (true, !fcf.pan_id_compression),
                    }
                }
                FrameVersion::Ieee2015 => {
                    match (fcf.dst_addr_mode, fcf.src_addr_mode, fcf.pan_id_compression) {
                        (AddrMode::None, AddrMode::None, false) => (false, false),
                        (AddrMode::None, AddrMode::None, true) => (true, false),
                        (AddrMode::Short | AddrMode::Extended, AddrMode::None, false) => {
                            (true, false)
                        }
                        (AddrMode::Short | AddrMode::Extended, AddrMode::None, true) => {
                            (false, false)
                        }
                        (AddrMode::None, AddrMode::Short | AddrMode::Extended, false) => {
                            (false, true)
                        }
                        (AddrMode::None, AddrMode::Short | AddrMode::Extended, true) => {
                            (false, false)
                        }
                        (AddrMode::Extended, AddrMode::Extended, false) => (true, false),
                        (AddrMode::Extended, AddrMode::Extended, true) => (false, false),
                        (AddrMode::Short, AddrMode::Short, false)
                        | (AddrMode::Short, AddrMode::Extended, false)
                        | (AddrMode::Extended, AddrMode::Short, false) => (true, true),
                        (AddrMode::Short, AddrMode::Short, true)
                        | (AddrMode::Short, AddrMode::Extended, true)
                        | (AddrMode::Extended, AddrMode::Short, true) => (true, false),
                    }
                }
            }
        }

        let versions = [
            FrameVersion::Ieee2003,
            FrameVersion::Ieee2006,
            FrameVersion::Ieee2015,
        ];
        let modes = [AddrMode::None, AddrMode::Short, AddrMode::Extended];

        for version in versions {
            for dst in modes {
                for src in modes {
                    for comp in [false, true] {
                        let fcf = FrameControl {
                            frame_type: FrameType::Data,
                            security_enabled: false,
                            frame_pending: false,
                            ack_request: false,
                            pan_id_compression: comp,
                            seq_num_suppression: false,
                            ie_present: false,
                            dst_addr_mode: dst,
                            frame_version: version,
                            src_addr_mode: src,
                        };
                        assert_eq!(
                            pan_id_presence(&fcf),
                            reference_pan_id_presence(&fcf),
                            "mismatch for version={version:?}, dst={dst:?}, src={src:?}, comp={comp}"
                        );
                    }
                }
            }
        }
    }
}
