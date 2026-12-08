//! Zigbee Green Power (ZGP `14-0563` §A.1.4 & §A.1.5) Stub NWK Framing, AES-128-CCM*
//! Security, and Replay Protection.
//!
//! Zero-allocation `#![no_std]` implementation:
//! - Stub NWK frame parser (`parse_gp_frame`) and encoder (`encode_gp_frame_into`) for both
//!   `AppId::SrcId` (`0`) and `AppId::Ieee` (`2`), `Direction::FromZgpd` (`0`) and
//!   `Direction::ToZgpd` (`1`).
//! - AES-128-CCM* authentication (`SecLevel 2`: `MIC-32`) and authenticated encryption
//!   (`SecLevel 3`: `ENC-MIC-32`) with GP §A.1.5.4.3 nonce construction, constant-time MIC
//!   verification, and automatic zeroization on failure.
//! - Fixed-capacity bounded replay protection table ([`GpReplayTable`], `GP_REPLAY_CAP = 32`).

use ieee802154_core::aes_ccm::{ccm_star_decrypt, ccm_star_encrypt, CcmError, SecurityLevel};
use zeroize::Zeroize;

/// Zigbee Green Power Profile ID (`0xA1E0`, ZGP `14-0563`).
pub const PROFILE_GP: u16 = 0xA1E0;
/// Zigbee Green Power Cluster ID (`0x0021`, ZGP `14-0563`).
pub const CLUSTER_GREEN_POWER: u16 = 0x0021;
/// Zigbee Green Power reserved Endpoint (`242` / `0xF2`, ZGP `14-0563`).
pub const ENDPOINT_GREEN_POWER: u8 = 242;

/// Stub NWK Frame Control mask for Frame Type (bits 0..=1).
pub const GP_NWK_FCF_MASK_TYPE: u8 = 0x03;
/// Stub NWK Frame Control mask for Protocol Version (bits 2..=5).
pub const GP_NWK_FCF_PROTO_VER_MASK: u8 = 0x3C;
/// Stub NWK Frame Control Protocol Version for Green Power (`0b0011 << 2 = 0x0C`).
pub const GP_NWK_FCF_PROTO_VER_GP: u8 = 0x0C;
/// Stub NWK Frame Control Auto-Commissioning bit (bit 6).
pub const GP_NWK_FCF_AUTO_COMM_BIT: u8 = 0x40;
/// Stub NWK Frame Control Extended NWK Frame Control presence bit (bit 7).
pub const GP_NWK_FCF_EXT_BIT: u8 = 0x80;

/// Zigbee Green Power CCM* Security Control byte (`0x05`: `SecurityLevel = 5` ENC-MIC-32/MIC-32,
/// `KeyId = 0`, `ExtNonce = 0`, ZGP `14-0563` §A.1.5.4.3 Table 12).
pub const GP_CCM_SECURITY_CONTROL: u8 = 0x05;
/// Zigbee Green Power CCM* Security Control byte for `AppId::Ieee` + `Direction::ToZgpd`
/// (`0xC5`, ZGP `14-0563` §A.1.5.4.3 Table 12).
pub const GP_CCM_SECURITY_CONTROL_IEEE_TO_ZGPD: u8 = 0xC5;

/// Fixed capacity of [`GpReplayTable`] (`32` devices, zero heap allocations).
pub const GP_REPLAY_CAP: usize = 32;
/// Fixed capacity of [`GpDuplicateTable`] (`32` entries, zero heap allocations).
pub const GP_DUPLICATE_CAP: usize = 32;
/// Default Green Power duplicate filter timeout (`gpDuplicateTimeout` = 2 s,
/// ZGP `14-0563-19` §A.3.6.1.2.1 p. 184).
pub const GP_DUPLICATE_TIMEOUT_US: u64 = 2_000_000;
/// Default Green Power Proxy commissioning window (`gppCommissioningWindow` = 180 s,
/// ZGP `14-0563-19` §A.3.6.3.2 p. 197).
pub const GP_DEFAULT_COMMISSIONING_WINDOW_SECS: u16 = 180;

/// Green Power Stub NWK Frame Type (NWK FCF bits 0..=1, ZGP `14-0563` §A.1.4.1.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum GpFrameType {
    /// Data GPDF (`0b00`).
    Data = 0,
    /// Maintenance GPDF (`0b01`).
    Maintenance = 1,
}

/// Green Power Application ID (Extended NWK FCF bits 0..2, ZGP `14-0563` §A.1.4.1.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum GpAppId {
    /// 32-bit GPD Source ID (`0b000`).
    SrcId = 0,
    /// 64-bit IEEE address (carried in MAC header) + 8-bit GPD Endpoint (`0b010`).
    Ieee = 2,
}

impl GpAppId {
    /// Decode a 3-bit GP Application ID.
    pub const fn from_u8(v: u8) -> Result<Self, GpError> {
        match v & 0x07 {
            0 => Ok(Self::SrcId),
            2 => Ok(Self::Ieee),
            other => Err(GpError::InvalidAppId(other)),
        }
    }
}

/// Green Power Security Level (Extended NWK FCF bits 3..4, ZGP `14-0563` §A.1.5.3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum GpSecurityLevel {
    /// No security (`0b00`).
    NoSecurity = 0,
    /// Full 4-byte frame counter + 4-byte MIC, authentication only (`0b10`).
    Full4ByteFc4ByteMic = 2,
    /// Full 4-byte frame counter + 4-byte MIC, encrypted payload (`0b11`).
    Encrypted4ByteFc4ByteMic = 3,
}

impl GpSecurityLevel {
    /// Decode a 2-bit GP Security Level (`1` is reserved/unsupported in GP 1.1+).
    pub const fn from_u8(v: u8) -> Result<Self, GpError> {
        match v & 0x03 {
            0 => Ok(Self::NoSecurity),
            2 => Ok(Self::Full4ByteFc4ByteMic),
            3 => Ok(Self::Encrypted4ByteFc4ByteMic),
            other => Err(GpError::InvalidSecurityLevel(other)),
        }
    }
}

/// Green Power Frame Direction (Extended NWK FCF bit 7, ZGP `14-0563` §A.1.4.1.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum GpDirection {
    /// Frame sent from a Green Power Device (GPD) to a Sink/Proxy (`0`).
    FromZgpd = 0,
    /// Frame sent from a Sink/Proxy to a Green Power Device (`1`).
    ToZgpd = 1,
}

impl GpDirection {
    /// Decode a 1-bit GP Direction flag.
    pub const fn from_u8(v: u8) -> Self {
        if (v & 0x01) != 0 {
            Self::ToZgpd
        } else {
            Self::FromZgpd
        }
    }
}

/// Errors returned by Zigbee Green Power framing, crypto, and replay protection operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GpError {
    TooShort,
    BufferTooSmall,
    InvalidNwkFrameControl(u8),
    InvalidAppId(u8),
    InvalidSecurityLevel(u8),
    MissingMacSrcIeee,
    MissingSrcId,
    MissingSecurityFrameCounter,
    MissingMic,
    ReplayDetected,
    FrameCounterExhausted,
    Crypto(CcmError),
}

impl core::fmt::Display for GpError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TooShort => f.write_str("GP frame too short"),
            Self::BufferTooSmall => f.write_str("GP output buffer too small"),
            Self::InvalidNwkFrameControl(v) => write!(f, "invalid GP NWK FCF: 0x{v:02x}"),
            Self::InvalidAppId(v) => write!(f, "invalid GP AppID: {v}"),
            Self::InvalidSecurityLevel(v) => write!(f, "invalid GP security level: {v}"),
            Self::MissingMacSrcIeee => {
                f.write_str("missing MAC source IEEE address for GP AppID 2")
            }
            Self::MissingSrcId => f.write_str("missing GP SrcID for AppID 0"),
            Self::MissingSecurityFrameCounter => {
                f.write_str("missing GP security frame counter for secured frame")
            }
            Self::MissingMic => f.write_str("missing GP 4-byte MIC for secured frame"),
            Self::ReplayDetected => f.write_str("GP frame counter replay detected"),
            Self::FrameCounterExhausted => f.write_str("GP frame counter exhausted"),
            Self::Crypto(e) => write!(f, "GP crypto error: {e}"),
        }
    }
}

impl core::error::Error for GpError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Crypto(e) => Some(e),
            _ => None,
        }
    }
}

impl From<CcmError> for GpError {
    fn from(e: CcmError) -> Self {
        Self::Crypto(e)
    }
}

/// Parsed or buildable Zigbee Green Power Stub NWK frame (zero-allocation borrowed payload).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GpFrame<'a> {
    /// Raw Stub NWK Frame Control byte (byte 0).
    pub nwk_fcf: u8,
    /// Stub NWK Frame Type (`Data = 0` or `Maintenance = 1`, `nwk_fcf` bits 0..=1).
    pub frame_type: GpFrameType,
    /// Auto-Commissioning bit (`nwk_fcf` bit 6).
    pub auto_commissioning: bool,
    /// Whether Extended NWK Frame Control byte (`nwk_fcf` bit 7) is present.
    pub ext_nwk_fcf_present: bool,
    /// Application ID (`SrcId = 0` or `Ieee = 2`).
    pub app_id: GpAppId,
    /// Security Level (`0`, `2`, or `3`).
    pub security_level: GpSecurityLevel,
    /// Security Key bit (`ext_fcf` bit 5: `false` = shared/NWK key, `true` = individual key).
    pub security_key: bool,
    /// RxAfterTx bit (`ext_fcf` bit 6).
    pub rx_after_tx: bool,
    /// Frame direction (`FromZgpd = 0` or `ToZgpd = 1`).
    pub direction: GpDirection,
    /// 32-bit GPD Source ID (present when `app_id == GpAppId::SrcId`).
    pub src_id: Option<u32>,
    /// 64-bit GPD IEEE address (supplied from MAC header when `app_id == GpAppId::Ieee`).
    pub src_ieee: Option<u64>,
    /// GPD Endpoint (present when `app_id == GpAppId::Ieee`).
    pub endpoint: Option<u8>,
    /// 32-bit Security Frame Counter (present when `security_level` is `2` or `3`).
    pub sec_frame_counter: Option<u32>,
    /// Byte offset of `command_id` within the raw Stub NWK frame (exact AAD length for `SecLevel 3`).
    pub payload_offset: usize,
    /// GPD Command ID (encrypted on the wire when `security_level == Encrypted4ByteFc4ByteMic`).
    pub command_id: u8,
    /// GPD Command Payload (encrypted on the wire when `security_level == Encrypted4ByteFc4ByteMic`).
    pub command_payload: &'a [u8],
    /// Trailing 4-byte MIC (present when `security_level` is `2` or `3`).
    pub mic: Option<[u8; 4]>,
}

impl<'a> GpFrame<'a> {
    /// Whether encoding this frame requires the Extended NWK Frame Control byte.
    pub const fn needs_ext_fcf(&self) -> bool {
        if matches!(self.frame_type, GpFrameType::Maintenance) {
            return false;
        }
        self.ext_nwk_fcf_present
            || !matches!(self.app_id, GpAppId::SrcId)
            || !matches!(self.security_level, GpSecurityLevel::NoSecurity)
            || self.security_key
            || self.rx_after_tx
            || !matches!(self.direction, GpDirection::FromZgpd)
    }

    /// Exact byte length of the Stub NWK header (up to and including `sec_frame_counter`,
    /// excluding `command_id`, `command_payload`, and `mic`).
    pub const fn header_len(&self) -> usize {
        let mut len = 1; // nwk_fcf
        if self.needs_ext_fcf() {
            len += 1; // ext_fcf
        }
        if matches!(self.frame_type, GpFrameType::Maintenance) {
            return len;
        }
        len += match self.app_id {
            GpAppId::SrcId => 4,
            GpAppId::Ieee => 1,
        };
        if !matches!(self.security_level, GpSecurityLevel::NoSecurity) {
            len += 4; // sec_frame_counter
        }
        len
    }

    /// Exact encoded wire length of this GP frame (header + `command_id` + `command_payload` + optional 4B MIC).
    pub const fn encoded_len(&self) -> usize {
        let mic_len = if matches!(self.frame_type, GpFrameType::Maintenance) {
            0
        } else {
            match self.security_level {
                GpSecurityLevel::NoSecurity => 0,
                GpSecurityLevel::Full4ByteFc4ByteMic
                | GpSecurityLevel::Encrypted4ByteFc4ByteMic => 4,
            }
        };
        self.header_len() + 1 + self.command_payload.len() + mic_len
    }
}

/// Parse a Zigbee Green Power Stub NWK frame from `nwk_payload` without heap allocation
/// (ZGP `14-0563` §A.1.4).
///
/// For `AppId::Ieee` (`2`), `mac_src_ieee` must contain the 64-bit IEEE address from the
/// enclosing IEEE 802.15.4 MAC header.
pub fn parse_gp_frame<'a>(
    nwk_payload: &'a [u8],
    mac_src_ieee: Option<u64>,
) -> Result<GpFrame<'a>, GpError> {
    let (&b0, mut cur) = nwk_payload.split_first().ok_or(GpError::TooShort)?;
    if (b0 & GP_NWK_FCF_PROTO_VER_MASK) != GP_NWK_FCF_PROTO_VER_GP {
        return Err(GpError::InvalidNwkFrameControl(b0));
    }
    let frame_type = match b0 & GP_NWK_FCF_MASK_TYPE {
        0 => GpFrameType::Data,
        1 => GpFrameType::Maintenance,
        _ => return Err(GpError::InvalidNwkFrameControl(b0)),
    };

    let auto_commissioning = (b0 & GP_NWK_FCF_AUTO_COMM_BIT) != 0;
    let ext_nwk_fcf_present = (b0 & GP_NWK_FCF_EXT_BIT) != 0;

    if matches!(frame_type, GpFrameType::Maintenance) && ext_nwk_fcf_present {
        // Per ZGP 14-0563-19 §A.1.4.1.1, Maintenance GPDFs never carry Extended NWK FCF.
        return Err(GpError::InvalidNwkFrameControl(b0));
    }

    let (app_id, security_level, security_key, rx_after_tx, direction) = if ext_nwk_fcf_present {
        let (&ext, rest) = cur.split_first().ok_or(GpError::TooShort)?;
        cur = rest;
        (
            GpAppId::from_u8(ext & 0x07)?,
            GpSecurityLevel::from_u8((ext >> 3) & 0x03)?,
            ((ext >> 5) & 0x01) != 0,
            ((ext >> 6) & 0x01) != 0,
            GpDirection::from_u8((ext >> 7) & 0x01),
        )
    } else {
        (
            GpAppId::SrcId,
            GpSecurityLevel::NoSecurity,
            false,
            false,
            GpDirection::FromZgpd,
        )
    };
    if auto_commissioning && rx_after_tx {
        // Per ZGP 14-0563-19 §A.1.4.1.2–3, Auto-Commissioning and RxAfterTx are mutually exclusive.
        return Err(GpError::InvalidNwkFrameControl(b0));
    }

    let (src_id, src_ieee, endpoint, sec_frame_counter, mic, payload_slice) = match frame_type {
        GpFrameType::Maintenance => {
            // Per ZGP 14-0563 §A.1.4.1: Maintenance GPDFs omit SrcID/Endpoint/SecFC/MIC
            // and are always unsecured, carrying only command_id + command_payload.
            if !matches!(security_level, GpSecurityLevel::NoSecurity) {
                return Err(GpError::InvalidSecurityLevel(security_level as u8));
            }
            if cur.is_empty() {
                return Err(GpError::TooShort);
            }
            (None, None, None, None, None, cur)
        }
        GpFrameType::Data => {
            let (src_id, src_ieee, endpoint) = match app_id {
                GpAppId::SrcId => {
                    let (raw_id, rest) = cur.split_first_chunk::<4>().ok_or(GpError::TooShort)?;
                    cur = rest;
                    (Some(u32::from_le_bytes(*raw_id)), None, None)
                }
                GpAppId::Ieee => {
                    let (&ep, rest) = cur.split_first().ok_or(GpError::TooShort)?;
                    cur = rest;
                    let ieee = mac_src_ieee.ok_or(GpError::MissingMacSrcIeee)?;
                    (None, Some(ieee), Some(ep))
                }
            };

            let (sec_frame_counter, mic, payload_slice) = match security_level {
                GpSecurityLevel::NoSecurity => {
                    if cur.is_empty() {
                        return Err(GpError::TooShort);
                    }
                    (None, None, cur)
                }
                GpSecurityLevel::Full4ByteFc4ByteMic
                | GpSecurityLevel::Encrypted4ByteFc4ByteMic => {
                    let (raw_fc, rest) = cur.split_first_chunk::<4>().ok_or(GpError::TooShort)?;
                    cur = rest;
                    // Must contain at least 1 byte command_id + 4 bytes MIC.
                    if cur.len() < 5 {
                        return Err(GpError::TooShort);
                    }
                    let (body, mic_slice) = cur.split_at(cur.len() - 4);
                    let mic_arr: [u8; 4] = [mic_slice[0], mic_slice[1], mic_slice[2], mic_slice[3]];
                    (Some(u32::from_le_bytes(*raw_fc)), Some(mic_arr), body)
                }
            };

            (
                src_id,
                src_ieee,
                endpoint,
                sec_frame_counter,
                mic,
                payload_slice,
            )
        }
    };

    let payload_offset = nwk_payload.len() - cur.len();
    let (&command_id, command_payload) = payload_slice.split_first().ok_or(GpError::TooShort)?;

    Ok(GpFrame {
        nwk_fcf: b0,
        frame_type,
        auto_commissioning,
        ext_nwk_fcf_present,
        app_id,
        security_level,
        security_key,
        rx_after_tx,
        direction,
        src_id,
        src_ieee,
        endpoint,
        sec_frame_counter,
        payload_offset,
        command_id,
        command_payload,
        mic,
    })
}

/// Encode the Stub NWK header of `frame` into `out`, returning header bytes written.
fn encode_gp_header_into(frame: &GpFrame<'_>, out: &mut [u8]) -> Result<usize, GpError> {
    if matches!(frame.frame_type, GpFrameType::Maintenance)
        && !matches!(frame.security_level, GpSecurityLevel::NoSecurity)
    {
        return Err(GpError::InvalidSecurityLevel(frame.security_level as u8));
    }
    if !matches!(frame.frame_type, GpFrameType::Maintenance)
        && frame.auto_commissioning
        && frame.rx_after_tx
    {
        // Per ZGP 14-0563-19 §A.1.4.1.2–3, Auto-Commissioning and RxAfterTx are mutually exclusive.
        return Err(GpError::InvalidNwkFrameControl(
            (frame.frame_type as u8)
                | GP_NWK_FCF_PROTO_VER_GP
                | GP_NWK_FCF_AUTO_COMM_BIT
                | GP_NWK_FCF_EXT_BIT,
        ));
    }
    let hdr_len = frame.header_len();
    if out.len() < hdr_len {
        return Err(GpError::BufferTooSmall);
    }

    let need_ext = frame.needs_ext_fcf();
    let mut b0 = (frame.frame_type as u8) | GP_NWK_FCF_PROTO_VER_GP;
    if frame.auto_commissioning {
        b0 |= GP_NWK_FCF_AUTO_COMM_BIT;
    }
    if need_ext {
        b0 |= GP_NWK_FCF_EXT_BIT;
    }
    out[0] = b0;
    let mut pos = 1;

    if need_ext {
        let ext = (frame.app_id as u8 & 0x07)
            | ((frame.security_level as u8 & 0x03) << 3)
            | ((frame.security_key as u8) << 5)
            | ((frame.rx_after_tx as u8) << 6)
            | ((frame.direction as u8) << 7);
        out[pos] = ext;
        pos += 1;
    }

    if matches!(frame.frame_type, GpFrameType::Maintenance) {
        debug_assert_eq!(pos, hdr_len);
        return Ok(pos);
    }

    match frame.app_id {
        GpAppId::SrcId => {
            let src_id = frame.src_id.ok_or(GpError::MissingSrcId)?;
            out[pos..pos + 4].copy_from_slice(&src_id.to_le_bytes());
            pos += 4;
        }
        GpAppId::Ieee => {
            out[pos] = frame.endpoint.unwrap_or(0);
            pos += 1;
        }
    }

    if !matches!(frame.security_level, GpSecurityLevel::NoSecurity) {
        let fc = frame
            .sec_frame_counter
            .ok_or(GpError::MissingSecurityFrameCounter)?;
        out[pos..pos + 4].copy_from_slice(&fc.to_le_bytes());
        pos += 4;
    }

    debug_assert_eq!(pos, hdr_len);
    Ok(pos)
}

/// Encode a Zigbee Green Power Stub NWK frame verbatim (including any pre-computed `mic`)
/// into `out`, returning total bytes written.
///
/// For secured frames where CCM* encryption/authentication should be computed automatically,
/// use [`encrypt_gp_frame_into`].
pub fn encode_gp_frame_into(frame: &GpFrame<'_>, out: &mut [u8]) -> Result<usize, GpError> {
    let total_len = frame.encoded_len();
    if out.len() < total_len {
        return Err(GpError::BufferTooSmall);
    }

    let mut pos = encode_gp_header_into(frame, out)?;
    out[pos] = frame.command_id;
    pos += 1;
    let pl_end = pos + frame.command_payload.len();
    out[pos..pl_end].copy_from_slice(frame.command_payload);
    pos = pl_end;

    if !matches!(frame.frame_type, GpFrameType::Maintenance)
        && !matches!(frame.security_level, GpSecurityLevel::NoSecurity)
    {
        let mic = frame.mic.ok_or(GpError::MissingMic)?;
        out[pos..pos + 4].copy_from_slice(&mic);
        pos += 4;
    }

    debug_assert_eq!(pos, total_len);
    Ok(pos)
}

/// Build the 13-byte Zigbee Green Power CCM* nonce (ZGP `14-0563` §A.1.5.4.3):
/// - `AppId::SrcId`, `FromZgpd`: `[src_id_le(4), src_id_le(4), fc_le(4), 0x05]`
/// - `AppId::SrcId`, `ToZgpd`:   `[0, 0, 0, 0, src_id_le(4), fc_le(4), 0x05]`
/// - `AppId::Ieee`,  `FromZgpd`: `[ieee_le(8), fc_le(4), 0x05]`
/// - `AppId::Ieee`,  `ToZgpd`:   `[ieee_le(8), fc_le(4), 0xC5]`
pub fn build_gp_nonce(
    app_id: GpAppId,
    direction: GpDirection,
    src_id: Option<u32>,
    src_ieee: Option<u64>,
    sec_frame_counter: u32,
) -> Result<[u8; 13], GpError> {
    let mut nonce = [0u8; 13];
    match app_id {
        GpAppId::SrcId => {
            let id = src_id.ok_or(GpError::MissingSrcId)?;
            let id_bytes = id.to_le_bytes();
            match direction {
                GpDirection::FromZgpd => {
                    nonce[0..4].copy_from_slice(&id_bytes);
                    nonce[4..8].copy_from_slice(&id_bytes);
                }
                GpDirection::ToZgpd => {
                    nonce[4..8].copy_from_slice(&id_bytes);
                }
            }
        }
        GpAppId::Ieee => {
            let ieee = src_ieee.ok_or(GpError::MissingMacSrcIeee)?;
            nonce[0..8].copy_from_slice(&ieee.to_le_bytes());
        }
    }
    nonce[8..12].copy_from_slice(&sec_frame_counter.to_le_bytes());
    nonce[12] = match (app_id, direction) {
        (GpAppId::Ieee, GpDirection::ToZgpd) => GP_CCM_SECURITY_CONTROL_IEEE_TO_ZGPD,
        _ => GP_CCM_SECURITY_CONTROL,
    };
    Ok(nonce)
}

/// Encode and encrypt/authenticate a Zigbee Green Power Stub NWK frame into `out` using
/// AES-128-CCM* (ZGP `14-0563` §A.1.5.4), returning total wire bytes written.
///
/// - `NoSecurity`: encodes raw header + `command_id || command_payload`.
/// - `Full4ByteFc4ByteMic` (`SecLevel 2`): computes 4-byte `MIC-32` over entire stub NWK
///   header + payload.
/// - `Encrypted4ByteFc4ByteMic` (`SecLevel 3`): authenticates stub NWK header up to and
///   including `sec_frame_counter` as AAD, encrypts `command_id || command_payload` in place,
///   and appends the 4-byte `ENC-MIC-32` MIC.
pub fn encrypt_gp_frame_into(
    frame: &GpFrame<'_>,
    key: &[u8; 16],
    out: &mut [u8],
) -> Result<usize, GpError> {
    if matches!(frame.frame_type, GpFrameType::Maintenance)
        && !matches!(frame.security_level, GpSecurityLevel::NoSecurity)
    {
        return Err(GpError::InvalidSecurityLevel(frame.security_level as u8));
    }
    let total_len = frame.encoded_len();
    if out.len() < total_len {
        return Err(GpError::BufferTooSmall);
    }

    // Validate `sec_frame_counter` and construct the CCM* nonce BEFORE writing
    // `command_id` / `command_payload` into `out` so plaintext never leaks on error.
    let nonce = if matches!(frame.frame_type, GpFrameType::Maintenance)
        || matches!(frame.security_level, GpSecurityLevel::NoSecurity)
    {
        None
    } else {
        let fc = frame
            .sec_frame_counter
            .ok_or(GpError::MissingSecurityFrameCounter)?;
        if fc == u32::MAX {
            return Err(GpError::FrameCounterExhausted);
        }
        Some(build_gp_nonce(
            frame.app_id,
            frame.direction,
            frame.src_id,
            frame.src_ieee,
            fc,
        )?)
    };

    let hdr_len = encode_gp_header_into(frame, out)?;
    let body_len = 1 + frame.command_payload.len();
    let body_end = hdr_len + body_len;

    out[hdr_len] = frame.command_id;
    out[hdr_len + 1..body_end].copy_from_slice(frame.command_payload);

    let Some(nonce) = nonce else {
        return Ok(body_end);
    };

    match frame.security_level {
        GpSecurityLevel::NoSecurity => Ok(body_end),
        GpSecurityLevel::Full4ByteFc4ByteMic => {
            let (aad, mic_rest) = out.split_at_mut(body_end);
            if let Err(e) = ccm_star_encrypt(
                key,
                &nonce,
                aad,
                &mut [],
                SecurityLevel::Mic32,
                &mut mic_rest[..4],
            ) {
                out[..total_len].zeroize();
                return Err(GpError::Crypto(e));
            }
            Ok(total_len)
        }
        GpSecurityLevel::Encrypted4ByteFc4ByteMic => {
            let (aad, rest) = out.split_at_mut(hdr_len);
            let (ct_buf, mic_rest) = rest.split_at_mut(body_len);
            if let Err(e) = ccm_star_encrypt(
                key,
                &nonce,
                aad,
                ct_buf,
                SecurityLevel::EncMic32,
                &mut mic_rest[..4],
            ) {
                out[..total_len].zeroize();
                return Err(GpError::Crypto(e));
            }
            Ok(total_len)
        }
    }
}

/// Verify and/or decrypt a parsed Zigbee Green Power frame into `out`, returning the plaintext
/// payload length (`command_id || command_payload`) written to `out` (ZGP `14-0563` §A.1.5.4).
///
/// Uses constant-time MIC verification via [`ccm_star_decrypt`] and zeroizes `out` on
/// authentication failure so no unauthenticated plaintext leaks.
pub fn decrypt_gp_frame_into(
    raw_nwk: &[u8],
    frame: &GpFrame<'_>,
    key: &[u8; 16],
    out: &mut [u8],
) -> Result<usize, GpError> {
    let body_len = 1 + frame.command_payload.len();
    if out.len() < body_len {
        return Err(GpError::BufferTooSmall);
    }

    if matches!(frame.frame_type, GpFrameType::Maintenance) {
        out[0] = frame.command_id;
        out[1..body_len].copy_from_slice(frame.command_payload);
        return Ok(body_len);
    }

    match frame.security_level {
        GpSecurityLevel::NoSecurity => {
            out[0] = frame.command_id;
            out[1..body_len].copy_from_slice(frame.command_payload);
            Ok(body_len)
        }
        GpSecurityLevel::Full4ByteFc4ByteMic => {
            let fc = frame
                .sec_frame_counter
                .ok_or(GpError::MissingSecurityFrameCounter)?;
            if fc == u32::MAX {
                return Err(GpError::FrameCounterExhausted);
            }
            let mic = frame.mic.ok_or(GpError::MissingMic)?;
            let expected_len = frame
                .payload_offset
                .checked_add(body_len)
                .and_then(|n| n.checked_add(4))
                .ok_or(GpError::TooShort)?;
            if raw_nwk.len() < expected_len {
                return Err(GpError::TooShort);
            }

            let nonce = build_gp_nonce(
                frame.app_id,
                frame.direction,
                frame.src_id,
                frame.src_ieee,
                fc,
            )?;
            let aad = &raw_nwk[..frame.payload_offset + body_len];
            ccm_star_decrypt(key, &nonce, aad, &mut [], &mic, SecurityLevel::Mic32)?;

            out[0] = frame.command_id;
            out[1..body_len].copy_from_slice(frame.command_payload);
            Ok(body_len)
        }
        GpSecurityLevel::Encrypted4ByteFc4ByteMic => {
            let fc = frame
                .sec_frame_counter
                .ok_or(GpError::MissingSecurityFrameCounter)?;
            if fc == u32::MAX {
                return Err(GpError::FrameCounterExhausted);
            }
            let mic = frame.mic.ok_or(GpError::MissingMic)?;
            let ct_end = frame
                .payload_offset
                .checked_add(body_len)
                .ok_or(GpError::TooShort)?;
            let expected_len = ct_end.checked_add(4).ok_or(GpError::TooShort)?;
            if raw_nwk.len() < expected_len {
                return Err(GpError::TooShort);
            }

            let nonce = build_gp_nonce(
                frame.app_id,
                frame.direction,
                frame.src_id,
                frame.src_ieee,
                fc,
            )?;
            let aad = &raw_nwk[..frame.payload_offset];
            out[..body_len].copy_from_slice(&raw_nwk[frame.payload_offset..ct_end]);
            if let Err(e) = ccm_star_decrypt(
                key,
                &nonce,
                aad,
                &mut out[..body_len],
                &mic,
                SecurityLevel::EncMic32,
            ) {
                out[..body_len].zeroize();
                return Err(GpError::Crypto(e));
            }
            Ok(body_len)
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct GpReplayEntry {
    app_id: GpAppId,
    device_id: u64,
    endpoint: u8,
    last_fc: u32,
    lru_seq: u64,
    occupied: bool,
    is_individual: bool,
}

impl Default for GpReplayEntry {
    fn default() -> Self {
        Self {
            app_id: GpAppId::SrcId,
            device_id: 0,
            endpoint: 0,
            last_fc: 0,
            lru_seq: 0,
            occupied: false,
            is_individual: false,
        }
    }
}

/// Fixed-capacity bounded Green Power replay protection table (`GP_REPLAY_CAP = 32`, zero heap).
///
/// Tracks `(app_id, src_id_or_ieee, endpoint, last_fc)` per ZGP `14-0563-19` §A.3.6.1.2–A.3.6.1.3
/// (p. 182, 184) and enforces strict frame-counter monotonicity (`fc <= last_fc` is rejected with
/// [`GpError::ReplayDetected`]). For `GpAppId::SrcId`, `endpoint` is normalized to `0`.
#[derive(Clone, Debug)]
pub struct GpReplayTable {
    entries: [GpReplayEntry; GP_REPLAY_CAP],
    count: usize,
    seq: u64,
}

impl Default for GpReplayTable {
    fn default() -> Self {
        Self::new()
    }
}

impl GpReplayTable {
    /// Create a new empty Green Power replay table.
    pub const fn new() -> Self {
        Self {
            entries: [GpReplayEntry {
                app_id: GpAppId::SrcId,
                device_id: 0,
                endpoint: 0,
                last_fc: 0,
                lru_seq: 0,
                occupied: false,
                is_individual: false,
            }; GP_REPLAY_CAP],
            count: 0,
            seq: 0,
        }
    }

    #[inline]
    const fn normalize_endpoint(app_id: GpAppId, endpoint: u8) -> u8 {
        match app_id {
            GpAppId::SrcId => 0,
            GpAppId::Ieee => endpoint,
        }
    }

    /// Check `fc` against the last accepted frame counter for `(app_id, device_id)` (endpoint `0`)
    /// and record it if strictly greater (or if the device has not been seen before).
    ///
    /// Returns `Err(GpError::ReplayDetected)` if `fc <= last_fc`.
    pub fn check_and_update(
        &mut self,
        app_id: GpAppId,
        device_id: u64,
        fc: u32,
    ) -> Result<(), GpError> {
        self.check_and_update_ep(app_id, device_id, 0, fc)
    }

    /// Check `fc` against the last accepted frame counter for `(app_id, device_id, endpoint)`
    /// (`14-0563-19` §A.3.6.1.3 p. 184) and record it if strictly greater.
    pub fn check_and_update_ep(
        &mut self,
        app_id: GpAppId,
        device_id: u64,
        endpoint: u8,
        fc: u32,
    ) -> Result<(), GpError> {
        self.check_and_update_ep_with_key_type(app_id, device_id, endpoint, fc, false)
    }

    /// Check `fc` against the last accepted frame counter for `(app_id, device_id, endpoint)`
    /// with key-type pinning: shared-key (`is_individual == false`) insertions never evict
    /// individual-key (`is_individual == true`) replay entries.
    pub fn check_and_update_ep_with_key_type(
        &mut self,
        app_id: GpAppId,
        device_id: u64,
        endpoint: u8,
        fc: u32,
        is_individual: bool,
    ) -> Result<(), GpError> {
        if fc == u32::MAX {
            return Err(GpError::FrameCounterExhausted);
        }
        let ep = Self::normalize_endpoint(app_id, endpoint);
        let mut first_free: Option<usize> = None;
        let mut oldest_shared: Option<(usize, u64)> = None;
        let mut oldest_any: Option<(usize, u64)> = None;
        let mut exact_idx: Option<usize> = None;
        let mut ieee_wildcard_max: Option<(usize, u32)> = None;
        let mut ieee_any_max_fc: Option<u32> = None;
        let mut ieee_any_individual = false;
        let mut ieee_wildcard_individual = false;
        let is_ieee_wildcard_ep = app_id == GpAppId::Ieee && matches!(ep, 0x00 | 0xFF);

        for (i, entry) in self.entries.iter().enumerate() {
            if entry.occupied {
                if entry.app_id == app_id && entry.device_id == device_id {
                    if entry.endpoint == ep {
                        exact_idx = Some(i);
                    }
                    if app_id == GpAppId::Ieee {
                        if entry.is_individual {
                            ieee_any_individual = true;
                            if matches!(entry.endpoint, 0x00 | 0xFF) {
                                ieee_wildcard_individual = true;
                            }
                        }
                        if !is_individual || entry.is_individual {
                            ieee_any_max_fc = Some(
                                ieee_any_max_fc.map_or(entry.last_fc, |m| m.max(entry.last_fc)),
                            );
                            if matches!(entry.endpoint, 0x00 | 0xFF)
                                && ieee_wildcard_max.is_none_or(|(_, w_fc)| entry.last_fc > w_fc)
                            {
                                ieee_wildcard_max = Some((i, entry.last_fc));
                            }
                        }
                    }
                }
                if oldest_any.is_none_or(|(_, s)| entry.lru_seq < s) {
                    oldest_any = Some((i, entry.lru_seq));
                }
                if !entry.is_individual && oldest_shared.is_none_or(|(_, s)| entry.lru_seq < s) {
                    oldest_shared = Some((i, entry.lru_seq));
                }
            } else if first_free.is_none() {
                first_free = Some(i);
            }
        }

        if app_id == GpAppId::Ieee {
            if is_ieee_wildcard_ep {
                if !is_individual && ieee_any_individual {
                    return Err(GpError::ReplayDetected);
                }
                if let Some(max_fc) = ieee_any_max_fc {
                    if fc <= max_fc {
                        return Err(GpError::ReplayDetected);
                    }
                }
                if let Some(idx) = exact_idx.or_else(|| ieee_wildcard_max.map(|(i, _)| i)) {
                    if !is_individual && self.entries[idx].is_individual {
                        return Err(GpError::ReplayDetected);
                    }
                    self.seq = self.seq.wrapping_add(1);
                    let entry = &mut self.entries[idx];
                    entry.last_fc = fc;
                    entry.lru_seq = self.seq;
                    entry.is_individual |= is_individual;
                    return Ok(());
                }
            } else {
                if !is_individual && ieee_wildcard_individual {
                    return Err(GpError::ReplayDetected);
                }
                if let Some(idx) = exact_idx {
                    if !is_individual && self.entries[idx].is_individual {
                        return Err(GpError::ReplayDetected);
                    }
                    if (!is_individual || self.entries[idx].is_individual)
                        && fc <= self.entries[idx].last_fc
                    {
                        return Err(GpError::ReplayDetected);
                    }
                }
                if let Some((w_idx, w_fc)) = ieee_wildcard_max {
                    if !is_individual && self.entries[w_idx].is_individual {
                        return Err(GpError::ReplayDetected);
                    }
                    if fc <= w_fc {
                        return Err(GpError::ReplayDetected);
                    }
                }
                if let Some(idx) = exact_idx.or_else(|| ieee_wildcard_max.map(|(i, _)| i)) {
                    self.seq = self.seq.wrapping_add(1);
                    let entry = &mut self.entries[idx];
                    entry.last_fc = fc;
                    entry.lru_seq = self.seq;
                    entry.is_individual |= is_individual;
                    return Ok(());
                }
            }
        } else if let Some(idx) = exact_idx {
            let entry = &mut self.entries[idx];
            if !is_individual && entry.is_individual {
                return Err(GpError::ReplayDetected);
            }
            if (!is_individual || entry.is_individual) && fc <= entry.last_fc {
                return Err(GpError::ReplayDetected);
            }
            self.seq = self.seq.wrapping_add(1);
            entry.last_fc = fc;
            entry.lru_seq = self.seq;
            entry.is_individual |= is_individual;
            return Ok(());
        }

        let target = if let Some(idx) = first_free {
            idx
        } else if is_individual {
            oldest_shared.or(oldest_any).map_or(0, |(idx, _)| idx)
        } else if let Some((idx, _)) = oldest_shared {
            idx
        } else {
            // All slots are pinned by individual-key entries; refuse shared-key eviction.
            return Err(GpError::ReplayDetected);
        };
        if !self.entries[target].occupied {
            self.count += 1;
        }
        self.seq = self.seq.wrapping_add(1);
        self.entries[target] = GpReplayEntry {
            app_id,
            device_id,
            endpoint: ep,
            last_fc: fc,
            lru_seq: self.seq,
            occupied: true,
            is_individual,
        };
        Ok(())
    }

    /// Convenience helper to check and update replay state directly from a parsed [`GpFrame`].
    ///
    /// # Security
    /// Callers **MUST** verify the CCM* MIC (via [`decrypt_gp_frame_into`]) BEFORE calling
    /// `check_frame`. Advancing the replay counter on an unauthenticated frame would allow an
    /// attacker to spoof a high frame counter and permanently deny service to the legitimate GPD.
    ///
    /// Unsecured frames (`NoSecurity`) have no frame counter and are always accepted here
    /// (they are deduplicated by [`GpDuplicateTable`] per `14-0563-19` §A.3.6.1.2).
    pub fn check_frame(&mut self, frame: &GpFrame<'_>) -> Result<(), GpError> {
        self.check_frame_with_key_type(frame, frame.security_key)
    }

    /// Check and update replay state from a parsed [`GpFrame`] with explicit individual-key
    /// pinning (`is_individual = true` protects the slot from shared-key LRU eviction).
    pub fn check_frame_with_key_type(
        &mut self,
        frame: &GpFrame<'_>,
        is_individual: bool,
    ) -> Result<(), GpError> {
        let Some(fc) = frame.sec_frame_counter else {
            return Ok(());
        };
        let (device_id, endpoint) = match frame.app_id {
            GpAppId::SrcId => (u64::from(frame.src_id.ok_or(GpError::MissingSrcId)?), 0),
            GpAppId::Ieee => (
                frame.src_ieee.ok_or(GpError::MissingMacSrcIeee)?,
                frame.endpoint.unwrap_or(0),
            ),
        };
        self.check_and_update_ep_with_key_type(frame.app_id, device_id, endpoint, fc, is_individual)
    }

    /// Return `true` if the replay table holds an occupied individual-key (`is_individual == true`)
    /// entry matching `(app_id, device_id, ep)` (exact match, stored wildcard `0x00`/`0xFF`, or
    /// any endpoint for that IEEE when incoming `ep` is `0x00`/`0xFF`).
    pub fn has_individual_ep(&self, app_id: GpAppId, device_id: u64, ep: u8) -> bool {
        let ep = Self::normalize_endpoint(app_id, ep);
        let is_ieee_wildcard_ep = app_id == GpAppId::Ieee && matches!(ep, 0x00 | 0xFF);
        self.entries.iter().any(|e| {
            e.occupied
                && e.is_individual
                && e.app_id == app_id
                && e.device_id == device_id
                && (e.endpoint == ep
                    || (app_id == GpAppId::Ieee
                        && (is_ieee_wildcard_ep || matches!(e.endpoint, 0x00 | 0xFF))))
        })
    }

    /// Return the last accepted security frame counter for `(app_id, device_id)` (endpoint `0`).
    pub fn get_last_fc(&self, app_id: GpAppId, device_id: u64) -> Option<u32> {
        self.get_last_fc_ep(app_id, device_id, 0)
    }

    /// Return the last accepted security frame counter for `(app_id, device_id, endpoint)`.
    pub fn get_last_fc_ep(&self, app_id: GpAppId, device_id: u64, endpoint: u8) -> Option<u32> {
        let ep = Self::normalize_endpoint(app_id, endpoint);
        self.entries
            .iter()
            .find(|e| {
                e.occupied && e.app_id == app_id && e.device_id == device_id && e.endpoint == ep
            })
            .map(|e| e.last_fc)
    }

    /// Return `true` if any occupied replay entry exists for `(app_id, device_id)` on any endpoint.
    pub fn has_any_ep(&self, app_id: GpAppId, device_id: u64) -> bool {
        self.entries
            .iter()
            .any(|e| e.occupied && e.app_id == app_id && e.device_id == device_id)
    }

    /// Iterate over all occupied `(app_id, device_id, last_fc)` replay entries.
    pub fn iter_entries(&self) -> impl Iterator<Item = (GpAppId, u64, u32)> + '_ {
        self.entries
            .iter()
            .filter(|e| e.occupied)
            .map(|e| (e.app_id, e.device_id, e.last_fc))
    }

    /// Iterate over all occupied `(app_id, device_id, endpoint, last_fc)` replay entries
    /// for NV snapshot export.
    pub fn iter_entries_with_ep(&self) -> impl Iterator<Item = (GpAppId, u64, u8, u32)> + '_ {
        self.entries
            .iter()
            .filter(|e| e.occupied)
            .map(|e| (e.app_id, e.device_id, e.endpoint, e.last_fc))
    }

    /// Seed (or advance without regressing) the last accepted security frame counter for
    /// `(app_id, device_id)` (endpoint `0`) when restoring persisted state across reboot.
    pub fn seed_last_fc(&mut self, app_id: GpAppId, device_id: u64, last_fc: u32) {
        self.seed_last_fc_ep(app_id, device_id, 0, last_fc);
    }

    /// Seed (or advance without regressing) the last accepted security frame counter for
    /// `(app_id, device_id, endpoint)` when restoring persisted state across reboot.
    pub fn seed_last_fc_ep(&mut self, app_id: GpAppId, device_id: u64, endpoint: u8, last_fc: u32) {
        self.seed_last_fc_ep_with_key_type(app_id, device_id, endpoint, last_fc, false);
    }

    /// Seed (or advance without regressing) the last accepted security frame counter for
    /// `(app_id, device_id, endpoint)` with individual-key pinning metadata.
    pub fn seed_last_fc_ep_with_key_type(
        &mut self,
        app_id: GpAppId,
        device_id: u64,
        endpoint: u8,
        last_fc: u32,
        is_individual: bool,
    ) {
        let ep = Self::normalize_endpoint(app_id, endpoint);
        let mut first_free: Option<usize> = None;
        let mut oldest_shared: Option<(usize, u64)> = None;
        let mut oldest_any: Option<(usize, u64)> = None;

        for (i, entry) in self.entries.iter_mut().enumerate() {
            if entry.occupied {
                if entry.app_id == app_id && entry.device_id == device_id && entry.endpoint == ep {
                    if (!entry.is_individual && is_individual) || last_fc > entry.last_fc {
                        entry.last_fc = last_fc;
                    }
                    self.seq = self.seq.wrapping_add(1);
                    entry.lru_seq = self.seq;
                    entry.is_individual |= is_individual;
                    return;
                }
                if oldest_any.is_none_or(|(_, s)| entry.lru_seq < s) {
                    oldest_any = Some((i, entry.lru_seq));
                }
                if !entry.is_individual && oldest_shared.is_none_or(|(_, s)| entry.lru_seq < s) {
                    oldest_shared = Some((i, entry.lru_seq));
                }
            } else if first_free.is_none() {
                first_free = Some(i);
            }
        }

        let target = if let Some(idx) = first_free {
            idx
        } else if is_individual {
            oldest_shared.or(oldest_any).map_or(0, |(idx, _)| idx)
        } else if let Some((idx, _)) = oldest_shared {
            idx
        } else {
            return;
        };
        if !self.entries[target].occupied {
            self.count += 1;
        }
        self.seq = self.seq.wrapping_add(1);
        self.entries[target] = GpReplayEntry {
            app_id,
            device_id,
            endpoint: ep,
            last_fc,
            lru_seq: self.seq,
            occupied: true,
            is_individual,
        };
    }

    /// Remove a tracked device entry for `(app_id, device_id)` (endpoint `0`).
    /// Returns `true` if a matching entry was present and removed.
    pub fn remove(&mut self, app_id: GpAppId, device_id: u64) -> bool {
        self.remove_ep(app_id, device_id, 0)
    }

    /// Remove a tracked device entry for `(app_id, device_id, endpoint)` (e.g., on decommission).
    /// Returns `true` if a matching entry was present and removed.
    pub fn remove_ep(&mut self, app_id: GpAppId, device_id: u64, endpoint: u8) -> bool {
        let ep = Self::normalize_endpoint(app_id, endpoint);
        for entry in &mut self.entries {
            if entry.occupied
                && entry.app_id == app_id
                && entry.device_id == device_id
                && entry.endpoint == ep
            {
                entry.occupied = false;
                self.count -= 1;
                return true;
            }
        }
        false
    }

    /// Remove all tracked endpoint entries for `(app_id, device_id)` (e.g., on wildcard
    /// endpoint `0x00`/`0xFF` decommission or key rotation per `14-0563-19` §A.3.6.1.3).
    /// Returns `true` if at least one matching entry was present and removed.
    pub fn remove_all_ep(&mut self, app_id: GpAppId, device_id: u64) -> bool {
        let mut removed = false;
        for entry in &mut self.entries {
            if entry.occupied && entry.app_id == app_id && entry.device_id == device_id {
                entry.occupied = false;
                self.count -= 1;
                removed = true;
            }
        }
        removed
    }

    /// Return the number of currently tracked GP devices.
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Return `true` if no devices are tracked.
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }
}

#[derive(Clone, Copy, Debug)]
struct GpDuplicateEntry {
    app_id: GpAppId,
    device_id: u64,
    endpoint: u8,
    mac_seq: u8,
    expires_at_us: u64,
    lru_seq: u64,
    occupied: bool,
}

/// Fixed-capacity `#![no_std]` duplicate filter for unsecured (`SecurityLevel = 0b00`) Green Power
/// frames (`14-0563-19` §A.1.5.1.1 p. 44, §A.3.6.1.2 p. 182–183, §A.3.6.1.2.1 `gpDuplicateTimeout`
/// = 2 s p. 184).
///
/// Keys entries by `(app_id, device_id, endpoint)` (`endpoint = 0` for `GpAppId::SrcId`) and
/// rejects duplicate `mac_seq` receptions until `GP_DUPLICATE_TIMEOUT_US` (2 s) elapses.
#[derive(Clone, Debug)]
pub struct GpDuplicateTable {
    entries: [GpDuplicateEntry; GP_DUPLICATE_CAP],
    count: usize,
    seq: u64,
}

impl Default for GpDuplicateTable {
    fn default() -> Self {
        Self::new()
    }
}

impl GpDuplicateTable {
    /// Create a new empty Green Power duplicate filter table.
    pub const fn new() -> Self {
        Self {
            entries: [GpDuplicateEntry {
                app_id: GpAppId::SrcId,
                device_id: 0,
                endpoint: 0,
                mac_seq: 0,
                expires_at_us: 0,
                lru_seq: 0,
                occupied: false,
            }; GP_DUPLICATE_CAP],
            count: 0,
            seq: 0,
        }
    }

    /// Clear all tracked duplicate filter entries.
    pub fn clear(&mut self) {
        for entry in &mut self.entries {
            entry.occupied = false;
        }
        self.count = 0;
    }

    /// Check whether `(app_id, device_id, endpoint, mac_seq)` at `now_us` is a duplicate of a
    /// non-expired entry within `GP_DUPLICATE_TIMEOUT_US` (2 s). If not a duplicate, records the
    /// new `(mac_seq, now_us + GP_DUPLICATE_TIMEOUT_US)` and returns `false`.
    pub fn is_duplicate_and_record(
        &mut self,
        app_id: GpAppId,
        device_id: u64,
        endpoint: u8,
        mac_seq: u8,
        now_us: u64,
    ) -> bool {
        let ep = match app_id {
            GpAppId::SrcId => 0,
            GpAppId::Ieee => endpoint,
        };
        let mut first_free: Option<usize> = None;
        let mut oldest_idx = 0usize;
        let mut oldest_seq = u64::MAX;
        let mut matched_idx: Option<usize> = None;

        for (i, entry) in self.entries.iter_mut().enumerate() {
            if entry.occupied && now_us >= entry.expires_at_us {
                entry.occupied = false;
                self.count -= 1;
            }
            if entry.occupied {
                if entry.app_id == app_id
                    && entry.device_id == device_id
                    && entry.endpoint == ep
                    && entry.mac_seq == mac_seq
                {
                    matched_idx = Some(i);
                }
                if entry.lru_seq < oldest_seq {
                    oldest_seq = entry.lru_seq;
                    oldest_idx = i;
                }
            } else if first_free.is_none() {
                first_free = Some(i);
            }
        }

        if matched_idx.is_some() {
            return true;
        }

        let target = first_free.unwrap_or(oldest_idx);
        if !self.entries[target].occupied {
            self.count += 1;
        }
        self.seq = self.seq.wrapping_add(1);
        self.entries[target] = GpDuplicateEntry {
            app_id,
            device_id,
            endpoint: ep,
            mac_seq,
            expires_at_us: now_us.saturating_add(GP_DUPLICATE_TIMEOUT_US),
            lru_seq: self.seq,
            occupied: true,
        };
        false
    }

    /// Check an unsecured (`GpSecurityLevel::NoSecurity`) parsed [`GpFrame`] against the 2 s
    /// duplicate filter. Secured frames return `false` (they use [`GpReplayTable`] after CCM*
    /// verification).
    pub fn check_unsecured_frame(&mut self, frame: &GpFrame<'_>, mac_seq: u8, now_us: u64) -> bool {
        if frame.security_level != GpSecurityLevel::NoSecurity {
            return false;
        }
        let (device_id, endpoint) = match frame.app_id {
            GpAppId::SrcId => (u64::from(frame.src_id.unwrap_or(0)), 0),
            GpAppId::Ieee => (frame.src_ieee.unwrap_or(0), frame.endpoint.unwrap_or(0)),
        };
        self.is_duplicate_and_record(frame.app_id, device_id, endpoint, mac_seq, now_us)
    }

    /// Return the number of currently occupied entries (before lazy expiry).
    pub const fn len(&self) -> usize {
        self.count
    }

    /// Return `true` if no entries are currently occupied.
    pub const fn is_empty(&self) -> bool {
        self.count == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const GP_TEST_KEY: [u8; 16] = [
        0xC0, 0xC1, 0xC2, 0xC3, 0xC4, 0xC5, 0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xCB, 0xCC, 0xCD, 0xCE,
        0xCF,
    ];
    const GP_SRC_ID: u32 = 0x0102_0304;
    const GP_IEEE: u64 = 0x0015_8D00_0123_4567;

    #[test]
    fn gp_appid0_no_security_compact_and_extended_roundtrip() {
        // Compact Data header (no ext_fcf): b0 = 0x0C (type=0 Data, ver=3, auto_comm=0, ext=0)
        let frame = GpFrame {
            nwk_fcf: 0x0C,
            frame_type: GpFrameType::Data,
            auto_commissioning: false,
            ext_nwk_fcf_present: false,
            app_id: GpAppId::SrcId,
            security_level: GpSecurityLevel::NoSecurity,
            security_key: false,
            rx_after_tx: false,
            direction: GpDirection::FromZgpd,
            src_id: Some(GP_SRC_ID),
            src_ieee: None,
            endpoint: None,
            sec_frame_counter: None,
            payload_offset: 5,
            command_id: 0x22, // Toggle
            command_payload: &[0xAA, 0xBB],
            mic: None,
        };
        let mut wire = [0u8; 64];
        let len = encode_gp_frame_into(&frame, &mut wire).unwrap();
        assert_eq!(len, 1 + 4 + 1 + 2);
        assert_eq!(wire[0], 0x0C);

        let parsed = parse_gp_frame(&wire[..len], None).unwrap();
        assert_eq!(parsed, frame);

        let mut pt = [0u8; 32];
        let pt_len = decrypt_gp_frame_into(&wire[..len], &parsed, &GP_TEST_KEY, &mut pt).unwrap();
        assert_eq!(&pt[..pt_len], &[0x22, 0xAA, 0xBB]);
    }

    #[test]
    fn gp_maintenance_gpdf_roundtrip() {
        // Compact Maintenance GPDF (e.g., Channel Request 0xE3): [0x0D, 0xE3, ch]
        let frame = GpFrame {
            nwk_fcf: 0x0D,
            frame_type: GpFrameType::Maintenance,
            auto_commissioning: false,
            ext_nwk_fcf_present: false,
            app_id: GpAppId::SrcId,
            security_level: GpSecurityLevel::NoSecurity,
            security_key: false,
            rx_after_tx: false,
            direction: GpDirection::FromZgpd,
            src_id: None,
            src_ieee: None,
            endpoint: None,
            sec_frame_counter: None,
            payload_offset: 1,
            command_id: 0xE3, // Channel Request
            command_payload: &[0x0F],
            mic: None,
        };
        let mut wire = [0u8; 16];
        let len = encode_gp_frame_into(&frame, &mut wire).unwrap();
        assert_eq!(len, 3);
        assert_eq!(&wire[..len], &[0x0D, 0xE3, 0x0F]);

        let parsed = parse_gp_frame(&wire[..len], None).unwrap();
        assert_eq!(parsed, frame);

        let mut pt = [0u8; 16];
        let pt_len = decrypt_gp_frame_into(&wire[..len], &parsed, &GP_TEST_KEY, &mut pt).unwrap();
        assert_eq!(&pt[..pt_len], &[0xE3, 0x0F]);
    }

    #[test]
    fn gp_appid0_seclevel2_mic32_roundtrip_and_tamper_rejection() {
        let frame = GpFrame {
            nwk_fcf: 0x8C,
            frame_type: GpFrameType::Data,
            auto_commissioning: false,
            ext_nwk_fcf_present: true,
            app_id: GpAppId::SrcId,
            security_level: GpSecurityLevel::Full4ByteFc4ByteMic,
            security_key: true,
            rx_after_tx: false,
            direction: GpDirection::FromZgpd,
            src_id: Some(GP_SRC_ID),
            src_ieee: None,
            endpoint: None,
            sec_frame_counter: Some(0x0000_002A),
            payload_offset: 10,
            command_id: 0x20, // Off
            command_payload: &[0x11, 0x22, 0x33],
            mic: None,
        };

        let mut wire = [0u8; 64];
        let len = encrypt_gp_frame_into(&frame, &GP_TEST_KEY, &mut wire).unwrap();
        // 1 (nwk_fcf) + 1 (ext_fcf) + 4 (src_id) + 4 (fc) + 1 (cmd) + 3 (payload) + 4 (mic) = 18
        assert_eq!(len, 18);

        // Verify payload is in the clear for SecLevel 2
        assert_eq!(&wire[10..14], &[0x20, 0x11, 0x22, 0x33]);

        // Verify GP §A.1.5.4.3 nonce layout for AppId 0 FromZgpd
        let nonce = build_gp_nonce(
            GpAppId::SrcId,
            GpDirection::FromZgpd,
            Some(GP_SRC_ID),
            None,
            0x2A,
        )
        .unwrap();
        assert_eq!(&nonce[0..4], &GP_SRC_ID.to_le_bytes());
        assert_eq!(&nonce[4..8], &GP_SRC_ID.to_le_bytes());
        assert_eq!(&nonce[8..12], &0x2Au32.to_le_bytes());
        assert_eq!(nonce[12], 0x05);

        let parsed = parse_gp_frame(&wire[..len], None).unwrap();
        assert_eq!(parsed.security_level, GpSecurityLevel::Full4ByteFc4ByteMic);
        assert_eq!(parsed.sec_frame_counter, Some(0x2A));
        assert_eq!(parsed.command_id, 0x20);
        assert_eq!(parsed.command_payload, &[0x11, 0x22, 0x33]);

        let mut pt = [0u8; 32];
        let pt_len = decrypt_gp_frame_into(&wire[..len], &parsed, &GP_TEST_KEY, &mut pt).unwrap();
        assert_eq!(&pt[..pt_len], &[0x20, 0x11, 0x22, 0x33]);

        // Tamper payload byte -> AuthFailed
        let mut bad = wire;
        bad[11] ^= 0x01;
        let bad_parsed = parse_gp_frame(&bad[..len], None).unwrap();
        assert_eq!(
            decrypt_gp_frame_into(&bad[..len], &bad_parsed, &GP_TEST_KEY, &mut pt),
            Err(GpError::Crypto(CcmError::AuthFailed))
        );

        // Tamper header byte -> AuthFailed
        let mut bad_hdr = wire;
        bad_hdr[2] ^= 0x80;
        let bad_hdr_parsed = parse_gp_frame(&bad_hdr[..len], None).unwrap();
        assert_eq!(
            decrypt_gp_frame_into(&bad_hdr[..len], &bad_hdr_parsed, &GP_TEST_KEY, &mut pt),
            Err(GpError::Crypto(CcmError::AuthFailed))
        );
    }

    #[test]
    fn gp_appid0_seclevel3_enc_mic32_both_directions_and_tamper() {
        for direction in [GpDirection::FromZgpd, GpDirection::ToZgpd] {
            let frame = GpFrame {
                nwk_fcf: 0x8C,
                frame_type: GpFrameType::Data,
                auto_commissioning: false,
                ext_nwk_fcf_present: true,
                app_id: GpAppId::SrcId,
                security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
                security_key: false,
                rx_after_tx: direction == GpDirection::FromZgpd,
                direction,
                src_id: Some(GP_SRC_ID),
                src_ieee: None,
                endpoint: None,
                sec_frame_counter: Some(0x1122_3344),
                payload_offset: 10,
                command_id: 0xE0, // Commissioning
                command_payload: &[0xDE, 0xAD, 0xBE, 0xEF],
                mic: None,
            };

            let mut wire = [0u8; 64];
            let len = encrypt_gp_frame_into(&frame, &GP_TEST_KEY, &mut wire).unwrap();
            assert_eq!(len, 10 + 5 + 4);

            // Ciphertext must differ from plaintext
            assert_ne!(&wire[10..15], &[0xE0, 0xDE, 0xAD, 0xBE, 0xEF]);

            // Verify ToZgpd nonce has zeroed first 4 bytes per GP §A.1.5.4.3
            let nonce = build_gp_nonce(
                GpAppId::SrcId,
                direction,
                Some(GP_SRC_ID),
                None,
                0x1122_3344,
            )
            .unwrap();
            if direction == GpDirection::ToZgpd {
                assert_eq!(&nonce[0..4], &[0, 0, 0, 0]);
                assert_eq!(&nonce[4..8], &GP_SRC_ID.to_le_bytes());
            } else {
                assert_eq!(&nonce[0..4], &GP_SRC_ID.to_le_bytes());
                assert_eq!(&nonce[4..8], &GP_SRC_ID.to_le_bytes());
            }
            assert_eq!(nonce[12], 0x05);

            let parsed = parse_gp_frame(&wire[..len], None).unwrap();
            assert_eq!(parsed.direction, direction);
            assert_eq!(
                parsed.security_level,
                GpSecurityLevel::Encrypted4ByteFc4ByteMic
            );

            let mut pt = [0u8; 32];
            let pt_len =
                decrypt_gp_frame_into(&wire[..len], &parsed, &GP_TEST_KEY, &mut pt).unwrap();
            assert_eq!(&pt[..pt_len], &[0xE0, 0xDE, 0xAD, 0xBE, 0xEF]);

            // Tamper MIC -> AuthFailed and output buffer zeroized
            let mut bad_mic = wire;
            bad_mic[len - 1] ^= 0x01;
            let bad_parsed = parse_gp_frame(&bad_mic[..len], None).unwrap();
            let mut out_buf = [0xAAu8; 16];
            assert_eq!(
                decrypt_gp_frame_into(&bad_mic[..len], &bad_parsed, &GP_TEST_KEY, &mut out_buf),
                Err(GpError::Crypto(CcmError::AuthFailed))
            );
            assert_eq!(&out_buf[..5], &[0u8; 5]);

            // Wrong key -> AuthFailed
            let mut wrong_key = GP_TEST_KEY;
            wrong_key[15] ^= 0xFF;
            assert_eq!(
                decrypt_gp_frame_into(&wire[..len], &parsed, &wrong_key, &mut out_buf),
                Err(GpError::Crypto(CcmError::AuthFailed))
            );
        }
    }

    #[test]
    fn gp_appid2_ieee_seclevel3_roundtrip_and_missing_ieee_rejection() {
        let frame = GpFrame {
            nwk_fcf: 0xCC,
            frame_type: GpFrameType::Data,
            auto_commissioning: true,
            ext_nwk_fcf_present: true,
            app_id: GpAppId::Ieee,
            security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
            security_key: true,
            rx_after_tx: false,
            direction: GpDirection::FromZgpd,
            src_id: None,
            src_ieee: Some(GP_IEEE),
            endpoint: Some(0x01),
            sec_frame_counter: Some(0x0000_0001),
            payload_offset: 7,
            command_id: 0x21, // On
            command_payload: &[0x42],
            mic: None,
        };

        let mut wire = [0u8; 64];
        let len = encrypt_gp_frame_into(&frame, &GP_TEST_KEY, &mut wire).unwrap();
        // 1 (nwk_fcf) + 1 (ext_fcf) + 1 (ep) + 4 (fc) + 2 (body) + 4 (mic) = 13
        assert_eq!(len, 13);
        assert_eq!(wire[0], 0xCC);

        // Missing MAC IEEE -> error
        assert_eq!(
            parse_gp_frame(&wire[..len], None),
            Err(GpError::MissingMacSrcIeee)
        );

        let parsed = parse_gp_frame(&wire[..len], Some(GP_IEEE)).unwrap();
        assert!(parsed.auto_commissioning);
        assert_eq!(parsed.app_id, GpAppId::Ieee);
        assert_eq!(parsed.src_ieee, Some(GP_IEEE));
        assert_eq!(parsed.endpoint, Some(0x01));

        let mut pt = [0u8; 16];
        let pt_len = decrypt_gp_frame_into(&wire[..len], &parsed, &GP_TEST_KEY, &mut pt).unwrap();
        assert_eq!(&pt[..pt_len], &[0x21, 0x42]);
    }

    #[test]
    fn gp_replay_table_enforces_strict_monotonicity_and_bounded_capacity() {
        let mut table = GpReplayTable::new();
        assert!(table.is_empty());

        // First frame with fc=0 accepted
        assert_eq!(table.check_and_update(GpAppId::SrcId, 0x1001, 0), Ok(()));
        // Equal fc=0 rejected
        assert_eq!(
            table.check_and_update(GpAppId::SrcId, 0x1001, 0),
            Err(GpError::ReplayDetected)
        );
        // Strictly higher fc=5 accepted
        assert_eq!(table.check_and_update(GpAppId::SrcId, 0x1001, 5), Ok(()));
        // Lower fc=4 and equal fc=5 rejected
        assert_eq!(
            table.check_and_update(GpAppId::SrcId, 0x1001, 4),
            Err(GpError::ReplayDetected)
        );
        assert_eq!(
            table.check_and_update(GpAppId::SrcId, 0x1001, 5),
            Err(GpError::ReplayDetected)
        );

        // Same numeric ID under different AppId is tracked independently
        assert_eq!(table.check_and_update(GpAppId::Ieee, 0x1001, 1), Ok(()));
        assert_eq!(table.len(), 2);

        // Fill beyond GP_REPLAY_CAP: table remains strictly bounded at GP_REPLAY_CAP
        for i in 0..(GP_REPLAY_CAP as u64 + 10) {
            assert_eq!(
                table.check_and_update(GpAppId::SrcId, 0x2000 + i, 1),
                Ok(())
            );
        }
        assert_eq!(table.len(), GP_REPLAY_CAP);
    }

    #[test]
    fn gp_parse_rejects_invalid_fcf_and_reserved_sec_level() {
        // Non-GP FCF (e.g. Inter-PAN 0x0B)
        assert_eq!(
            parse_gp_frame(&[0x0B, 0x00, 0x01, 0x02, 0x03, 0x04, 0x22], None),
            Err(GpError::InvalidNwkFrameControl(0x0B))
        );
        // Reserved GP frame types 2 (0x0E) and 3 (0x0F) rejected per 14-0563 §A.1.4.1.1
        assert_eq!(
            parse_gp_frame(&[0x0E, 0x01, 0x02, 0x03, 0x04, 0x22], None),
            Err(GpError::InvalidNwkFrameControl(0x0E))
        );
        assert_eq!(
            parse_gp_frame(&[0x0F, 0x01, 0x02, 0x03, 0x04, 0x22], None),
            Err(GpError::InvalidNwkFrameControl(0x0F))
        );
        // Non-GP 4-bit protocol version (bits 2..=5 = 0b0111 = 7 -> 0x1C) rejected
        assert_eq!(
            parse_gp_frame(&[0x1C, 0x01, 0x02, 0x03, 0x04, 0x22], None),
            Err(GpError::InvalidNwkFrameControl(0x1C))
        );
        // Reserved SecLevel 1 (ext_fcf = 0b0000_1000 = 0x08)
        assert_eq!(
            parse_gp_frame(&[0x8C, 0x08, 0x01, 0x02, 0x03, 0x04, 0x22], None),
            Err(GpError::InvalidSecurityLevel(1))
        );
    }

    #[test]
    fn gp_encrypt_error_does_not_leak_plaintext_into_out_buffer() {
        // Missing src_ieee for AppId::Ieee with SecLevel 3 must fail before writing plaintext.
        let frame = GpFrame {
            nwk_fcf: 0x8C,
            frame_type: GpFrameType::Data,
            auto_commissioning: false,
            ext_nwk_fcf_present: true,
            app_id: GpAppId::Ieee,
            security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
            security_key: true,
            rx_after_tx: false,
            direction: GpDirection::FromZgpd,
            src_id: None,
            src_ieee: None,
            endpoint: Some(0x01),
            sec_frame_counter: Some(1),
            payload_offset: 7,
            command_id: 0x21,
            command_payload: &[0xDE, 0xAD, 0xBE, 0xEF],
            mic: None,
        };
        let mut out = [0xAAu8; 32];
        assert_eq!(
            encrypt_gp_frame_into(&frame, &GP_TEST_KEY, &mut out),
            Err(GpError::MissingMacSrcIeee)
        );
        assert_eq!(out, [0xAAu8; 32]);
    }

    #[test]
    fn gp_appid2_ieee_to_zgpd_uses_0xc5_nonce_and_roundtrips() {
        let ieee = 0x0015_8D00_1122_3344u64;
        let fc = 0x0000_0042u32;
        let nonce_from =
            build_gp_nonce(GpAppId::Ieee, GpDirection::FromZgpd, None, Some(ieee), fc).unwrap();
        let nonce_to =
            build_gp_nonce(GpAppId::Ieee, GpDirection::ToZgpd, None, Some(ieee), fc).unwrap();
        assert_eq!(nonce_from[12], GP_CCM_SECURITY_CONTROL);
        assert_eq!(nonce_to[12], GP_CCM_SECURITY_CONTROL_IEEE_TO_ZGPD);
        assert_eq!(nonce_to[12], 0xC5);
        assert_ne!(nonce_from, nonce_to);

        let frame = GpFrame {
            nwk_fcf: 0x8C,
            frame_type: GpFrameType::Data,
            auto_commissioning: false,
            ext_nwk_fcf_present: true,
            app_id: GpAppId::Ieee,
            security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
            security_key: true,
            rx_after_tx: false,
            direction: GpDirection::ToZgpd,
            src_id: None,
            src_ieee: Some(ieee),
            endpoint: Some(0x02),
            sec_frame_counter: Some(fc),
            payload_offset: 7,
            command_id: 0xF0,
            command_payload: &[0x11, 0x22, 0x33],
            mic: None,
        };
        let mut wire = [0u8; 64];
        let wire_len = encrypt_gp_frame_into(&frame, &GP_TEST_KEY, &mut wire).unwrap();

        let parsed = parse_gp_frame(&wire[..wire_len], Some(ieee)).unwrap();
        assert_eq!(parsed.app_id, GpAppId::Ieee);
        assert_eq!(parsed.direction, GpDirection::ToZgpd);
        let mut pt = [0u8; 32];
        let pt_len =
            decrypt_gp_frame_into(&wire[..wire_len], &parsed, &GP_TEST_KEY, &mut pt).unwrap();
        assert_eq!(&pt[..pt_len], &[0xF0, 0x11, 0x22, 0x33]);
    }

    #[test]
    fn gp_parse_rejects_nonzero_security_level_on_maintenance_gpdf() {
        // Maintenance GPDF (frame_type = 1, proto_ver = 3, ext = 1 -> 0x8D) must be rejected
        // whenever ExtNWKFCF is present per ZGP 14-0563-19 §A.1.4.1.1.
        assert_eq!(
            parse_gp_frame(&[0x8D, 0x00, 0xE3, 0x01, 0x02], None),
            Err(GpError::InvalidNwkFrameControl(0x8D))
        );
        assert_eq!(
            parse_gp_frame(&[0x8D, 0x10, 0xE3, 0x01, 0x02], None),
            Err(GpError::InvalidNwkFrameControl(0x8D))
        );
        assert_eq!(
            parse_gp_frame(&[0x8D, 0x18, 0xE3, 0x01, 0x02], None),
            Err(GpError::InvalidNwkFrameControl(0x8D))
        );
    }

    #[test]
    fn round6_gp_replay_table_get_and_seed_last_fc() {
        let mut table = GpReplayTable::new();
        assert_eq!(table.get_last_fc(GpAppId::SrcId, 0x1234_5678), None);

        table.seed_last_fc(GpAppId::SrcId, 0x1234_5678, 500);
        assert_eq!(table.get_last_fc(GpAppId::SrcId, 0x1234_5678), Some(500));
        assert_eq!(table.len(), 1);

        // Seeding a lower counter must not regress existing last_fc.
        table.seed_last_fc(GpAppId::SrcId, 0x1234_5678, 100);
        assert_eq!(table.get_last_fc(GpAppId::SrcId, 0x1234_5678), Some(500));

        // Replays <= 500 are rejected; 501 is accepted and updates last_fc.
        assert_eq!(
            table.check_and_update(GpAppId::SrcId, 0x1234_5678, 500),
            Err(GpError::ReplayDetected)
        );
        table
            .check_and_update(GpAppId::SrcId, 0x1234_5678, 501)
            .unwrap();
        assert_eq!(table.get_last_fc(GpAppId::SrcId, 0x1234_5678), Some(501));

        // Seeding a higher value advances last_fc.
        table.seed_last_fc(GpAppId::SrcId, 0x1234_5678, 999);
        assert_eq!(table.get_last_fc(GpAppId::SrcId, 0x1234_5678), Some(999));
    }

    #[test]
    fn round8_gp_replay_table_remove_returns_bool() {
        let mut table = GpReplayTable::new();
        assert!(!table.remove(GpAppId::SrcId, 0x1234_5678));
        table
            .check_and_update(GpAppId::SrcId, 0x1234_5678, 10)
            .unwrap();
        assert!(table.remove(GpAppId::SrcId, 0x1234_5678));
        assert!(table.is_empty());
        assert!(!table.remove(GpAppId::SrcId, 0x1234_5678));
    }

    #[test]
    fn r1_a7_gp_replay_remove_all_ep_clears_all_endpoints_for_device() {
        let mut table = GpReplayTable::new();
        let ieee1 = 0x0015_8D00_1111_0001u64;
        let ieee2 = 0x0015_8D00_1111_0002u64;
        table
            .check_and_update_ep(GpAppId::Ieee, ieee1, 1, 10)
            .unwrap();
        table
            .check_and_update_ep(GpAppId::Ieee, ieee1, 2, 20)
            .unwrap();
        table
            .check_and_update_ep(GpAppId::Ieee, ieee2, 1, 30)
            .unwrap();
        assert_eq!(table.len(), 3);

        assert!(table.remove_all_ep(GpAppId::Ieee, ieee1));
        assert_eq!(table.get_last_fc_ep(GpAppId::Ieee, ieee1, 1), None);
        assert_eq!(table.get_last_fc_ep(GpAppId::Ieee, ieee1, 2), None);
        assert_eq!(table.get_last_fc_ep(GpAppId::Ieee, ieee2, 1), Some(30));
        assert_eq!(table.len(), 1);
        assert!(!table.remove_all_ep(GpAppId::Ieee, ieee1));
    }

    #[test]
    fn r1_s10_gp_replay_shared_eviction_cannot_evict_individual_entries() {
        let mut table = GpReplayTable::new();
        // Fill 31 slots with individual-key entries and 1 slot with a shared-key entry.
        for i in 1..=31u64 {
            table
                .check_and_update_ep_with_key_type(GpAppId::SrcId, i, 0, 100, true)
                .unwrap();
        }
        table
            .check_and_update_ep_with_key_type(GpAppId::SrcId, 0xAA01, 0, 10, false)
            .unwrap();
        assert_eq!(table.len(), GP_REPLAY_CAP);

        // Inserting another shared-key entry must evict the shared entry (0xAA01), NOT any individual entry.
        table
            .check_and_update_ep_with_key_type(GpAppId::SrcId, 0xAA02, 0, 10, false)
            .unwrap();
        assert_eq!(table.get_last_fc(GpAppId::SrcId, 0xAA01), None);
        assert_eq!(table.get_last_fc(GpAppId::SrcId, 0xAA02), Some(10));
        for i in 1..=31u64 {
            assert_eq!(table.get_last_fc(GpAppId::SrcId, i), Some(100));
        }

        // Fill all 32 slots with individual-key entries -> shared-key insertion must fail without evicting.
        table
            .check_and_update_ep_with_key_type(GpAppId::SrcId, 32, 0, 100, true)
            .unwrap();
        assert_eq!(table.get_last_fc(GpAppId::SrcId, 0xAA02), None);
        assert_eq!(
            table.check_and_update_ep_with_key_type(GpAppId::SrcId, 0xAA03, 0, 10, false),
            Err(GpError::ReplayDetected)
        );
        for i in 1..=32u64 {
            assert_eq!(table.get_last_fc(GpAppId::SrcId, i), Some(100));
        }
    }
}
