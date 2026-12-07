//! OpenThread Spinel Multi-IID protocol & HDLC-Lite framing (`#![no_std]`).
//!
//! Supports:
//! - Multi-IID Spinel header (`Thread = 0`, `Zigbee = 1`, `Control = 2`, `Reserved = 3`)
//! - Packed unsigned 21-bit integer (`uint21`) codec
//! - Standard Spinel commands & properties plus [`SpinelCmd::SoftResetIid`]
//! - RFC 1662 / OpenThread HDLC-Lite encoder and streaming [`HdlcDecoder`]

use crate::crc::{
    crc16_ccitt_update_slice, hdlc_fcs, hdlc_fcs_update, HDLC_FCS_GOOD, HDLC_FCS_INIT,
};

/// Maximum value representable in Spinel packed `uint21` (`2^21 - 1`).
pub const MAX_UINT21: u32 = 0x001F_FFFF;

/// HDLC-Lite frame delimiter flag (`0x7E`).
pub const HDLC_FLAG: u8 = 0x7E;
/// HDLC-Lite escape octet (`0x7D`).
pub const HDLC_ESCAPE: u8 = 0x7D;
/// XON control byte escaped by OpenThread HDLC-Lite (`0x11`).
pub const HDLC_XON: u8 = 0x11;
/// XOFF control byte escaped by OpenThread HDLC-Lite (`0x13`).
pub const HDLC_XOFF: u8 = 0x13;
/// Vendor-specific control byte escaped by OpenThread HDLC-Lite (`0xF8`).
pub const HDLC_VENDOR: u8 = 0xF8;
/// XOR mask applied to escaped octets (`0x20`).
pub const HDLC_ESCAPE_XOR: u8 = 0x20;

/// Spinel header flag bits (`10xx_xxxx`).
pub const SPINEL_HEADER_FLAG: u8 = 0x80;

/// Errors returned by Spinel or HDLC-Lite encoding/decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpinelError {
    /// Input truncated before expected field completed.
    TooShort,
    /// Output buffer too small.
    BufferTooSmall,
    /// Invalid Spinel header flag bits (top 2 bits must be `0b10`).
    InvalidHeader,
    /// Value exceeds 21-bit packed integer range (`> 0x1F_FFFF`) or malformed varint.
    InvalidUint21,
    /// Unrecognized Spinel command ID.
    UnknownCmd(u32),
    /// HDLC frame exceeded decoder capacity.
    FrameTooLong,
    /// HDLC-Lite PPP FCS-16 verification failed.
    InvalidFcs,
    /// Truncated or invalid HDLC escape sequence.
    InvalidEscape,
}

impl core::fmt::Display for SpinelError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TooShort => f.write_str("Spinel frame too short"),
            Self::BufferTooSmall => f.write_str("output buffer too small for Spinel frame"),
            Self::InvalidHeader => f.write_str("invalid Spinel header flags"),
            Self::InvalidUint21 => f.write_str("invalid Spinel packed uint21"),
            Self::UnknownCmd(id) => write!(f, "unknown Spinel command ID {id:#x}"),
            Self::FrameTooLong => f.write_str("HDLC frame exceeds decoder capacity"),
            Self::InvalidFcs => f.write_str("HDLC-Lite FCS-16 mismatch"),
            Self::InvalidEscape => f.write_str("invalid HDLC escape sequence"),
        }
    }
}

impl core::error::Error for SpinelError {}

/// Multi-IID Spinel Interface Identifier (2 bits in header bits 4..6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Iid {
    Thread = 0,
    Zigbee = 1,
    Control = 2,
    Reserved = 3,
}

impl Iid {
    pub const fn from_u8(v: u8) -> Self {
        match v & 0x03 {
            0 => Self::Thread,
            1 => Self::Zigbee,
            2 => Self::Control,
            _ => Self::Reserved,
        }
    }
}

/// Decoded 1-byte Spinel header (`FLG=0b10 | IID(2b) | TID(4b)`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpinelHeader {
    pub iid: Iid,
    pub tid: u8,
}

impl SpinelHeader {
    pub const fn new(iid: Iid, tid: u8) -> Self {
        Self {
            iid,
            tid: tid & 0x0F,
        }
    }

    pub const fn to_byte(self) -> u8 {
        SPINEL_HEADER_FLAG | ((self.iid as u8) << 4) | (self.tid & 0x0F)
    }

    pub const fn from_byte(b: u8) -> Result<Self, SpinelError> {
        if (b & 0xC0) != SPINEL_HEADER_FLAG {
            return Err(SpinelError::InvalidHeader);
        }
        Ok(Self {
            iid: Iid::from_u8((b >> 4) & 0x03),
            tid: b & 0x0F,
        })
    }
}

/// Spinel Command IDs (OpenThread `spinel.h` + Open-MultiPAN vendor extension).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum SpinelCmd {
    Noop = 0,
    Reset = 1,
    PropValueGet = 2,
    PropValueSet = 3,
    PropValueInsert = 4,
    PropValueRemove = 5,
    PropValueIs = 6,
    PropValueInserted = 7,
    PropValueRemoved = 8,
    /// Vendor command (`0x3C00` range) to soft-reset a single IID without resetting the other stack.
    SoftResetIid = 0x3C00,
}

impl SpinelCmd {
    pub const fn from_u32(v: u32) -> Result<Self, SpinelError> {
        match v {
            0 => Ok(Self::Noop),
            1 => Ok(Self::Reset),
            2 => Ok(Self::PropValueGet),
            3 => Ok(Self::PropValueSet),
            4 => Ok(Self::PropValueInsert),
            5 => Ok(Self::PropValueRemove),
            6 => Ok(Self::PropValueIs),
            7 => Ok(Self::PropValueInserted),
            8 => Ok(Self::PropValueRemoved),
            0x3C00 => Ok(Self::SoftResetIid),
            _ => Err(SpinelError::UnknownCmd(v)),
        }
    }

    pub const fn to_u32(self) -> u32 {
        self as u32
    }

    /// Whether this command is followed by a Spinel property ID.
    pub const fn has_prop(self) -> bool {
        matches!(
            self,
            Self::PropValueGet
                | Self::PropValueSet
                | Self::PropValueInsert
                | Self::PropValueRemove
                | Self::PropValueIs
                | Self::PropValueInserted
                | Self::PropValueRemoved
        )
    }
}

/// Spinel Property IDs (matching OpenThread `spinel.h`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SpinelProp {
    LastStatus,
    ProtocolVersion,
    NcpVersion,
    InterfaceType,
    Caps,
    /// `SPINEL_PROP_HWADDR` (`8` / `0x08`): factory/hardware IEEE EUI-64 (big-endian `E`).
    HwAddr,
    PhyEnabled,
    PhyChan,
    /// `SPINEL_PROP_PHY_CHAN_SUPPORTED` (`34` / `0x22`).
    PhyChanSupported,
    /// `SPINEL_PROP_PHY_CCA_THRESHOLD` (`36` / `0x24`).
    PhyCcaThreshold,
    PhyTxPower,
    /// `SPINEL_PROP_PHY_RSSI` (`38` / `0x26`).
    PhyRssi,
    /// `SPINEL_PROP_PHY_RX_SENSITIVITY` (`39` / `0x27`).
    PhyRxSensitivity,
    /// `SPINEL_PROP_PHY_CHAN_PREFERRED` (`41` / `0x29`).
    PhyChanPreferred,
    /// `SPINEL_PROP_PHY_REGION_CODE` (`44` / `0x2C`).
    PhyRegionCode,
    /// `SPINEL_PROP_MAC_SCAN_STATE` (`48` / `0x30`): MAC scan state (`0 = IDLE`, `1 = BEACON`, `2 = ENERGY`, `3 = DISCOVER`).
    MacScanState,
    /// `SPINEL_PROP_MAC_SCAN_MASK` (`49` / `0x31`): channel list (`A(C)`) for MAC scan.
    MacScanMask,
    /// `SPINEL_PROP_MAC_SCAN_PERIOD` (`50` / `0x32`): scan duration per channel in ms (`S`: `u16 LE`).
    MacScanPeriod,
    Mac154Laddr,
    Mac154Saddr,
    Mac154PanId,
    /// `SPINEL_PROP_MAC_RAW_STREAM_ENABLED` (`55` / `0x37`).
    MacRawStreamEnabled,
    /// `SPINEL_PROP_MAC_PROMISCUOUS_MODE` (`56` / `0x38`).
    MacPromiscuousMode,
    /// `SPINEL_PROP_MAC_RX_ON_WHEN_IDLE` (`59` / `0x3B`).
    MacRxOnWhenIdle,
    /// `SPINEL_PROP_MAC_RX_AT` (`61` / `0x3D`, `SPINEL_PROP_MAC__BEGIN + 13`):
    /// upstream `RadioSpinel::ReceiveAt` (`XLC`: `when_us: u64 LE`, `duration_us: u32 LE`, `channel: u8`).
    MacRxAt,
    MacSrcMatchEnabled,
    MacSrcMatchShortEntries,
    MacSrcMatchExtEntries,
    /// `SPINEL_PROP_RADIO_CAPS` (`4619` / `0x120B`): OpenThread `OT_RADIO_CAPS_*` bitmask (`i`).
    RadioCaps,
    StreamRaw,
    /// `SPINEL_PROP_RCP_MAC_KEY` (`2048` / `0x0800`).
    RcpMacKey,
    /// `SPINEL_PROP_RCP_MAC_FRAME_COUNTER` (`2049` / `0x0801`).
    RcpMacFrameCounter,
    /// `SPINEL_PROP_RCP_TIMESTAMP` (`2050` / `0x0802`).
    RcpTimestamp,
    /// `SPINEL_PROP_RCP_CSL_ACCURACY` (`2052` / `0x0804`).
    RcpCslAccuracy,
    /// `SPINEL_PROP_RCP_CSL_UNCERTAINTY` (`2053` / `0x0805`).
    RcpCslUncertainty,
    /// `SPINEL_PROP_RCP_API_VERSION` (`176` / `0xB0`).
    RcpApiVersion,
    /// `SPINEL_PROP_RCP_MIN_HOST_API_VERSION` (`177` / `0xB1`).
    RcpMinHostApiVersion,
    /// `SPINEL_PROP_THREAD_CHILD_COUNT_MAX` (`0x150C`).
    MaxChildren,
    /// `SPINEL_PROP_THREAD_CSL_PERIOD` (`0x1529`, `SPINEL_PROP_THREAD_EXT__BEGIN + 41`):
    /// CSL period in microseconds (`L`: `u32 LE`, multiple of 160; `0` disables CSL).
    ThreadCslPeriod,
    /// `SPINEL_PROP_THREAD_CSL_TIMEOUT` (`0x152A`, `SPINEL_PROP_THREAD_EXT__BEGIN + 42`):
    /// CSL timeout in seconds (`L`: `u32 LE`).
    ThreadCslTimeout,
    /// `SPINEL_PROP_THREAD_CSL_CHANNEL` (`0x152B`, `SPINEL_PROP_THREAD_EXT__BEGIN + 43`):
    /// CSL receive channel (`C`: `u8`, `0` = Thread network channel or `11..=26`).
    ThreadCslChannel,
    /// Vendor property (`0x3C10`): configure MAC security key
    /// (`[key_index: u8, key: [u8; 16], initial_fc: u32 LE]`, 21 bytes; empty clears key).
    MacSecurityKey,
    /// Vendor property (`0x3C11`): configure Thread CSL
    /// (`[csl_period: u16 LE, csl_phase_ref_us: u64 LE]`, 10 bytes).
    MacCslConfig,
    /// Vendor property (`0x3C12`): reserve a Thread CSL window
    /// (`[start_us: u64 LE, end_us: u64 LE]`, 16 bytes; empty clears windows).
    MacCslWindowReserve,
    /// Vendor property (`0x3C13`): scheduled TX
    /// (`[tx_time_us: u64 LE, priority: u8 (0=Normal, 1=High), psdu_with_fcs..]`).
    StreamRawScheduled,
    /// Vendor property (`0x3C14`): RCP `otPlatRadioEnableCsl` control
    /// (`[csl_period: u16 LE]` in units of 10 symbols = 160 us, or
    /// `[csl_period: u16 LE, short_addr: u16 LE, ext_addr: E (8 bytes BE)]`; `0` disables CSL).
    RcpEnableCsl,
    /// Vendor property (`0x3C15`): RCP `otPlatRadioUpdateCslSampleTime` control
    /// (`[csl_sample_time_us: u32 LE]`, 4 bytes).
    RcpUpdateCslSampleTime,
    /// Any unrecognized Spinel property ID, preserved so the RCP can reply with
    /// `SPINEL_STATUS_UNIMPLEMENTED` instead of dropping the frame.
    Unknown(u32),
}

impl SpinelProp {
    pub const fn from_u32(v: u32) -> Self {
        match v {
            0 => Self::LastStatus,
            1 => Self::ProtocolVersion,
            2 => Self::NcpVersion,
            3 => Self::InterfaceType,
            5 => Self::Caps,
            8 => Self::HwAddr,
            32 => Self::PhyEnabled,
            33 => Self::PhyChan,
            34 => Self::PhyChanSupported,
            36 => Self::PhyCcaThreshold,
            37 => Self::PhyTxPower,
            38 => Self::PhyRssi,
            39 => Self::PhyRxSensitivity,
            41 => Self::PhyChanPreferred,
            44 => Self::PhyRegionCode,
            48 => Self::MacScanState,
            49 => Self::MacScanMask,
            50 => Self::MacScanPeriod,
            52 => Self::Mac154Laddr,
            53 => Self::Mac154Saddr,
            54 => Self::Mac154PanId,
            55 => Self::MacRawStreamEnabled,
            56 => Self::MacPromiscuousMode,
            59 => Self::MacRxOnWhenIdle,
            61 => Self::MacRxAt,
            0x1303 => Self::MacSrcMatchEnabled,
            0x1304 => Self::MacSrcMatchShortEntries,
            0x1305 => Self::MacSrcMatchExtEntries,
            176 => Self::RcpApiVersion,
            177 => Self::RcpMinHostApiVersion,
            113 => Self::StreamRaw,
            0x0800 => Self::RcpMacKey,
            0x0801 => Self::RcpMacFrameCounter,
            0x0802 => Self::RcpTimestamp,
            0x0804 => Self::RcpCslAccuracy,
            0x0805 => Self::RcpCslUncertainty,
            0x120B => Self::RadioCaps,
            0x150C => Self::MaxChildren,
            0x1529 => Self::ThreadCslPeriod,
            0x152A => Self::ThreadCslTimeout,
            0x152B => Self::ThreadCslChannel,
            0x3C10 => Self::MacSecurityKey,
            0x3C11 => Self::MacCslConfig,
            0x3C12 => Self::MacCslWindowReserve,
            0x3C13 => Self::StreamRawScheduled,
            0x3C14 => Self::RcpEnableCsl,
            0x3C15 => Self::RcpUpdateCslSampleTime,
            other => Self::Unknown(other),
        }
    }

    pub const fn to_u32(self) -> u32 {
        match self {
            Self::LastStatus => 0,
            Self::ProtocolVersion => 1,
            Self::NcpVersion => 2,
            Self::InterfaceType => 3,
            Self::Caps => 5,
            Self::HwAddr => 8,
            Self::PhyEnabled => 32,
            Self::PhyChan => 33,
            Self::PhyChanSupported => 34,
            Self::PhyCcaThreshold => 36,
            Self::PhyTxPower => 37,
            Self::PhyRssi => 38,
            Self::PhyRxSensitivity => 39,
            Self::PhyChanPreferred => 41,
            Self::PhyRegionCode => 44,
            Self::MacScanState => 48,
            Self::MacScanMask => 49,
            Self::MacScanPeriod => 50,
            Self::Mac154Laddr => 52,
            Self::Mac154Saddr => 53,
            Self::Mac154PanId => 54,
            Self::MacRawStreamEnabled => 55,
            Self::MacPromiscuousMode => 56,
            Self::MacRxOnWhenIdle => 59,
            Self::MacRxAt => 61,
            Self::MacSrcMatchEnabled => 0x1303,
            Self::MacSrcMatchShortEntries => 0x1304,
            Self::MacSrcMatchExtEntries => 0x1305,
            Self::RadioCaps => 0x120B,
            Self::StreamRaw => 113,
            Self::RcpMacKey => 0x0800,
            Self::RcpMacFrameCounter => 0x0801,
            Self::RcpTimestamp => 0x0802,
            Self::RcpCslAccuracy => 0x0804,
            Self::RcpCslUncertainty => 0x0805,
            Self::RcpApiVersion => 176,
            Self::RcpMinHostApiVersion => 177,
            Self::MaxChildren => 0x150C,
            Self::ThreadCslPeriod => 0x1529,
            Self::ThreadCslTimeout => 0x152A,
            Self::ThreadCslChannel => 0x152B,
            Self::MacSecurityKey => 0x3C10,
            Self::MacCslConfig => 0x3C11,
            Self::MacCslWindowReserve => 0x3C12,
            Self::StreamRawScheduled => 0x3C13,
            Self::RcpEnableCsl => 0x3C14,
            Self::RcpUpdateCslSampleTime => 0x3C15,
            Self::Unknown(v) => v,
        }
    }
}

/// OpenThread radio capability: ACK timeout (`OT_RADIO_CAPS_ACK_TIMEOUT`).
pub const RADIO_CAPS_ACK_TIMEOUT: u32 = 1 << 0;
/// OpenThread radio capability: energy scan (`OT_RADIO_CAPS_ENERGY_SCAN`).
pub const RADIO_CAPS_ENERGY_SCAN: u32 = 1 << 1;
/// OpenThread radio capability: transmit retries (`OT_RADIO_CAPS_TRANSMIT_RETRIES`).
pub const RADIO_CAPS_TRANSMIT_RETRIES: u32 = 1 << 2;
/// OpenThread radio capability: CSMA backoff (`OT_RADIO_CAPS_CSMA_BACKOFF`).
pub const RADIO_CAPS_CSMA_BACKOFF: u32 = 1 << 3;
/// OpenThread radio capability: sleep-to-TX (`OT_RADIO_CAPS_SLEEP_TO_TX`).
pub const RADIO_CAPS_SLEEP_TO_TX: u32 = 1 << 4;
/// OpenThread radio capability: transmit security (`OT_RADIO_CAPS_TRANSMIT_SEC`).
pub const RADIO_CAPS_TRANSMIT_SEC: u32 = 1 << 5;
/// OpenThread radio capability: scheduled transmit timing (`OT_RADIO_CAPS_TRANSMIT_TIMING`).
pub const RADIO_CAPS_TRANSMIT_TIMING: u32 = 1 << 6;
/// OpenThread radio capability: scheduled receive timing (`OT_RADIO_CAPS_RECEIVE_TIMING`).
pub const RADIO_CAPS_RECEIVE_TIMING: u32 = 1 << 7;
/// OpenThread radio capability: RX-on-when-idle (`OT_RADIO_CAPS_RX_ON_WHEN_IDLE`).
pub const RADIO_CAPS_RX_ON_WHEN_IDLE: u32 = 1 << 8;

/// Encodes an IEEE 802.15.4 EUI-64 extended address in Spinel `E` big-endian byte order.
#[inline]
pub const fn encode_eui64_be(addr: u64) -> [u8; 8] {
    addr.to_be_bytes()
}

/// Decodes an IEEE 802.15.4 EUI-64 extended address from Spinel `E` big-endian byte order.
///
/// Returns [`SpinelError::TooShort`] if `data.len() != 8`.
#[inline]
pub fn decode_eui64_be(data: &[u8]) -> Result<u64, SpinelError> {
    let bytes: [u8; 8] = data.try_into().map_err(|_| SpinelError::TooShort)?;
    Ok(u64::from_be_bytes(bytes))
}

/// Spinel `PROP_STREAM_RAW` RX metadata flag: packet was transmitted (loopback).
pub const SPINEL_MD_FLAG_TX: u16 = 0x0001;
/// Spinel `PROP_STREAM_RAW` RX metadata flag: FCS verification failed.
pub const SPINEL_MD_FLAG_BAD_FCS: u16 = 0x0004;
/// Spinel `PROP_STREAM_RAW` RX metadata flag: duplicate frame.
pub const SPINEL_MD_FLAG_DUPE: u16 = 0x0008;
/// Spinel `PROP_STREAM_RAW` RX metadata flag: ACK was sent with Frame Pending = 1.
pub const SPINEL_MD_FLAG_ACKED_FP: u16 = 0x0010;
/// Spinel `PROP_STREAM_RAW` RX metadata flag: secured Enh-Ack was sent.
pub const SPINEL_MD_FLAG_ACKED_SEC: u16 = 0x0020;

/// OpenThread Spinel `PROP_STREAM_RAW` RX metadata encoded as Spinel `d c c S t(C C X) t(i) t(C L)`:
/// `u16 LE psdu_len || psdu || rssi(i8) || noise_floor(i8) || flags(u16 LE) || u16 LE struct_len(10) || channel(u8) || lqi(u8) || timestamp_us(u64 LE) || u16 LE vendor_len(1..2) || rx_error(uint21) || u16 LE ack_len(5) || ack_key_id(u8) || ack_frame_counter(u32 LE)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamRawRxMeta {
    pub rssi: i8,
    pub noise_floor: i8,
    pub flags: u16,
    pub channel: u8,
    pub lqi: u8,
    pub timestamp_us: u64,
    pub rx_error: u8,
    pub ack_key_id: u8,
    pub ack_frame_counter: u32,
}

/// Byte length of the inner Spinel radio metadata struct `t(C C X)` (`1 + 1 + 8 = 10`).
pub const STREAM_RAW_RX_STRUCT_LEN: usize = 10;

/// Wire byte length of [`StreamRawRxMeta`] excluding the PSDU bytes for standard `rx_error < 128`
/// (`2 + 1 + 1 + 2 + (2 + 10) + (2 + 1) + (2 + 5) = 28`: `d c c S t(C C X) t(i) t(C L)`).
pub const STREAM_RAW_RX_META_OVERHEAD: usize = 2 + 1 + 1 + 2 + 2 + STREAM_RAW_RX_STRUCT_LEN + 3 + 7;

/// Compact wire byte length of [`StreamRawRxMeta`] when `SPINEL_MD_FLAG_ACKED_SEC` is NOT set
/// (omitting the trailing 7-byte `t(C L)` ACK-security struct: `28 - 7 = 21` bytes).
pub const STREAM_RAW_RX_META_OVERHEAD_NO_ACK_SEC: usize = STREAM_RAW_RX_META_OVERHEAD - 7;

/// Encode an OpenThread Spinel `PROP_STREAM_RAW` RX payload (`d c c S t(C C X) t(i) t(C L)`) into `out`,
/// always emitting the trailing 7-byte `t(C L)` ACK-security struct (required by `HandleTransmitDone`).
#[inline]
pub fn encode_stream_raw_rx(
    psdu: &[u8],
    meta: &StreamRawRxMeta,
    out: &mut [u8],
) -> Result<usize, SpinelError> {
    encode_stream_raw_rx_inner(psdu, meta, true, out)
}

/// Encode an OpenThread Spinel `PROP_STREAM_RAW` RX payload into `out`, omitting the trailing
/// 7-byte `t(C L)` ACK-security struct when `(meta.flags & SPINEL_MD_FLAG_ACKED_SEC) == 0`.
///
/// Saves 7 bytes on 100% of Zigbee RX frames and all non-secured-Enh-Ack Thread RX frames
/// while remaining 100% wire-compatible with OpenThread's Spinel RX parser.
#[inline]
pub fn encode_stream_raw_rx_compact(
    psdu: &[u8],
    meta: &StreamRawRxMeta,
    out: &mut [u8],
) -> Result<usize, SpinelError> {
    let include_ack_sec = (meta.flags & SPINEL_MD_FLAG_ACKED_SEC) != 0;
    encode_stream_raw_rx_inner(psdu, meta, include_ack_sec, out)
}

#[inline]
fn encode_stream_raw_rx_inner(
    psdu: &[u8],
    meta: &StreamRawRxMeta,
    include_ack_sec: bool,
    out: &mut [u8],
) -> Result<usize, SpinelError> {
    if psdu.len() > u16::MAX as usize {
        return Err(SpinelError::FrameTooLong);
    }
    let mut err_buf = [0u8; 3];
    let err_len = encode_uint21(u32::from(meta.rx_error), &mut err_buf)?;
    let ack_sec_len = if include_ack_sec { 7 } else { 0 };
    let overhead = 2 + 1 + 1 + 2 + 2 + STREAM_RAW_RX_STRUCT_LEN + 2 + err_len + ack_sec_len;
    let total = overhead
        .checked_add(psdu.len())
        .ok_or(SpinelError::BufferTooSmall)?;
    let Some(out) = out.get_mut(..total) else {
        return Err(SpinelError::BufferTooSmall);
    };
    let (hdr, rest) = out.split_at_mut(2);
    hdr.copy_from_slice(&(psdu.len() as u16).to_le_bytes());
    let (psdu_dst, tail) = rest.split_at_mut(psdu.len());
    psdu_dst.copy_from_slice(psdu);
    let flags = meta.flags.to_le_bytes();
    let slen = (STREAM_RAW_RX_STRUCT_LEN as u16).to_le_bytes();
    let ts = meta.timestamp_us.to_le_bytes();
    let vlen = (err_len as u16).to_le_bytes();
    tail[..18].copy_from_slice(&[
        meta.rssi as u8,
        meta.noise_floor as u8,
        flags[0],
        flags[1],
        slen[0],
        slen[1],
        meta.channel,
        meta.lqi,
        ts[0],
        ts[1],
        ts[2],
        ts[3],
        ts[4],
        ts[5],
        ts[6],
        ts[7],
        vlen[0],
        vlen[1],
    ]);
    tail[18..18 + err_len].copy_from_slice(&err_buf[..err_len]);
    if include_ack_sec {
        let ack_fc = meta.ack_frame_counter.to_le_bytes();
        // OpenThread 1.4 `t(C L)` trailing struct (ack_key_id: u8, ack_frame_counter: u32 LE).
        tail[18 + err_len..18 + err_len + 7].copy_from_slice(&[
            5,
            0,
            meta.ack_key_id,
            ack_fc[0],
            ack_fc[1],
            ack_fc[2],
            ack_fc[3],
        ]);
    }
    Ok(total)
}

/// Decode an OpenThread Spinel `PROP_STREAM_RAW` RX payload (`d c c S t(C C X) t(i) t(C L)`) into `(psdu, StreamRawRxMeta)`.
#[inline]
pub fn decode_stream_raw_rx(data: &[u8]) -> Result<(&[u8], StreamRawRxMeta), SpinelError> {
    let Some((len_bytes, rest)) = data.split_first_chunk::<2>() else {
        return Err(SpinelError::TooShort);
    };
    let psdu_len = u16::from_le_bytes(*len_bytes) as usize;
    let Some((psdu, after_psdu)) = rest.split_at_checked(psdu_len) else {
        return Err(SpinelError::TooShort);
    };
    let Some((m, after_m)) = after_psdu.split_first_chunk::<6>() else {
        return Err(SpinelError::TooShort);
    };
    let rssi = m[0] as i8;
    let noise_floor = m[1] as i8;
    let flags = u16::from_le_bytes([m[2], m[3]]);
    let struct_len = u16::from_le_bytes([m[4], m[5]]) as usize;
    if struct_len < STREAM_RAW_RX_STRUCT_LEN || after_m.len() < struct_len {
        return Err(SpinelError::TooShort);
    }
    let Some((s, after_s)) = after_m.split_at_checked(struct_len) else {
        return Err(SpinelError::TooShort);
    };
    let channel = s[0];
    let lqi = s[1];
    let timestamp_us = u64::from_le_bytes([s[2], s[3], s[4], s[5], s[6], s[7], s[8], s[9]]);
    let (rx_error, ack_key_id, ack_frame_counter) =
        if let Some((vlen_bytes, after_vlen)) = after_s.split_first_chunk::<2>() {
            let vlen = u16::from_le_bytes(*vlen_bytes) as usize;
            let Some((vdata, after_v)) = after_vlen.split_at_checked(vlen) else {
                return Err(SpinelError::TooShort);
            };
            let (ack_key_id, ack_frame_counter) =
                if let Some((ack_len_bytes, after_ack_len)) = after_v.split_first_chunk::<2>() {
                    let ack_len = u16::from_le_bytes(*ack_len_bytes) as usize;
                    if after_ack_len.len() < ack_len {
                        return Err(SpinelError::TooShort);
                    }
                    if ack_len > 0 {
                        if ack_len < 5 {
                            return Err(SpinelError::TooShort);
                        }
                        (
                            after_ack_len[0],
                            u32::from_le_bytes([
                                after_ack_len[1],
                                after_ack_len[2],
                                after_ack_len[3],
                                after_ack_len[4],
                            ]),
                        )
                    } else {
                        (0, 0)
                    }
                } else if !after_v.is_empty() {
                    return Err(SpinelError::TooShort);
                } else {
                    (0, 0)
                };
            let rx_err = if vlen == 0 {
                0
            } else {
                let (err_val, _) = decode_uint21(vdata)?;
                u8::try_from(err_val).unwrap_or(u8::MAX)
            };
            (rx_err, ack_key_id, ack_frame_counter)
        } else if !after_s.is_empty() {
            return Err(SpinelError::TooShort);
        } else {
            (0, 0, 0)
        };
    Ok((
        psdu,
        StreamRawRxMeta {
            rssi,
            noise_floor,
            flags,
            channel,
            lqi,
            timestamp_us,
            rx_error,
            ack_key_id,
            ack_frame_counter,
        },
    ))
}

/// OpenThread Spinel `PROP_STREAM_RAW` TX metadata (`u16 LE psdu_len || psdu || channel || max_csma_backoffs || max_frame_retries || 4x bool || tx_delay_us || tx_delay_base_time_us`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamRawTxMeta {
    pub channel: u8,
    pub max_csma_backoffs: u8,
    pub max_frame_retries: u8,
    pub csma_ca_enabled: bool,
    pub is_header_updated: bool,
    pub is_a_retransmit: bool,
    pub is_security_processed: bool,
    pub tx_delay_us: u32,
    pub tx_delay_base_time_us: u32,
}

/// Wire byte length of [`StreamRawTxMeta`] excluding the PSDU bytes (`2 + 3 + 4 + 4 + 4 = 17`).
pub const STREAM_RAW_TX_META_OVERHEAD: usize = 17;

/// Encode an OpenThread Spinel `PROP_STREAM_RAW` TX payload with wire metadata into `out`.
#[inline]
pub fn encode_stream_raw_tx(
    psdu: &[u8],
    meta: &StreamRawTxMeta,
    out: &mut [u8],
) -> Result<usize, SpinelError> {
    if psdu.len() > u16::MAX as usize {
        return Err(SpinelError::FrameTooLong);
    }
    let total = STREAM_RAW_TX_META_OVERHEAD
        .checked_add(psdu.len())
        .ok_or(SpinelError::BufferTooSmall)?;
    let Some(out) = out.get_mut(..total) else {
        return Err(SpinelError::BufferTooSmall);
    };
    let (hdr, rest) = out.split_at_mut(2);
    hdr.copy_from_slice(&(psdu.len() as u16).to_le_bytes());
    let (psdu_dst, tail) = rest.split_at_mut(psdu.len());
    psdu_dst.copy_from_slice(psdu);
    let d0 = meta.tx_delay_us.to_le_bytes();
    let d1 = meta.tx_delay_base_time_us.to_le_bytes();
    tail.copy_from_slice(&[
        meta.channel,
        meta.max_csma_backoffs,
        meta.max_frame_retries,
        meta.csma_ca_enabled as u8,
        meta.is_header_updated as u8,
        meta.is_a_retransmit as u8,
        meta.is_security_processed as u8,
        d0[0],
        d0[1],
        d0[2],
        d0[3],
        d1[0],
        d1[1],
        d1[2],
        d1[3],
    ]);
    Ok(total)
}

/// Decode an OpenThread Spinel `PROP_STREAM_RAW` TX payload into `(psdu, StreamRawTxMeta)`.
///
/// Tolerant of short trailing TX metadata (0..15 bytes after the length-prefixed PSDU) so
/// `zigbee-herdsman` (`zoh`) and older Spinel hosts that omit optional trailing fields
/// (such as `tx_delay_us` / `tx_delay_base_time_us`) parse cleanly with safe defaults.
#[inline]
pub fn decode_stream_raw_tx(data: &[u8]) -> Result<(&[u8], StreamRawTxMeta), SpinelError> {
    let Some((len_bytes, rest)) = data.split_first_chunk::<2>() else {
        return Err(SpinelError::TooShort);
    };
    let psdu_len = u16::from_le_bytes(*len_bytes) as usize;
    let Some((psdu, m)) = rest.split_at_checked(psdu_len) else {
        return Err(SpinelError::TooShort);
    };
    let tx_delay_us = m
        .get(7..11)
        .map_or(0, |s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]));
    let tx_delay_base_time_us = m
        .get(11..15)
        .map_or(0, |s| u32::from_le_bytes([s[0], s[1], s[2], s[3]]));
    Ok((
        psdu,
        StreamRawTxMeta {
            channel: m.first().copied().unwrap_or(0),
            max_csma_backoffs: m.get(1).copied().unwrap_or(4),
            max_frame_retries: m.get(2).copied().unwrap_or(3),
            csma_ca_enabled: m.get(3).is_none_or(|&b| b != 0),
            is_header_updated: m.get(4).is_some_and(|&b| b != 0),
            is_a_retransmit: m.get(5).is_some_and(|&b| b != 0),
            is_security_processed: m.get(6).is_some_and(|&b| b != 0),
            tx_delay_us,
            tx_delay_base_time_us,
        },
    ))
}

/// Encode a Spinel packed unsigned integer (`uint21`, 1..3 bytes) into `out`.
#[inline]
pub fn encode_uint21(val: u32, out: &mut [u8]) -> Result<usize, SpinelError> {
    if val > MAX_UINT21 {
        return Err(SpinelError::InvalidUint21);
    }
    if val < 0x80 {
        if out.is_empty() {
            return Err(SpinelError::BufferTooSmall);
        }
        out[0] = val as u8;
        Ok(1)
    } else if val < 0x4000 {
        if out.len() < 2 {
            return Err(SpinelError::BufferTooSmall);
        }
        out[0] = ((val & 0x7F) as u8) | 0x80;
        out[1] = (val >> 7) as u8;
        Ok(2)
    } else {
        if out.len() < 3 {
            return Err(SpinelError::BufferTooSmall);
        }
        out[0] = ((val & 0x7F) as u8) | 0x80;
        out[1] = (((val >> 7) & 0x7F) as u8) | 0x80;
        out[2] = (val >> 14) as u8;
        Ok(3)
    }
}

/// Decode a Spinel packed unsigned integer (`uint21`, 1..3 bytes) from `data`.
///
/// Returns `(value, bytes_consumed)`.
#[inline]
pub fn decode_uint21(data: &[u8]) -> Result<(u32, usize), SpinelError> {
    let &b0 = data.first().ok_or(SpinelError::TooShort)?;
    if b0 < 0x80 {
        return Ok((b0 as u32, 1));
    }
    let mut val: u32 = (b0 & 0x7F) as u32;
    for i in 1..3 {
        let &b = data.get(i).ok_or(SpinelError::TooShort)?;
        if b == 0 {
            return Err(SpinelError::InvalidUint21);
        }
        val |= ((b & 0x7F) as u32) << (7 * i);
        if (b & 0x80) == 0 {
            return Ok((val, i + 1));
        }
    }
    Err(SpinelError::InvalidUint21)
}

/// Decoded Spinel frame (header + command + optional property + payload).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpinelFrame<'a> {
    pub header: SpinelHeader,
    pub cmd: SpinelCmd,
    pub prop: Option<SpinelProp>,
    pub payload: &'a [u8],
}

/// Encode a [`SpinelFrame`] into raw Spinel bytes (before HDLC-Lite framing).
#[inline]
pub fn encode_spinel_frame(frame: &SpinelFrame<'_>, out: &mut [u8]) -> Result<usize, SpinelError> {
    if frame.prop.is_some() != frame.cmd.has_prop() {
        return Err(SpinelError::InvalidHeader);
    }
    if out.is_empty() {
        return Err(SpinelError::BufferTooSmall);
    }
    let mut pos = 0;
    out[pos] = frame.header.to_byte();
    pos += 1;

    pos += encode_uint21(frame.cmd as u32, &mut out[pos..])?;

    if let Some(prop) = frame.prop {
        pos += encode_uint21(prop.to_u32(), &mut out[pos..])?;
    }

    let end = pos
        .checked_add(frame.payload.len())
        .ok_or(SpinelError::BufferTooSmall)?;
    let Some(dst) = out.get_mut(pos..end) else {
        return Err(SpinelError::BufferTooSmall);
    };
    dst.copy_from_slice(frame.payload);
    Ok(end)
}

/// Decode a raw Spinel frame (after HDLC-Lite deframing & FCS check).
#[inline]
pub fn decode_spinel_frame(data: &[u8]) -> Result<SpinelFrame<'_>, SpinelError> {
    if data.is_empty() {
        return Err(SpinelError::TooShort);
    }
    let header = SpinelHeader::from_byte(data[0])?;
    let mut pos = 1;

    let (cmd_raw, n) = decode_uint21(&data[pos..])?;
    pos += n;
    let cmd = SpinelCmd::from_u32(cmd_raw)?;

    let prop = if cmd.has_prop() {
        let (prop_raw, m) = decode_uint21(&data[pos..])?;
        pos += m;
        Some(SpinelProp::from_u32(prop_raw))
    } else {
        None
    };

    Ok(SpinelFrame {
        header,
        cmd,
        prop,
        payload: &data[pos..],
    })
}

/// Returns `true` if `b` must be escaped in OpenThread HDLC-Lite framing.
#[inline]
pub const fn needs_escape(b: u8) -> bool {
    (b.wrapping_sub(HDLC_ESCAPE) < 2) | ((b & 0xFD) == HDLC_XON) | (b == HDLC_VENDOR)
}

#[inline]
fn write_escaped(b: u8, out: &mut [u8], pos: &mut usize) -> Result<(), SpinelError> {
    if needs_escape(b) {
        if out.len() < *pos + 2 {
            return Err(SpinelError::BufferTooSmall);
        }
        out[*pos] = HDLC_ESCAPE;
        out[*pos + 1] = b ^ HDLC_ESCAPE_XOR;
        *pos += 2;
    } else {
        if out.len() < *pos + 1 {
            return Err(SpinelError::BufferTooSmall);
        }
        out[*pos] = b;
        *pos += 1;
    }
    Ok(())
}

/// Encode `payload` as an HDLC-Lite frame (`0x7E | escaped(payload) | escaped(FCS-16 LE) | 0x7E`).
pub fn encode_hdlc(payload: &[u8], out: &mut [u8]) -> Result<usize, SpinelError> {
    if out.len() < 4 {
        return Err(SpinelError::BufferTooSmall);
    }
    let fcs = hdlc_fcs(payload);

    let mut pos = 0;
    out[pos] = HDLC_FLAG;
    pos += 1;

    let mut rem = payload;
    while !rem.is_empty() {
        let run_len = rem
            .iter()
            .position(|&b| needs_escape(b))
            .unwrap_or(rem.len());
        if run_len > 0 {
            if out.len() - pos < run_len {
                return Err(SpinelError::BufferTooSmall);
            }
            out[pos..pos + run_len].copy_from_slice(&rem[..run_len]);
            pos += run_len;
            rem = &rem[run_len..];
        }
        if let Some((&esc, next)) = rem.split_first() {
            if out.len() - pos < 2 {
                return Err(SpinelError::BufferTooSmall);
            }
            out[pos] = HDLC_ESCAPE;
            out[pos + 1] = esc ^ HDLC_ESCAPE_XOR;
            pos += 2;
            rem = next;
        }
    }

    let fcs_bytes = fcs.to_le_bytes();
    write_escaped(fcs_bytes[0], out, &mut pos)?;
    write_escaped(fcs_bytes[1], out, &mut pos)?;

    if out.len() < pos + 1 {
        return Err(SpinelError::BufferTooSmall);
    }
    out[pos] = HDLC_FLAG;
    pos += 1;
    Ok(pos)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DecoderState {
    Idle,
    InFrame,
    Escape,
    Overflow,
}

/// Streaming HDLC-Lite frame decoder with fixed-size `no_std` buffer `N`.
pub struct HdlcDecoder<const N: usize> {
    buf: [u8; N],
    len: usize,
    fcs: u16,
    state: DecoderState,
}

impl<const N: usize> HdlcDecoder<N> {
    /// Create a new idle HDLC-Lite decoder.
    pub const fn new() -> Self {
        Self {
            buf: [0u8; N],
            len: 0,
            fcs: HDLC_FCS_INIT,
            state: DecoderState::Idle,
        }
    }

    /// Reset the decoder to idle state.
    pub fn reset(&mut self) {
        self.len = 0;
        self.fcs = HDLC_FCS_INIT;
        self.state = DecoderState::Idle;
    }

    /// Feed a single byte into the streaming HDLC-Lite state machine.
    ///
    /// Returns:
    /// - `None` if more bytes are needed.
    /// - `Some(Ok(payload))` when a complete, FCS-verified frame payload (excluding the
    ///   2-byte FCS) is ready. The returned slice borrows the internal buffer until the
    ///   next `push_byte` call.
    /// - `Some(Err(err))` when a malformed or corrupted frame terminates.
    pub fn push_byte(&mut self, b: u8) -> Option<Result<&[u8], SpinelError>> {
        if b == HDLC_FLAG {
            let result = match self.state {
                DecoderState::Idle => None,
                DecoderState::Overflow => Some(Err(SpinelError::FrameTooLong)),
                DecoderState::Escape => Some(Err(SpinelError::InvalidEscape)),
                DecoderState::InFrame => {
                    if self.len == 0 {
                        // Back-to-back flag bytes (empty delimiter)
                        None
                    } else if self.len < 2 {
                        Some(Err(SpinelError::TooShort))
                    } else if self.fcs != HDLC_FCS_GOOD {
                        Some(Err(SpinelError::InvalidFcs))
                    } else {
                        let payload_len = self.len - 2;
                        Some(Ok(&self.buf[..payload_len]))
                    }
                }
            };
            // Prepare for next frame (a flag can act as opening flag of the next frame)
            self.len = 0;
            self.fcs = HDLC_FCS_INIT;
            self.state = DecoderState::InFrame;
            return result;
        }

        match self.state {
            DecoderState::Idle => {
                // Wait for opening flag; also accept implicit start if framing already active
                if b == HDLC_ESCAPE {
                    self.state = DecoderState::Escape;
                } else {
                    self.state = DecoderState::InFrame;
                    self.push_data_byte(b);
                }
                None
            }
            DecoderState::Overflow => None,
            DecoderState::Escape => {
                let unescaped = b ^ HDLC_ESCAPE_XOR;
                self.state = DecoderState::InFrame;
                self.push_data_byte(unescaped);
                None
            }
            DecoderState::InFrame => {
                if b == HDLC_ESCAPE {
                    self.state = DecoderState::Escape;
                } else {
                    self.push_data_byte(b);
                }
                None
            }
        }
    }

    /// Feed a slice of bytes into the streaming HDLC-Lite decoder using bulk unescaped-run
    /// copies and slice-by-8 FCS updates.
    ///
    /// Returns `(bytes_consumed, result)`:
    /// - Stops as soon as a complete frame or frame error is produced, returning
    ///   `(consumed, Some(res))` so the caller can process the frame and continue with
    ///   `&data[consumed..]`.
    /// - Returns `(data.len(), None)` when all bytes were consumed without completing a frame.
    pub fn push_slice(&mut self, data: &[u8]) -> (usize, Option<Result<&[u8], SpinelError>>) {
        let mut i = 0;
        let len = data.len();

        while i < len {
            let b = data[i];
            if b == HDLC_FLAG {
                if self.state == DecoderState::Idle
                    || (self.state == DecoderState::InFrame && self.len == 0)
                {
                    self.len = 0;
                    self.fcs = HDLC_FCS_INIT;
                    self.state = DecoderState::InFrame;
                    i += 1;
                    continue;
                }
                return (i + 1, self.push_byte(HDLC_FLAG));
            }

            match self.state {
                DecoderState::Overflow => {
                    let skip = data[i..]
                        .iter()
                        .position(|&c| c == HDLC_FLAG)
                        .unwrap_or(len - i);
                    i += skip;
                }
                DecoderState::Escape => {
                    let unescaped = b ^ HDLC_ESCAPE_XOR;
                    self.state = DecoderState::InFrame;
                    self.push_data_byte(unescaped);
                    i += 1;
                }
                DecoderState::Idle => {
                    if b == HDLC_ESCAPE {
                        self.state = DecoderState::Escape;
                        i += 1;
                    } else {
                        self.state = DecoderState::InFrame;
                    }
                }
                DecoderState::InFrame => {
                    if b == HDLC_ESCAPE {
                        self.state = DecoderState::Escape;
                        i += 1;
                    } else {
                        let tail = &data[i..];
                        let run_len = tail
                            .iter()
                            .position(|&c| c.wrapping_sub(HDLC_ESCAPE) < 2)
                            .unwrap_or(tail.len());
                        let run = &tail[..run_len];
                        i += run_len;
                        if run.len() <= N - self.len {
                            self.buf[self.len..self.len + run.len()].copy_from_slice(run);
                            self.fcs = crc16_ccitt_update_slice(self.fcs, run);
                            self.len += run.len();
                        } else {
                            self.state = DecoderState::Overflow;
                        }
                    }
                }
            }
        }

        (len, None)
    }

    #[inline]
    fn push_data_byte(&mut self, b: u8) {
        if self.len < N {
            self.buf[self.len] = b;
            self.len += 1;
            self.fcs = hdlc_fcs_update(self.fcs, b);
        } else {
            self.state = DecoderState::Overflow;
        }
    }
}

impl<const N: usize> Default for HdlcDecoder<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uint21_boundary_values() {
        let cases: &[(u32, usize)] = &[
            (0, 1),
            (1, 1),
            (0x7F, 1),
            (0x80, 2),
            (0x3C00, 2),
            (0x3FFF, 2),
            (0x4000, 3),
            (MAX_UINT21, 3),
        ];
        for &(val, expected_len) in cases {
            let mut buf = [0u8; 4];
            let n = encode_uint21(val, &mut buf).unwrap();
            assert_eq!(n, expected_len);
            let (decoded, m) = decode_uint21(&buf[..n]).unwrap();
            assert_eq!(decoded, val);
            assert_eq!(m, n);
        }
        let mut buf = [0u8; 4];
        assert_eq!(
            encode_uint21(MAX_UINT21 + 1, &mut buf),
            Err(SpinelError::InvalidUint21)
        );
    }

    #[test]
    fn spinel_multi_iid_frame_roundtrip() {
        let frames = [
            SpinelFrame {
                header: SpinelHeader::new(Iid::Thread, 3),
                cmd: SpinelCmd::PropValueSet,
                prop: Some(SpinelProp::PhyChan),
                payload: &[15],
            },
            SpinelFrame {
                header: SpinelHeader::new(Iid::Zigbee, 7),
                cmd: SpinelCmd::PropValueIs,
                prop: Some(SpinelProp::Mac154PanId),
                payload: &[0x34, 0x12],
            },
            SpinelFrame {
                header: SpinelHeader::new(Iid::Control, 1),
                cmd: SpinelCmd::SoftResetIid,
                prop: None,
                payload: &[Iid::Zigbee as u8],
            },
            SpinelFrame {
                header: SpinelHeader::new(Iid::Thread, 15),
                cmd: SpinelCmd::PropValueGet,
                prop: Some(SpinelProp::MaxChildren),
                payload: &[],
            },
        ];

        for frame in &frames {
            let mut raw = [0u8; 64];
            let len = encode_spinel_frame(frame, &mut raw).unwrap();
            let decoded = decode_spinel_frame(&raw[..len]).unwrap();
            assert_eq!(decoded, *frame);
        }
    }

    #[test]
    fn hdlc_lite_streaming_with_special_bytes_and_back_to_back_frames() {
        // Payload deliberately includes all 5 escaped bytes: 0x7E, 0x7D, 0x11, 0x13, 0xF8
        let p1 = [0x81, 0x06, 0x71, 0x7E, 0x7D, 0x11, 0x13, 0xF8, 0x00, 0xFF];
        let p2 = [0x92, 0x03, 0x21, 0x0F];

        let mut wire = [0u8; 128];
        let n1 = encode_hdlc(&p1, &mut wire).unwrap();
        let n2 = encode_hdlc(&p2, &mut wire[n1..]).unwrap();

        let mut dec: HdlcDecoder<64> = HdlcDecoder::new();
        let mut count = 0;

        for &b in &wire[..n1 + n2] {
            if let Some(res) = dec.push_byte(b) {
                let payload = res.unwrap();
                if count == 0 {
                    assert_eq!(payload, &p1);
                } else if count == 1 {
                    assert_eq!(payload, &p2);
                }
                count += 1;
            }
        }
        assert_eq!(count, 2);
    }

    #[test]
    fn hdlc_lite_rejects_corrupted_fcs_and_recovers() {
        let p1 = [0x81, 0x02, 0x01];
        let p2 = [0x91, 0x02, 0x21];
        let mut wire1 = [0u8; 32];
        let n1 = encode_hdlc(&p1, &mut wire1).unwrap();
        // Flip a bit in the payload inside the HDLC frame
        wire1[2] ^= 0x04;

        let mut wire2 = [0u8; 32];
        let n2 = encode_hdlc(&p2, &mut wire2).unwrap();

        let mut dec: HdlcDecoder<32> = HdlcDecoder::new();
        let mut saw_err = false;
        let mut saw_p2 = false;

        for &b in wire1[..n1].iter().chain(&wire2[..n2]) {
            if let Some(res) = dec.push_byte(b) {
                match res {
                    Err(SpinelError::InvalidFcs) => saw_err = true,
                    Ok(pl) if pl == p2 => saw_p2 = true,
                    other => panic!("unexpected result: {:?}", other),
                }
            }
        }
        assert!(saw_err);
        assert!(saw_p2);
    }

    #[test]
    fn hdlc_decoder_idle_handles_leading_escape_byte() {
        // Payload starts with 0x7D (which is encoded as [0x7D, 0x5D] on wire).
        let payload = [HDLC_ESCAPE, 0x01, 0x02, HDLC_XON];
        let mut wire = [0u8; 32];
        let n = encode_hdlc(&payload, &mut wire).unwrap();

        // Feed starting right after the opening 0x7E flag so the decoder is in Idle
        // and the very first byte it sees is 0x7D (HDLC_ESCAPE).
        assert_eq!(wire[0], HDLC_FLAG);
        assert_eq!(wire[1], HDLC_ESCAPE);

        let mut dec: HdlcDecoder<32> = HdlcDecoder::new();
        let mut decoded = [0u8; 32];
        let mut decoded_len = None;
        for &b in &wire[1..n] {
            if let Some(res) = dec.push_byte(b) {
                let slice = res.unwrap();
                decoded[..slice.len()].copy_from_slice(slice);
                decoded_len = Some(slice.len());
            }
        }
        assert_eq!(decoded_len, Some(payload.len()));
        assert_eq!(&decoded[..payload.len()], payload.as_slice());
    }

    #[test]
    fn spinel_vendor_properties_roundtrip() {
        let props = [
            SpinelProp::MacSecurityKey,
            SpinelProp::MacCslConfig,
            SpinelProp::MacCslWindowReserve,
            SpinelProp::StreamRawScheduled,
            SpinelProp::RcpEnableCsl,
            SpinelProp::RcpUpdateCslSampleTime,
        ];
        for prop in props {
            let frame = SpinelFrame {
                header: SpinelHeader::new(Iid::Thread, 5),
                cmd: SpinelCmd::PropValueSet,
                prop: Some(prop),
                payload: &[0xAA, 0xBB, 0xCC],
            };
            let mut raw = [0u8; 32];
            let len = encode_spinel_frame(&frame, &mut raw).unwrap();
            let decoded = decode_spinel_frame(&raw[..len]).unwrap();
            assert_eq!(decoded, frame);
        }
    }

    #[test]
    fn hdlc_decoder_push_slice_matches_push_byte_and_handles_edge_cases() {
        // Verify branchless needs_escape matches exact 5-byte set across all 0..=255.
        for b in 0u8..=255 {
            let expected = matches!(
                b,
                HDLC_FLAG | HDLC_ESCAPE | HDLC_XON | HDLC_XOFF | HDLC_VENDOR
            );
            assert_eq!(needs_escape(b), expected);
        }

        let p1 = [
            0x81, 0x06, 0x71, 0x01, 0x02, 0x03, 0x04, 0x05, 0x7E, 0x7D, 0x11, 0x13, 0xF8, 0xAA,
            0xBB, 0xCC, 0xDD, 0xEE,
        ];
        let p2 = [0x92, 0x03, 0x21, 0x0F, 0x10, 0x20, 0x30, 0x40];

        let mut wire = [0u8; 128];
        let n1 = encode_hdlc(&p1, &mut wire).unwrap();
        let n2 = encode_hdlc(&p2, &mut wire[n1..]).unwrap();
        let total = n1 + n2;

        // Feed whole buffer at once via push_slice
        let mut dec: HdlcDecoder<64> = HdlcDecoder::new();
        let (c1, r1) = dec.push_slice(&wire[..total]);
        assert_eq!(r1.unwrap().unwrap(), &p1);
        let (c2, r2) = dec.push_slice(&wire[c1..total]);
        assert_eq!(r2.unwrap().unwrap(), &p2);
        assert_eq!(c1 + c2, total);

        // Feed in small 3-byte chunks (splitting across escape and flag boundaries)
        dec.reset();
        let mut frames_decoded = 0;
        for chunk in wire[..total].chunks(3) {
            let mut rem = chunk;
            while !rem.is_empty() {
                let (used, res) = dec.push_slice(rem);
                assert!(used > 0);
                if let Some(frame) = res {
                    let pl = frame.unwrap();
                    if frames_decoded == 0 {
                        assert_eq!(pl, &p1);
                    } else {
                        assert_eq!(pl, &p2);
                    }
                    frames_decoded += 1;
                }
                rem = &rem[used..];
            }
        }
        assert_eq!(frames_decoded, 2);

        // Overflow then recovery on subsequent valid frame
        let mut small_dec: HdlcDecoder<12> = HdlcDecoder::new();
        let (used1, res1) = small_dec.push_slice(&wire[..total]);
        assert_eq!(res1, Some(Err(SpinelError::FrameTooLong)));
        let (used2, res2) = small_dec.push_slice(&wire[used1..total]);
        assert_eq!(res2.unwrap().unwrap(), &p2);
        assert_eq!(used1 + used2, total);
    }

    #[test]
    fn spinel_startup_and_unknown_properties_roundtrip() {
        let props: &[(SpinelProp, u32)] = &[
            (SpinelProp::NcpVersion, 2),
            (SpinelProp::InterfaceType, 3),
            (SpinelProp::HwAddr, 8),
            (SpinelProp::PhyEnabled, 32),
            (SpinelProp::PhyChanSupported, 34),
            (SpinelProp::PhyCcaThreshold, 36),
            (SpinelProp::PhyTxPower, 37),
            (SpinelProp::PhyRssi, 38),
            (SpinelProp::PhyRxSensitivity, 39),
            (SpinelProp::PhyRegionCode, 44),
            (SpinelProp::MacRawStreamEnabled, 55),
            (SpinelProp::MacPromiscuousMode, 56),
            (SpinelProp::MacRxOnWhenIdle, 59),
            (SpinelProp::MacRxAt, 61),
            (SpinelProp::RcpApiVersion, 176),
            (SpinelProp::RcpMinHostApiVersion, 177),
            (SpinelProp::RcpMacKey, 0x0800),
            (SpinelProp::RcpMacFrameCounter, 0x0801),
            (SpinelProp::RcpTimestamp, 0x0802),
            (SpinelProp::RcpCslAccuracy, 0x0804),
            (SpinelProp::RcpCslUncertainty, 0x0805),
            (SpinelProp::RadioCaps, 0x120B),
            (SpinelProp::MacSrcMatchEnabled, 0x1303),
            (SpinelProp::MacSrcMatchShortEntries, 0x1304),
            (SpinelProp::MacSrcMatchExtEntries, 0x1305),
            (SpinelProp::MaxChildren, 0x150C),
            (SpinelProp::ThreadCslPeriod, 0x1529),
            (SpinelProp::ThreadCslTimeout, 0x152A),
            (SpinelProp::ThreadCslChannel, 0x152B),
            (SpinelProp::RcpEnableCsl, 0x3C14),
            (SpinelProp::RcpUpdateCslSampleTime, 0x3C15),
            (SpinelProp::Unknown(0x3F01), 0x3F01),
            (SpinelProp::Unknown(0x001F_1234), 0x001F_1234),
        ];
        for &(prop, expected_id) in props {
            assert_eq!(prop.to_u32(), expected_id);
            assert_eq!(SpinelProp::from_u32(expected_id), prop);
            let frame = SpinelFrame {
                header: SpinelHeader::new(Iid::Thread, 9),
                cmd: SpinelCmd::PropValueGet,
                prop: Some(prop),
                payload: &[],
            };
            let mut raw = [0u8; 32];
            let len = encode_spinel_frame(&frame, &mut raw).unwrap();
            let decoded = decode_spinel_frame(&raw[..len]).unwrap();
            assert_eq!(decoded, frame);
        }
    }

    #[test]
    fn stream_raw_rx_and_tx_metadata_wire_roundtrip() {
        let psdu = [
            0x61u8, 0x88, 0x42, 0x34, 0x12, 0x00, 0x00, 0xCD, 0xAB, 0x11, 0x22,
        ];

        let rx_meta = StreamRawRxMeta {
            rssi: -63,
            noise_floor: -98,
            flags: SPINEL_MD_FLAG_ACKED_FP | SPINEL_MD_FLAG_ACKED_SEC,
            channel: 15,
            lqi: 240,
            timestamp_us: 0x0123_4567_89AB_CDEF,
            rx_error: 0,
            ack_key_id: 7,
            ack_frame_counter: 0x1122_3344,
        };
        let mut rx_buf = [0u8; 64];
        let rx_n = encode_stream_raw_rx(&psdu, &rx_meta, &mut rx_buf).unwrap();
        assert_eq!(rx_n, psdu.len() + STREAM_RAW_RX_META_OVERHEAD);
        // Verify Spinel `D` u16 LE length prefix for PSDU.
        assert_eq!(
            u16::from_le_bytes([rx_buf[0], rx_buf[1]]) as usize,
            psdu.len()
        );
        // Verify Spinel `t(C C X)` u16 LE length prefix (10) + `t(i)` vendor struct (1, rx_error)
        // + `t(C L)` ACK security struct (5, ack_key_id, ack_frame_counter LE).
        let struct_len_off = 2 + psdu.len() + 4; // after d + rssi(1) + noise_floor(1) + flags(2)
        assert_eq!(
            u16::from_le_bytes([rx_buf[struct_len_off], rx_buf[struct_len_off + 1]]) as usize,
            STREAM_RAW_RX_STRUCT_LEN
        );
        assert_eq!(rx_buf[struct_len_off + 2], rx_meta.channel);
        assert_eq!(rx_buf[struct_len_off + 3], rx_meta.lqi);
        assert_eq!(
            u16::from_le_bytes([rx_buf[struct_len_off + 12], rx_buf[struct_len_off + 13]]),
            1
        );
        assert_eq!(rx_buf[struct_len_off + 14], rx_meta.rx_error);
        assert_eq!(
            u16::from_le_bytes([rx_buf[struct_len_off + 15], rx_buf[struct_len_off + 16]]),
            5
        );
        assert_eq!(rx_buf[struct_len_off + 17], rx_meta.ack_key_id);
        assert_eq!(
            u32::from_le_bytes([
                rx_buf[struct_len_off + 18],
                rx_buf[struct_len_off + 19],
                rx_buf[struct_len_off + 20],
                rx_buf[struct_len_off + 21],
            ]),
            rx_meta.ack_frame_counter
        );

        let (dec_psdu, dec_rx_meta) = decode_stream_raw_rx(&rx_buf[..rx_n]).unwrap();
        assert_eq!(dec_psdu, &psdu);
        assert_eq!(dec_rx_meta, rx_meta);

        // Non-zero ack_len < 5 in `t(C L)` must be rejected with TooShort.
        for bad_ack_len in 1u16..=4 {
            let mut bad_ack = rx_buf;
            bad_ack[struct_len_off + 15..struct_len_off + 17]
                .copy_from_slice(&bad_ack_len.to_le_bytes());
            assert_eq!(
                decode_stream_raw_rx(&bad_ack[..struct_len_off + 17 + bad_ack_len as usize]),
                Err(SpinelError::TooShort),
                "ack_len={bad_ack_len} must be rejected"
            );
        }
        // Empty `t(C L)` (ack_len == 0) decodes with zeroed ack_key_id / ack_frame_counter.
        let mut empty_ack_struct = rx_buf;
        empty_ack_struct[struct_len_off + 15..struct_len_off + 17]
            .copy_from_slice(&0u16.to_le_bytes());
        let (_, empty_ack_meta) =
            decode_stream_raw_rx(&empty_ack_struct[..struct_len_off + 17]).unwrap();
        assert_eq!(empty_ack_meta.ack_key_id, 0);
        assert_eq!(empty_ack_meta.ack_frame_counter, 0);

        // Truncated RX buffer or undersized struct_len must fail with TooShort.
        assert_eq!(
            decode_stream_raw_rx(&rx_buf[..rx_n - 1]),
            Err(SpinelError::TooShort)
        );
        assert_eq!(decode_stream_raw_rx(&[0x01]), Err(SpinelError::TooShort));
        let mut bad_struct = rx_buf;
        bad_struct[struct_len_off..struct_len_off + 2].copy_from_slice(&9u16.to_le_bytes());
        assert_eq!(
            decode_stream_raw_rx(&bad_struct[..rx_n]),
            Err(SpinelError::TooShort)
        );
        // 1-byte truncated vendor struct `t(i)` length prefix must fail with TooShort.
        assert_eq!(
            decode_stream_raw_rx(&rx_buf[..struct_len_off + 13]),
            Err(SpinelError::TooShort)
        );
        // 1-byte truncated trailing `t(C L)` length prefix must fail with TooShort.
        assert_eq!(
            decode_stream_raw_rx(&rx_buf[..struct_len_off + 16]),
            Err(SpinelError::TooShort)
        );

        let tx_meta = StreamRawTxMeta {
            channel: 20,
            max_csma_backoffs: 4,
            max_frame_retries: 3,
            csma_ca_enabled: true,
            is_header_updated: false,
            is_a_retransmit: true,
            is_security_processed: true,
            tx_delay_us: 12_500,
            tx_delay_base_time_us: 1_000_000,
        };
        let mut tx_buf = [0u8; 64];
        let tx_n = encode_stream_raw_tx(&psdu, &tx_meta, &mut tx_buf).unwrap();
        assert_eq!(tx_n, psdu.len() + STREAM_RAW_TX_META_OVERHEAD);
        assert_eq!(
            u16::from_le_bytes([tx_buf[0], tx_buf[1]]) as usize,
            psdu.len()
        );

        let (dec_tx_psdu, dec_tx_meta) = decode_stream_raw_tx(&tx_buf[..tx_n]).unwrap();
        assert_eq!(dec_tx_psdu, &psdu);
        assert_eq!(dec_tx_meta, tx_meta);

        // Truncated PSDU or length header must still fail with TooShort.
        assert_eq!(decode_stream_raw_tx(&[0x01]), Err(SpinelError::TooShort));
        assert_eq!(
            decode_stream_raw_tx(&tx_buf[..2 + psdu.len() - 1]),
            Err(SpinelError::TooShort)
        );
        assert_eq!(
            encode_stream_raw_tx(&psdu, &tx_meta, &mut tx_buf[..tx_n - 1]),
            Err(SpinelError::BufferTooSmall)
        );
    }

    #[test]
    fn decode_stream_raw_tx_short_trailers_use_safe_defaults() {
        let psdu = [0x61u8, 0x88, 0x42, 0x34, 0x12, 0x11, 0x22];
        let full_meta = StreamRawTxMeta {
            channel: 20,
            max_csma_backoffs: 5,
            max_frame_retries: 2,
            csma_ca_enabled: false,
            is_header_updated: true,
            is_a_retransmit: true,
            is_security_processed: true,
            tx_delay_us: 12_500,
            tx_delay_base_time_us: 1_000_000,
        };
        let mut buf = [0u8; 64];
        let full_len = encode_stream_raw_tx(&psdu, &full_meta, &mut buf).unwrap();
        let psdu_end = 2 + psdu.len();

        // 0-byte trailer: all fields take safe defaults.
        let (p0, m0) = decode_stream_raw_tx(&buf[..psdu_end]).unwrap();
        assert_eq!(p0, &psdu);
        assert_eq!(
            m0,
            StreamRawTxMeta {
                channel: 0,
                max_csma_backoffs: 4,
                max_frame_retries: 3,
                csma_ca_enabled: true,
                is_header_updated: false,
                is_a_retransmit: false,
                is_security_processed: false,
                tx_delay_us: 0,
                tx_delay_base_time_us: 0,
            }
        );

        // 3-byte trailer: channel, max_csma_backoffs, max_frame_retries parsed; rest defaulted.
        let (p3, m3) = decode_stream_raw_tx(&buf[..psdu_end + 3]).unwrap();
        assert_eq!(p3, &psdu);
        assert_eq!(
            m3,
            StreamRawTxMeta {
                channel: 20,
                max_csma_backoffs: 5,
                max_frame_retries: 2,
                csma_ca_enabled: true,
                is_header_updated: false,
                is_a_retransmit: false,
                is_security_processed: false,
                tx_delay_us: 0,
                tx_delay_base_time_us: 0,
            }
        );

        // 7-byte trailer (typical older Spinel / zoh omitting tx_delay fields).
        let (p7, m7) = decode_stream_raw_tx(&buf[..psdu_end + 7]).unwrap();
        assert_eq!(p7, &psdu);
        assert_eq!(
            m7,
            StreamRawTxMeta {
                channel: 20,
                max_csma_backoffs: 5,
                max_frame_retries: 2,
                csma_ca_enabled: false,
                is_header_updated: true,
                is_a_retransmit: true,
                is_security_processed: true,
                tx_delay_us: 0,
                tx_delay_base_time_us: 0,
            }
        );

        // Full 15-byte trailer: all fields parsed verbatim.
        let (p15, m15) = decode_stream_raw_tx(&buf[..full_len]).unwrap();
        assert_eq!(p15, &psdu);
        assert_eq!(m15, full_meta);
    }

    #[test]
    fn eui64_be_codec_roundtrip_and_length_checks() {
        let addr: u64 = 0x0102_0304_0506_0708;
        let wire = encode_eui64_be(addr);
        assert_eq!(wire, [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
        assert_eq!(decode_eui64_be(&wire), Ok(addr));
        assert_eq!(decode_eui64_be(&wire[..7]), Err(SpinelError::TooShort));
        assert_eq!(decode_eui64_be(&[0u8; 9]), Err(SpinelError::TooShort));
    }

    #[test]
    fn encode_spinel_frame_rejects_cmd_prop_mismatch() {
        let mut out = [0u8; 32];

        // Commands requiring a property must fail when prop is None.
        for cmd in [
            SpinelCmd::PropValueGet,
            SpinelCmd::PropValueSet,
            SpinelCmd::PropValueInsert,
            SpinelCmd::PropValueRemove,
            SpinelCmd::PropValueIs,
            SpinelCmd::PropValueInserted,
            SpinelCmd::PropValueRemoved,
        ] {
            let bad = SpinelFrame {
                header: SpinelHeader::new(Iid::Thread, 1),
                cmd,
                prop: None,
                payload: &[],
            };
            assert_eq!(
                encode_spinel_frame(&bad, &mut out),
                Err(SpinelError::InvalidHeader)
            );
        }

        // Commands without a property must fail when prop is Some.
        for cmd in [SpinelCmd::Reset, SpinelCmd::SoftResetIid] {
            let bad = SpinelFrame {
                header: SpinelHeader::new(Iid::Control, 2),
                cmd,
                prop: Some(SpinelProp::LastStatus),
                payload: &[],
            };
            assert_eq!(
                encode_spinel_frame(&bad, &mut out),
                Err(SpinelError::InvalidHeader)
            );
        }

        // Valid combinations continue to encode and decode cleanly.
        let reset = SpinelFrame {
            header: SpinelHeader::new(Iid::Thread, 0),
            cmd: SpinelCmd::Reset,
            prop: None,
            payload: &[],
        };
        let n = encode_spinel_frame(&reset, &mut out).unwrap();
        assert_eq!(decode_spinel_frame(&out[..n]).unwrap(), reset);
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

        fn fill_bytes(&mut self, dst: &mut [u8]) {
            for chunk in dst.chunks_mut(8) {
                let v = self.next_u64().to_le_bytes();
                chunk.copy_from_slice(&v[..chunk.len()]);
            }
        }
    }

    #[test]
    fn spinel_and_hdlc_malformed_inputs_and_edge_cases() {
        // 1. Malformed varints
        assert_eq!(decode_uint21(&[]), Err(SpinelError::TooShort));
        assert_eq!(decode_uint21(&[0x80]), Err(SpinelError::TooShort));
        assert_eq!(decode_uint21(&[0x80, 0x80]), Err(SpinelError::TooShort));
        assert_eq!(
            decode_uint21(&[0x80, 0x80, 0x80]),
            Err(SpinelError::InvalidUint21)
        );

        // 2. Bad header flags (top 2 bits != 0b10)
        for bad_hdr in [0x00u8, 0x3F, 0x40, 0x7F, 0xC0, 0xFF] {
            assert_eq!(
                SpinelHeader::from_byte(bad_hdr),
                Err(SpinelError::InvalidHeader)
            );
            assert_eq!(
                decode_spinel_frame(&[bad_hdr, 0x01]),
                Err(SpinelError::InvalidHeader)
            );
        }

        // 3. Noop cmd ID (0) and unknown cmd IDs
        assert_eq!(
            decode_spinel_frame(&[0x80, 0x00]),
            Ok(SpinelFrame {
                header: SpinelHeader::new(Iid::Thread, 0),
                cmd: SpinelCmd::Noop,
                prop: None,
                payload: &[],
            })
        );
        assert_eq!(
            decode_spinel_frame(&[0x81, 0x09]),
            Err(SpinelError::UnknownCmd(9))
        );
        assert_eq!(
            decode_spinel_frame(&[0x82, 0x81, 0x78]),
            Err(SpinelError::UnknownCmd(0x3C01))
        );

        // 4. Truncated / malformed prop varint
        assert_eq!(
            decode_spinel_frame(&[0x81, SpinelCmd::PropValueGet as u8]),
            Err(SpinelError::TooShort)
        );
        assert_eq!(
            decode_spinel_frame(&[0x81, SpinelCmd::PropValueSet as u8, 0x80]),
            Err(SpinelError::TooShort)
        );
        assert_eq!(
            decode_spinel_frame(&[0x81, SpinelCmd::PropValueIs as u8, 0x80, 0x80]),
            Err(SpinelError::TooShort)
        );
        assert_eq!(
            decode_spinel_frame(&[0x81, SpinelCmd::PropValueIs as u8, 0x80, 0x80, 0x80]),
            Err(SpinelError::InvalidUint21)
        );

        // 5. HdlcDecoder trailing escape (0x7D, 0x7E) & 1-byte frame (both push_byte & push_slice)
        let trailing_escape = [HDLC_FLAG, 0x81, HDLC_ESCAPE, HDLC_FLAG];
        let mut dec: HdlcDecoder<64> = HdlcDecoder::new();
        let mut last = None;
        for &b in &trailing_escape {
            if let Some(res) = dec.push_byte(b) {
                last = Some(res.map(|_| ()));
            }
        }
        assert_eq!(last, Some(Err(SpinelError::InvalidEscape)));

        dec.reset();
        let (used, res) = dec.push_slice(&trailing_escape);
        assert_eq!(used, trailing_escape.len());
        assert_eq!(res, Some(Err(SpinelError::InvalidEscape)));

        let one_byte_frame = [HDLC_FLAG, 0xAA, HDLC_FLAG];
        dec.reset();
        let mut last = None;
        for &b in &one_byte_frame {
            if let Some(res) = dec.push_byte(b) {
                last = Some(res.map(|_| ()));
            }
        }
        assert_eq!(last, Some(Err(SpinelError::TooShort)));

        dec.reset();
        let (used, res) = dec.push_slice(&one_byte_frame);
        assert_eq!(used, one_byte_frame.len());
        assert_eq!(res, Some(Err(SpinelError::TooShort)));

        // Recovery after malformed frames on a subsequent valid frame
        let valid_payload = [0x81, 0x02, 0x00];
        let mut wire = [0u8; 32];
        let n = encode_hdlc(&valid_payload, &mut wire).unwrap();
        let (used2, res2) = dec.push_slice(&wire[..n]);
        assert_eq!(used2, n);
        assert_eq!(res2, Some(Ok(valid_payload.as_slice())));
    }

    #[test]
    fn spinel_property_roundtrip_and_fuzz_no_panics() {
        let mut rng = SplitMix64(0x5B1B_E100_2026_1504);
        let iids = [Iid::Thread, Iid::Zigbee, Iid::Control, Iid::Reserved];
        let cmds = [
            SpinelCmd::Reset,
            SpinelCmd::PropValueGet,
            SpinelCmd::PropValueSet,
            SpinelCmd::PropValueInsert,
            SpinelCmd::PropValueRemove,
            SpinelCmd::PropValueIs,
            SpinelCmd::PropValueInserted,
            SpinelCmd::PropValueRemoved,
            SpinelCmd::SoftResetIid,
        ];
        let known_props = [
            SpinelProp::LastStatus,
            SpinelProp::ProtocolVersion,
            SpinelProp::NcpVersion,
            SpinelProp::HwAddr,
            SpinelProp::PhyChan,
            SpinelProp::Mac154PanId,
            SpinelProp::StreamRaw,
            SpinelProp::RcpMacKey,
            SpinelProp::RadioCaps,
            SpinelProp::MaxChildren,
            SpinelProp::MacSecurityKey,
            SpinelProp::StreamRawScheduled,
        ];

        // 1. 2,000 random (Iid, tid, cmd, prop, payload) Spinel + HDLC roundtrips.
        let mut payload_buf = [0u8; 96];
        let mut raw_buf = [0u8; 128];
        let mut hdlc_buf = [0u8; 300];
        let mut dec_byte: HdlcDecoder<256> = HdlcDecoder::new();
        let mut dec_slice: HdlcDecoder<256> = HdlcDecoder::new();

        for _ in 0..2_000 {
            let iid = iids[(rng.next_u64() as usize) % iids.len()];
            let tid = (rng.next_u64() & 0x0F) as u8;
            let cmd = cmds[(rng.next_u64() as usize) % cmds.len()];
            let prop = if cmd.has_prop() {
                if (rng.next_u64() & 1) == 0 {
                    Some(known_props[(rng.next_u64() as usize) % known_props.len()])
                } else {
                    Some(SpinelProp::from_u32((rng.next_u64() as u32) & MAX_UINT21))
                }
            } else {
                None
            };
            let plen = (rng.next_u64() as usize) % (payload_buf.len() + 1);
            rng.fill_bytes(&mut payload_buf[..plen]);

            let frame = SpinelFrame {
                header: SpinelHeader::new(iid, tid),
                cmd,
                prop,
                payload: &payload_buf[..plen],
            };
            let raw_len = encode_spinel_frame(&frame, &mut raw_buf).unwrap();
            let decoded = decode_spinel_frame(&raw_buf[..raw_len]).unwrap();
            assert_eq!(decoded, frame);

            // Roundtrip through HDLC-Lite push_byte and push_slice as well.
            let hdlc_len = encode_hdlc(&raw_buf[..raw_len], &mut hdlc_buf).unwrap();

            dec_byte.reset();
            let mut got_byte = false;
            for &b in &hdlc_buf[..hdlc_len] {
                if let Some(res) = dec_byte.push_byte(b) {
                    let pl = res.unwrap();
                    assert_eq!(decode_spinel_frame(pl).unwrap(), frame);
                    got_byte = true;
                }
            }
            assert!(got_byte);

            dec_slice.reset();
            let (used, res) = dec_slice.push_slice(&hdlc_buf[..hdlc_len]);
            assert_eq!(used, hdlc_len);
            assert_eq!(decode_spinel_frame(res.unwrap().unwrap()).unwrap(), frame);
        }

        // 2. 5,000 arbitrary byte slices asserting no panics.
        let mut fuzz_buf = [0u8; 160];
        let mut fuzz_dec: HdlcDecoder<64> = HdlcDecoder::new();
        for _ in 0..5_000 {
            let n = (rng.next_u64() as usize) % (fuzz_buf.len() + 1);
            rng.fill_bytes(&mut fuzz_buf[..n]);
            let slice = &fuzz_buf[..n];
            let _ = decode_uint21(slice);
            let _ = decode_spinel_frame(slice);
            let _ = decode_stream_raw_rx(slice);
            let _ = decode_stream_raw_tx(slice);

            fuzz_dec.reset();
            for &b in slice {
                let _ = fuzz_dec.push_byte(b);
            }
            fuzz_dec.reset();
            let mut rem = slice;
            while !rem.is_empty() {
                let (used, _) = fuzz_dec.push_slice(rem);
                assert!(used > 0);
                rem = &rem[used..];
            }
        }
    }

    #[test]
    fn mac_scan_spinel_props_roundtrip() {
        for (prop, id) in [
            (SpinelProp::MacScanState, 48u32),
            (SpinelProp::MacScanMask, 49u32),
            (SpinelProp::MacScanPeriod, 50u32),
        ] {
            assert_eq!(prop.to_u32(), id);
            assert_eq!(SpinelProp::from_u32(id), prop);
        }
    }

    #[test]
    fn spinel_cmd_inserted_removed_roundtrip() {
        for (cmd, id) in [
            (SpinelCmd::PropValueInserted, 7u32),
            (SpinelCmd::PropValueRemoved, 8u32),
        ] {
            assert_eq!(cmd.to_u32(), id);
            assert_eq!(SpinelCmd::from_u32(id), Ok(cmd));
            assert!(cmd.has_prop());

            let frame = SpinelFrame {
                header: SpinelHeader::new(Iid::Thread, 3),
                cmd,
                prop: Some(SpinelProp::MacSrcMatchShortEntries),
                payload: &[0x34, 0x12],
            };
            let mut buf = [0u8; 32];
            let n = encode_spinel_frame(&frame, &mut buf).unwrap();
            assert_eq!(decode_spinel_frame(&buf[..n]).unwrap(), frame);
        }
    }

    #[test]
    fn stream_raw_rx_edge_cases_and_legacy_variants() {
        let psdu = [0x41u8, 0x88, 0x01, 0xCD, 0xAB];
        let mut buf = [0u8; 64];

        // 1. rx_error >= 128 encodes as 2-byte uint21 and roundtrips cleanly.
        let high_err_meta = StreamRawRxMeta {
            rssi: -62,
            noise_floor: -95,
            flags: SPINEL_MD_FLAG_ACKED_FP | SPINEL_MD_FLAG_ACKED_SEC,
            channel: 15,
            lqi: 240,
            timestamp_us: 0x0102_0304_0506_0708,
            rx_error: 200,
            ack_key_id: 5,
            ack_frame_counter: 0xDEAD_BEEF,
        };
        let n = encode_stream_raw_rx(&psdu, &high_err_meta, &mut buf).unwrap();
        // 2-byte uint21 adds 1 byte over STREAM_RAW_RX_META_OVERHEAD.
        assert_eq!(n, psdu.len() + STREAM_RAW_RX_META_OVERHEAD + 1);
        let (dec_psdu, dec_meta) = decode_stream_raw_rx(&buf[..n]).unwrap();
        assert_eq!(dec_psdu, &psdu);
        assert_eq!(dec_meta, high_err_meta);

        // 2. struct_len > 10 (extra trailing bytes in t(C C X)) and ack_len > 5 (extra bytes in t(C L)).
        let mut wire = [0u8; 64];
        let mut pos = 0;
        wire[pos..pos + 2].copy_from_slice(&(psdu.len() as u16).to_le_bytes());
        pos += 2;
        wire[pos..pos + psdu.len()].copy_from_slice(&psdu);
        pos += psdu.len();
        wire[pos] = (-50i8) as u8;
        wire[pos + 1] = (-90i8) as u8;
        wire[pos + 2..pos + 4].copy_from_slice(&SPINEL_MD_FLAG_ACKED_SEC.to_le_bytes());
        // struct_len = 13 (10 standard bytes + 3 future extension bytes)
        wire[pos + 4..pos + 6].copy_from_slice(&13u16.to_le_bytes());
        pos += 6;
        wire[pos] = 20; // channel
        wire[pos + 1] = 200; // lqi
        wire[pos + 2..pos + 10].copy_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        wire[pos + 10..pos + 13].copy_from_slice(&[0xAA, 0xBB, 0xCC]); // extra struct bytes
        pos += 13;
        // t(i): vlen = 1, rx_error = 3
        wire[pos..pos + 2].copy_from_slice(&1u16.to_le_bytes());
        wire[pos + 2] = 3;
        pos += 3;
        // t(C L ...): ack_len = 8 (5 standard bytes + 3 future extension bytes)
        wire[pos..pos + 2].copy_from_slice(&8u16.to_le_bytes());
        wire[pos + 2] = 9; // ack_key_id
        wire[pos + 3..pos + 7].copy_from_slice(&0xCAFE_BABEu32.to_le_bytes());
        wire[pos + 7..pos + 10].copy_from_slice(&[0xDD, 0xEE, 0xFF]);
        pos += 10;

        let (p_ext, m_ext) = decode_stream_raw_rx(&wire[..pos]).unwrap();
        assert_eq!(p_ext, &psdu);
        assert_eq!(m_ext.rssi, -50);
        assert_eq!(m_ext.noise_floor, -90);
        assert_eq!(m_ext.flags, SPINEL_MD_FLAG_ACKED_SEC);
        assert_eq!(m_ext.channel, 20);
        assert_eq!(m_ext.lqi, 200);
        assert_eq!(m_ext.timestamp_us, 0x1122_3344_5566_7788);
        assert_eq!(m_ext.rx_error, 3);
        assert_eq!(m_ext.ack_key_id, 9);
        assert_eq!(m_ext.ack_frame_counter, 0xCAFE_BABE);

        // 3. Legacy frames omitting t(C L) only, and omitting both t(i) and t(C L).
        let base_end = 2 + psdu.len() + 6 + 13; // right after t(C C X)
        let after_v_end = base_end + 3; // right after t(i)
        let (p_no_ack, m_no_ack) = decode_stream_raw_rx(&wire[..after_v_end]).unwrap();
        assert_eq!(p_no_ack, &psdu);
        assert_eq!(m_no_ack.rx_error, 3);
        assert_eq!(m_no_ack.ack_key_id, 0);
        assert_eq!(m_no_ack.ack_frame_counter, 0);

        let (p_legacy, m_legacy) = decode_stream_raw_rx(&wire[..base_end]).unwrap();
        assert_eq!(p_legacy, &psdu);
        assert_eq!(m_legacy.rx_error, 0);
        assert_eq!(m_legacy.ack_key_id, 0);
        assert_eq!(m_legacy.ack_frame_counter, 0);

        // 4. Malformed uint21 in t(i) returns InvalidUint21.
        let mut bad_v = wire;
        bad_v[base_end..base_end + 2].copy_from_slice(&3u16.to_le_bytes());
        bad_v[base_end + 2..base_end + 5].copy_from_slice(&[0x80, 0x80, 0x80]);
        assert_eq!(
            decode_stream_raw_rx(&bad_v[..base_end + 5]),
            Err(SpinelError::InvalidUint21)
        );
    }
}
