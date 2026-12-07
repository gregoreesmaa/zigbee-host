//! Zigbee PRO Network (NWK) Layer (Zigbee PRO `05-3474-23` Chapter 3 & §4.3):
//! - NWK Header & Frame Control encoding/decoding (§3.3.1)
//! - Zigbee NWK Auxiliary Security Header & real AES-128-CCM* encryption/decryption (§4.3, §4.5)
//! - Zigbee PRO Beacon payload encoder with `MAX_END_DEVICE_CHILDREN = 0` (`end_device_capacity = false`) (§3.6.7)
//! - Neighbor / Router table, Source Route cache, `Link Status` (`0x08`), `MTORR` (`0x01`), and `Route Record` (`0x05`) (§3.4, §3.6.3)

use alloc::vec;
use alloc::vec::Vec;

use crate::fxhash::FxHashMap;

use ieee802154_core::aes_ccm::{
    ccm_star_decrypt_with_cipher, ccm_star_encrypt_with_cipher, Aes128, CcmError, SecurityLevel,
};
use ieee802154_core::frame::MAX_PSDU_LEN;
use zeroize::Zeroize;

/// Zigbee PRO NWK protocol version (`2`).
pub const NWK_PROTOCOL_VERSION_PRO: u8 = 2;

/// Zigbee PRO Inter-PAN Stub NWK Frame Control (`frame_type = 3`, `protocol_version = 2`,
/// `discover_route = 0`, `security = 0`, per Zigbee PRO / BDB `13-0402` §10.2.1).
pub const NWK_INTERPAN_FCF: [u8; 2] = [0x0B, 0x00];

/// Return `true` if `bytes` begins with a Zigbee PRO Inter-PAN Stub NWK Frame Control
/// (`frame_type = 3`, 4-bit `protocol_version = 2` -> `(bytes[0] & 0x3F) == 0x0B`).
pub const fn is_interpan_nwk_fcf(bytes: &[u8]) -> bool {
    bytes.len() >= 2 && (bytes[0] & 0x3F) == 0x0B
}

/// Return `true` if `bytes` begins with a Zigbee Green Power Stub NWK Frame Control
/// (ZGP `14-0563` §A.1.4.1.1: `frame_type in {0 (Data), 1 (Maintenance)}`,
/// 4-bit `protocol_version = 3` in bits 2..=5 -> `(bytes[0] & 0x3C) == 0x0C && (bytes[0] & 0x03) <= 0x01`).
pub const fn is_green_power_nwk_fcf(bytes: &[u8]) -> bool {
    !bytes.is_empty() && (bytes[0] & 0x3C) == 0x0C && (bytes[0] & 0x03) <= 0x01
}

/// Zigbee PRO Stack Profile (`2`).
pub const ZIGBEE_PRO_STACK_PROFILE: u8 = 2;

/// Default maximum direct end-device children on the MultiPAN coordinator (`0`).
///
/// Setting this to `0` forces `end_device_capacity = false` in coordinator beacons so
/// sleepy end devices attach to always-on mains routers instead of the coordinator.
pub const MAX_END_DEVICE_CHILDREN: u8 = 0;

/// Broadcast address for all routers and the coordinator (`0xFFFC`).
pub const NWK_BROADCAST_ROUTERS: u16 = 0xFFFC;
/// Broadcast address for all RxOnWhenIdle devices (`0xFFFD`).
pub const NWK_BROADCAST_RX_ON_IDLE: u16 = 0xFFFD;
/// Broadcast address for all devices including sleepy end devices (`0xFFFF`).
pub const NWK_BROADCAST_ALL: u16 = 0xFFFF;

/// NWK Command ID: Route Request (also used for MTORR).
pub const NWK_CMD_ROUTE_REQUEST: u8 = 0x01;
/// NWK Command ID: Route Reply.
pub const NWK_CMD_ROUTE_REPLY: u8 = 0x02;
/// NWK Command ID: Network Status.
pub const NWK_CMD_NETWORK_STATUS: u8 = 0x03;
/// NWK Command ID: Leave.
pub const NWK_CMD_LEAVE: u8 = 0x04;
/// NWK Command ID: Route Record (for Many-to-One source routing).
pub const NWK_CMD_ROUTE_RECORD: u8 = 0x05;
/// NWK Command ID: Rejoin Request (Zigbee PRO r22 §3.4.6).
pub const NWK_CMD_REJOIN_REQUEST: u8 = 0x06;
/// NWK Command ID: Rejoin Response (Zigbee PRO r22 §3.4.7).
pub const NWK_CMD_REJOIN_RESPONSE: u8 = 0x07;
/// NWK Command ID: Link Status.
pub const NWK_CMD_LINK_STATUS: u8 = 0x08;
/// NWK Command ID: Network Report (`05-3474-23` §3.4.9, pp. 309–311).
pub const NWK_CMD_NETWORK_REPORT: u8 = 0x09;
/// NWK Command ID: Network Update (`05-3474-23` §3.4.10, pp. 311–312).
pub const NWK_CMD_NETWORK_UPDATE: u8 = 0x0A;
/// NWK Command ID: End Device Timeout Request (Zigbee PRO r22 §3.4.11 / Table 3-54).
pub const NWK_CMD_END_DEVICE_TIMEOUT_REQ: u8 = 0x0B;
/// NWK Command ID: End Device Timeout Response (Zigbee PRO r22 §3.4.12).
pub const NWK_CMD_END_DEVICE_TIMEOUT_RSP: u8 = 0x0C;

/// `Network Report` command options report type: PAN ID conflict (`05-3474-23` Figure 3-25, p. 310).
pub const NWK_REPORT_TYPE_PAN_ID_CONFLICT: u8 = 0x00;
/// `Network Update` command options update type: PAN ID update (`05-3474-23` Figure 3-29, p. 312).
pub const NWK_UPDATE_TYPE_PAN_ID_UPDATE: u8 = 0x00;

/// `nwkPassiveAckTimeout`: 500 ms (`05-3474-23` §3.6.6 / Table 3-44, pp. 325, 394).
pub const NWK_PASSIVE_ACK_TIMEOUT_US: u64 = 500_000;
/// `nwkMaxBroadcastRetries`: 3 (`05-3474-23` §3.6.6 / Table 3-44, pp. 325, 394).
pub const NWK_MAX_BROADCAST_RETRIES: u8 = 3;

/// End Device Timeout Response Status: Success (`0x00`, `05-3474-23` Table 3-61).
pub const ED_TIMEOUT_STATUS_SUCCESS: u8 = 0x00;
/// End Device Timeout Response Status: Incorrect Value (`0x01`, `05-3474-23` Table 3-61).
pub const ED_TIMEOUT_STATUS_INCORRECT_VALUE: u8 = 0x01;
/// End Device Timeout Response Status: Unsupported Feature (`0x02`, `05-3474-23` Table 3-61).
pub const ED_TIMEOUT_STATUS_UNSUPPORTED_FEATURE: u8 = 0x02;

/// End Device Timeout Response Parent Information bit 0: MAC Data Poll Keepalive supported.
pub const ED_TIMEOUT_PARENT_MAC_DATA_POLL_KEEPALIVE: u8 = 0x01;
/// End Device Timeout Response Parent Information bit 1: End Device Timeout Request Keepalive supported.
pub const ED_TIMEOUT_PARENT_END_DEVICE_TIMEOUT_REQ_KEEPALIVE: u8 = 0x02;

/// Maximum number of distinct source routes cached per destination short address (`K <= 3`).
pub const MAX_SOURCE_ROUTES_PER_DEST: usize = 3;
/// Maximum number of relay hops permitted in a Zigbee PRO source route (`12`, fitting inside 802.15.4 MTU).
pub const MAX_SOURCE_ROUTE_HOPS: usize = 12;

/// Periodic Link Status broadcast interval (`15 s` per Zigbee PRO §3.4.8 `nwkLinkStatusPeriod`).
pub const LINK_STATUS_PERIOD_US: u64 = 15_000_000;
/// Maximum router entries included in a single Link Status frame (Top-20 per Zigbee PRO §3.4.8).
pub const LINK_STATUS_MAX_ENTRIES: usize = 20;
/// Number of missed Link Status intervals (`nwkRouterAgeLimit = 3`) before zeroing `outgoing_cost`
/// per Zigbee PRO `05-3474-23` §3.6.4.4.4.
pub const LINK_STATUS_MAX_MISSED: u8 = 3;
/// Default periodic concentrator Many-to-One Route Request (`MTORR`) discovery interval (`60 s`,
/// `nwkConcentratorDiscoveryTime` per `05-3474-23` §3.6.4.5.1).
pub const DEFAULT_MTORR_PERIOD_US: u64 = 60_000_000;

/// NWK Network Status Code: Legacy No Route Available (`0x00`, `05-3474-23` Table 3-56).
pub const NWK_STATUS_NO_ROUTE_AVAILABLE: u8 = 0x00;
/// NWK Network Status Code: Legacy Link Failure (`0x01`, `05-3474-23` Table 3-56).
pub const NWK_STATUS_LEGACY_LINK_FAILURE: u8 = 0x01;
/// NWK Network Status Code: Link Failure (`0x02`, `05-3474-23` Table 3-56).
pub const NWK_STATUS_LINK_FAILURE: u8 = 0x02;
/// NWK Network Status Code: Source Route Failure (`0x0B`, `05-3474-23` Table 3-56).
pub const NWK_STATUS_SOURCE_ROUTE_FAILURE: u8 = 0x0B;
/// NWK Network Status Code: Many-to-One Route Failure (`0x0C`, `05-3474-23` Table 3-56).
pub const NWK_STATUS_MANY_TO_ONE_ROUTE_FAILURE: u8 = 0x0C;
/// NWK Network Status Code: Address Conflict (`0x0D`, `05-3474-23` Table 3-56).
pub const NWK_STATUS_ADDRESS_CONFLICT: u8 = 0x0D;
/// NWK Network Status Code: PAN Identifier Update (`0x0F`, `05-3474-23` Table 3-56).
pub const NWK_STATUS_PAN_ID_UPDATE: u8 = 0x0F;
/// NWK Network Status Code: Network Address Update (`0x10`, `05-3474-23` Table 3-56).
pub const NWK_STATUS_NETWORK_ADDRESS_UPDATE: u8 = 0x10;
/// NWK Network Status Code: Unknown Command (`0x13`, `05-3474-23` Table 3-56).
pub const NWK_STATUS_UNKNOWN_COMMAND: u8 = 0x13;
/// NWK Network Status Code: PAN ID Conflict Report (`0x14`, `05-3474-23` Table 3-56).
pub const NWK_STATUS_PAN_ID_CONFLICT_REPORT: u8 = 0x14;

/// Errors returned by Zigbee NWK layer operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NwkError {
    TooShort,
    BufferTooSmall,
    InvalidFrameType(u8),
    UnsupportedProtocolVersion(u8),
    InvalidKeyType(u8),
    InvalidKeySeqNum(u8),
    InvalidCommand(u8),
    MissingSourceIeee,
    SecurityNotEnabled,
    ReplayDetected,
    FrameCounterExhausted,
    Crypto(CcmError),
}

impl core::fmt::Display for NwkError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TooShort => f.write_str("NWK frame too short"),
            Self::BufferTooSmall => f.write_str("NWK output buffer too small"),
            Self::InvalidFrameType(v) => write!(f, "invalid NWK frame type: {v}"),
            Self::UnsupportedProtocolVersion(v) => {
                write!(f, "unsupported NWK protocol version: {v}")
            }
            Self::InvalidKeyType(v) => write!(f, "invalid Zigbee key type: {v}"),
            Self::InvalidKeySeqNum(v) => write!(f, "invalid NWK key sequence number: {v}"),
            Self::InvalidCommand(v) => write!(f, "invalid NWK command ID: 0x{v:02x}"),
            Self::MissingSourceIeee => f.write_str("missing NWK source IEEE address"),
            Self::SecurityNotEnabled => f.write_str("NWK security not enabled"),
            Self::ReplayDetected => f.write_str("NWK frame counter replay detected"),
            Self::FrameCounterExhausted => f.write_str("NWK frame counter exhausted"),
            Self::Crypto(e) => write!(f, "NWK crypto error: {e}"),
        }
    }
}

impl core::error::Error for NwkError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Crypto(e) => Some(e),
            _ => None,
        }
    }
}

impl From<CcmError> for NwkError {
    fn from(e: CcmError) -> Self {
        Self::Crypto(e)
    }
}

/// NWK Frame Type (FCF bits 0..2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum NwkFrameType {
    Data = 0,
    Command = 1,
}

impl NwkFrameType {
    pub const fn from_u8(v: u8) -> Result<Self, NwkError> {
        match v {
            0 => Ok(Self::Data),
            1 => Ok(Self::Command),
            other => Err(NwkError::InvalidFrameType(other)),
        }
    }
}

/// NWK Discover Route control (FCF bits 6..8).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum NwkDiscoverRoute {
    Suppress = 0,
    Enable = 1,
}

impl NwkDiscoverRoute {
    pub const fn from_u8(v: u8) -> Self {
        match v & 0x03 {
            1 => Self::Enable,
            _ => Self::Suppress,
        }
    }
}

/// Decoded 16-bit Zigbee NWK Frame Control Field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NwkFrameControl {
    pub frame_type: NwkFrameType,
    pub protocol_version: u8,
    pub discover_route: NwkDiscoverRoute,
    pub multicast: bool,
    pub security: bool,
    pub source_route: bool,
    pub dst_ieee: bool,
    pub src_ieee: bool,
    pub end_device_initiator: bool,
}

impl NwkFrameControl {
    /// Create a standard Zigbee PRO NWK Data Frame Control with security enabled.
    pub const fn data_secured() -> Self {
        Self {
            frame_type: NwkFrameType::Data,
            protocol_version: NWK_PROTOCOL_VERSION_PRO,
            discover_route: NwkDiscoverRoute::Enable,
            multicast: false,
            security: true,
            source_route: false,
            dst_ieee: false,
            src_ieee: false,
            end_device_initiator: false,
        }
    }

    /// Create a standard Zigbee PRO NWK Command Frame Control with security enabled.
    pub const fn command_secured() -> Self {
        Self {
            frame_type: NwkFrameType::Command,
            protocol_version: NWK_PROTOCOL_VERSION_PRO,
            discover_route: NwkDiscoverRoute::Suppress,
            multicast: false,
            security: true,
            source_route: false,
            dst_ieee: false,
            src_ieee: false,
            end_device_initiator: false,
        }
    }

    pub const fn to_u16(&self) -> u16 {
        (self.frame_type as u16)
            | (((self.protocol_version & 0x0F) as u16) << 2)
            | ((self.discover_route as u16) << 6)
            | ((self.multicast as u16) << 8)
            | ((self.security as u16) << 9)
            | ((self.source_route as u16) << 10)
            | ((self.dst_ieee as u16) << 11)
            | ((self.src_ieee as u16) << 12)
            | ((self.end_device_initiator as u16) << 13)
    }

    pub fn from_u16(raw: u16) -> Result<Self, NwkError> {
        let frame_type = NwkFrameType::from_u8((raw & 0x03) as u8)?;
        let protocol_version = ((raw >> 2) & 0x0F) as u8;
        if protocol_version != NWK_PROTOCOL_VERSION_PRO {
            return Err(NwkError::UnsupportedProtocolVersion(protocol_version));
        }
        let discover_route = NwkDiscoverRoute::from_u8(((raw >> 6) & 0x03) as u8);
        Ok(Self {
            frame_type,
            protocol_version,
            discover_route,
            multicast: (raw & (1 << 8)) != 0,
            security: (raw & (1 << 9)) != 0,
            source_route: (raw & (1 << 10)) != 0,
            dst_ieee: (raw & (1 << 11)) != 0,
            src_ieee: (raw & (1 << 12)) != 0,
            end_device_initiator: (raw & (1 << 13)) != 0,
        })
    }
}

/// Optional NWK Source Route subframe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceRouteSubframe {
    pub relay_index: u8,
    pub relays: Vec<u16>,
}

/// Decoded Zigbee PRO NWK Header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NwkHeader {
    pub frame_ctrl: NwkFrameControl,
    pub dst_addr: u16,
    pub src_addr: u16,
    pub radius: u8,
    pub seq_num: u8,
    pub dst_ieee: Option<u64>,
    pub src_ieee: Option<u64>,
    pub multicast_ctrl: Option<u8>,
    pub source_route: Option<SourceRouteSubframe>,
}

impl NwkHeader {
    /// Return the exact encoded byte length of this NWK header.
    pub fn encoded_len(&self) -> usize {
        let relays = self
            .source_route
            .as_ref()
            .map(|sr| (sr.relay_index, sr.relays.as_slice()));
        self.encoded_len_with_relays(relays)
    }

    /// Return the exact encoded byte length of this NWK header with an optional borrowed
    /// `(relay_index, relays)` source route.
    pub(crate) fn encoded_len_with_relays(&self, source_route: Option<(u8, &[u16])>) -> usize {
        let mut len = 8;
        if self.dst_ieee.is_some() {
            len += 8;
        }
        if self.src_ieee.is_some() {
            len += 8;
        }
        if self.multicast_ctrl.is_some() {
            len += 1;
        }
        if let Some((_, relays)) = source_route {
            len += 2 + relays.len() * 2;
        }
        len
    }

    /// Fallibly encode the NWK header into `buf` (little-endian), returning bytes written
    /// or [`NwkError::BufferTooSmall`] if `buf.len() < self.encoded_len()`.
    pub fn try_encode_into(&self, buf: &mut [u8]) -> Result<usize, NwkError> {
        let relays = self
            .source_route
            .as_ref()
            .map(|sr| (sr.relay_index, sr.relays.as_slice()));
        self.try_encode_with_relays_into(relays, buf)
    }

    /// Encode the NWK header into `buf` (little-endian), returning bytes written.
    ///
    /// # Panics
    /// Panics if `buf.len() < self.encoded_len()`. Prefer [`Self::try_encode_into`].
    pub fn encode_into(&self, buf: &mut [u8]) -> usize {
        let Ok(n) = self.try_encode_into(buf) else {
            panic!("NwkHeader::encode_into: buffer too small");
        };
        n
    }

    /// Fallibly encode the NWK header into `buf` using optional borrowed `(relay_index, relays)`
    /// without cloning a `Vec<u16>`.
    pub(crate) fn try_encode_with_relays_into(
        &self,
        source_route: Option<(u8, &[u16])>,
        buf: &mut [u8],
    ) -> Result<usize, NwkError> {
        if let Some((_, relays)) = source_route {
            if relays.len() > u8::MAX as usize {
                return Err(NwkError::BufferTooSmall);
            }
        }
        let needed = self.encoded_len_with_relays(source_route);
        if buf.len() < needed {
            return Err(NwkError::BufferTooSmall);
        }

        let mut fcf = self.frame_ctrl;
        fcf.dst_ieee = self.dst_ieee.is_some();
        fcf.src_ieee = self.src_ieee.is_some();
        fcf.multicast = self.multicast_ctrl.is_some();
        fcf.source_route = source_route.is_some();

        buf[0..2].copy_from_slice(&fcf.to_u16().to_le_bytes());
        buf[2..4].copy_from_slice(&self.dst_addr.to_le_bytes());
        buf[4..6].copy_from_slice(&self.src_addr.to_le_bytes());
        buf[6] = self.radius;
        buf[7] = self.seq_num;
        let mut pos = 8;

        if let Some(dst_ieee) = self.dst_ieee {
            buf[pos..pos + 8].copy_from_slice(&dst_ieee.to_le_bytes());
            pos += 8;
        }
        if let Some(src_ieee) = self.src_ieee {
            buf[pos..pos + 8].copy_from_slice(&src_ieee.to_le_bytes());
            pos += 8;
        }
        if let Some(mc) = self.multicast_ctrl {
            buf[pos] = mc;
            pos += 1;
        }
        if let Some((relay_index, relays)) = source_route {
            buf[pos] = relays.len() as u8;
            buf[pos + 1] = relay_index;
            pos += 2;
            for &relay in relays {
                buf[pos..pos + 2].copy_from_slice(&relay.to_le_bytes());
                pos += 2;
            }
        }
        Ok(pos)
    }

    /// Encode the NWK header to bytes (little-endian).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![0u8; self.encoded_len()];
        let len = self.encode_into(&mut out);
        out.truncate(len);
        out
    }

    /// Parse a Zigbee PRO NWK header from `bytes`, returning `(header, bytes_consumed)`.
    pub fn parse(bytes: &[u8]) -> Result<(Self, usize), NwkError> {
        let (hdr, mut cur) = bytes.split_first_chunk::<8>().ok_or(NwkError::TooShort)?;
        let frame_ctrl = NwkFrameControl::from_u16(u16::from_le_bytes([hdr[0], hdr[1]]))?;
        let dst_addr = u16::from_le_bytes([hdr[2], hdr[3]]);
        let src_addr = u16::from_le_bytes([hdr[4], hdr[5]]);
        let radius = hdr[6];
        let seq_num = hdr[7];

        let dst_ieee = if frame_ctrl.dst_ieee {
            let (raw, rest) = cur.split_first_chunk::<8>().ok_or(NwkError::TooShort)?;
            cur = rest;
            Some(u64::from_le_bytes(*raw))
        } else {
            None
        };

        let src_ieee = if frame_ctrl.src_ieee {
            let (raw, rest) = cur.split_first_chunk::<8>().ok_or(NwkError::TooShort)?;
            cur = rest;
            Some(u64::from_le_bytes(*raw))
        } else {
            None
        };

        let multicast_ctrl = if frame_ctrl.multicast {
            let (&mc, rest) = cur.split_first().ok_or(NwkError::TooShort)?;
            cur = rest;
            Some(mc)
        } else {
            None
        };

        let source_route = if frame_ctrl.source_route {
            let (&[rc, relay_index], rest) =
                cur.split_first_chunk::<2>().ok_or(NwkError::TooShort)?;
            let relay_count = usize::from(rc);
            let (relay_bytes, rest) = rest
                .split_at_checked(relay_count * 2)
                .ok_or(NwkError::TooShort)?;
            cur = rest;
            let (pairs, _) = relay_bytes.as_chunks::<2>();
            let mut relays = Vec::with_capacity(relay_count);
            for &pair in pairs {
                relays.push(u16::from_le_bytes(pair));
            }
            Some(SourceRouteSubframe {
                relay_index,
                relays,
            })
        } else {
            None
        };

        let consumed = bytes.len() - cur.len();
        Ok((
            Self {
                frame_ctrl,
                dst_addr,
                src_addr,
                radius,
                seq_num,
                dst_ieee,
                src_ieee,
                multicast_ctrl,
                source_route,
            },
            consumed,
        ))
    }
}

/// Zigbee Auxiliary Security Header Key Type (bits 3..5 of Security Control).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ZigbeeKeyType {
    DataKey = 0x00,
    NetworkKey = 0x01,
    KeyTransportKey = 0x02,
    KeyLoadKey = 0x03,
}

impl ZigbeeKeyType {
    pub const fn from_u8(v: u8) -> Result<Self, NwkError> {
        match v {
            0 => Ok(Self::DataKey),
            1 => Ok(Self::NetworkKey),
            2 => Ok(Self::KeyTransportKey),
            3 => Ok(Self::KeyLoadKey),
            other => Err(NwkError::InvalidKeyType(other)),
        }
    }
}

/// Zigbee NWK / APS Auxiliary Security Header (Zigbee PRO 05-3474r22/r23 §4.5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NwkAuxSecHeader {
    pub key_type: ZigbeeKeyType,
    pub extended_nonce: bool,
    /// Upper security control bits (`sc & 0xC0`), e.g. Zigbee PRO r22/r23 bit 6
    /// (`reqVerifiedFc = 0x40`), preserved across parse/encode and CCM* AAD/nonce.
    pub sec_ctrl_upper: u8,
    pub frame_counter: u32,
    pub source_ieee: Option<u64>,
    pub key_seq_num: Option<u8>,
}

impl NwkAuxSecHeader {
    /// Create a standard NWK Network-Key (`0x01`) Auxiliary Security Header with extended nonce.
    pub const fn network_key(frame_counter: u32, source_ieee: u64, key_seq_num: u8) -> Self {
        Self {
            key_type: ZigbeeKeyType::NetworkKey,
            extended_nonce: true,
            sec_ctrl_upper: 0,
            frame_counter,
            source_ieee: Some(source_ieee),
            key_seq_num: Some(key_seq_num),
        }
    }

    /// Create a compact NWK Network-Key (`0x01`) Auxiliary Security Header omitting the
    /// 8-byte `source_ieee` on the wire (`extended_nonce = false`, saving 8 bytes / 256 us
    /// RF airtime). `source_ieee` is retained for CCM* nonce construction.
    // EDGE-CASE: Omits the 8-byte source_ieee on the wire (extended_nonce = false) only for
    // established next-hops that already learned the coordinator IEEE, saving 8 B / 256 us
    // airtime while still feeding source_ieee into the CCM* nonce.
    pub const fn network_key_compact(
        frame_counter: u32,
        source_ieee: u64,
        key_seq_num: u8,
    ) -> Self {
        Self {
            key_type: ZigbeeKeyType::NetworkKey,
            extended_nonce: false,
            sec_ctrl_upper: 0,
            frame_counter,
            source_ieee: Some(source_ieee),
            key_seq_num: Some(key_seq_num),
        }
    }

    /// Security Control byte transmitted on the wire (`sec_level = 0` per Zigbee PRO §4.5.1.1,
    /// preserving upper r22/r23 bits `sc & 0xC0` such as `reqVerifiedFc = 0x40`).
    pub const fn sec_ctrl_wire(&self) -> u8 {
        let ext_nonce = self.extended_nonce && self.source_ieee.is_some();
        ((self.key_type as u8) << 3) | ((ext_nonce as u8) << 5) | (self.sec_ctrl_upper & 0xC0)
    }

    /// Security Control byte used in CCM* nonce and AAD (`sec_level = EncMic32 = 5`).
    pub const fn sec_ctrl_crypto(&self) -> u8 {
        (SecurityLevel::EncMic32 as u8) | self.sec_ctrl_wire()
    }

    /// Return the exact encoded byte length of this Auxiliary Security Header (`5..=14`).
    pub const fn encoded_len(&self) -> usize {
        let mut len = 5;
        if self.extended_nonce && self.source_ieee.is_some() {
            len += 8;
        }
        if matches!(self.key_type, ZigbeeKeyType::NetworkKey) {
            len += 1;
        }
        len
    }

    /// Fallibly encode this Auxiliary Security Header with the specified `sec_ctrl` byte into
    /// `buf`, returning bytes written (`5..=14`) or [`NwkError::BufferTooSmall`] if
    /// `buf.len() < self.encoded_len()`.
    pub fn try_encode_into(&self, sec_ctrl: u8, buf: &mut [u8]) -> Result<usize, NwkError> {
        let needed = self.encoded_len();
        if buf.len() < needed {
            return Err(NwkError::BufferTooSmall);
        }
        buf[0] = sec_ctrl;
        buf[1..5].copy_from_slice(&self.frame_counter.to_le_bytes());
        let mut pos = 5;
        if self.extended_nonce {
            if let Some(ieee) = self.source_ieee {
                buf[pos..pos + 8].copy_from_slice(&ieee.to_le_bytes());
                pos += 8;
            }
        }
        if self.key_type == ZigbeeKeyType::NetworkKey {
            buf[pos] = self.key_seq_num.unwrap_or(0);
            pos += 1;
        }
        Ok(pos)
    }

    /// Encode this Auxiliary Security Header with the specified `sec_ctrl` byte into a
    /// stack buffer, returning the number of bytes written (`5..=14`).
    pub fn encode_into(&self, sec_ctrl: u8, buf: &mut [u8; 14]) -> usize {
        let Ok(n) = self.try_encode_into(sec_ctrl, buf) else {
            panic!("NwkAuxSecHeader::encode_into: 14-byte buffer always sufficient");
        };
        n
    }

    /// Encode this Auxiliary Security Header with the specified `sec_ctrl` byte.
    pub fn encode_with_sec_ctrl(&self, sec_ctrl: u8) -> Vec<u8> {
        let mut buf = [0u8; 14];
        let len = self.encode_into(sec_ctrl, &mut buf);
        buf[..len].to_vec()
    }

    /// Encode for wire transmission (`sec_level` bits = 0).
    pub fn encode_wire(&self) -> Vec<u8> {
        self.encode_with_sec_ctrl(self.sec_ctrl_wire())
    }

    /// Encode for CCM* AAD (`sec_level` bits = `EncMic32` = 5).
    pub fn encode_crypto(&self) -> Vec<u8> {
        self.encode_with_sec_ctrl(self.sec_ctrl_crypto())
    }

    /// Parse an Auxiliary Security Header from `bytes`, returning `(header, bytes_consumed)`.
    pub fn parse(bytes: &[u8]) -> Result<(Self, usize), NwkError> {
        let (hdr, mut cur) = bytes.split_first_chunk::<5>().ok_or(NwkError::TooShort)?;
        let sc = hdr[0];
        let key_type = ZigbeeKeyType::from_u8((sc >> 3) & 0x03)?;
        let extended_nonce = (sc & (1 << 5)) != 0;
        let sec_ctrl_upper = sc & 0xC0;
        let frame_counter = u32::from_le_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]);

        let source_ieee = if extended_nonce {
            let (raw, rest) = cur.split_first_chunk::<8>().ok_or(NwkError::TooShort)?;
            cur = rest;
            Some(u64::from_le_bytes(*raw))
        } else {
            None
        };

        let key_seq_num = if key_type == ZigbeeKeyType::NetworkKey {
            let (&ksn, rest) = cur.split_first().ok_or(NwkError::TooShort)?;
            cur = rest;
            Some(ksn)
        } else {
            None
        };

        let consumed = bytes.len() - cur.len();
        Ok((
            Self {
                key_type,
                extended_nonce,
                sec_ctrl_upper,
                frame_counter,
                source_ieee,
                key_seq_num,
            },
            consumed,
        ))
    }
}

/// Build the 13-byte Zigbee CCM* nonce:
/// `src_ieee_le (8B) || frame_counter_le (4B) || sec_ctrl (1B)`.
pub fn build_zigbee_nonce(source_ieee: u64, frame_counter: u32, sec_ctrl_crypto: u8) -> [u8; 13] {
    let mut nonce = [0u8; 13];
    nonce[0..8].copy_from_slice(&source_ieee.to_le_bytes());
    nonce[8..12].copy_from_slice(&frame_counter.to_le_bytes());
    nonce[12] = sec_ctrl_crypto;
    nonce
}

/// Result of parsing and decrypting a Zigbee NWK frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecryptedNwkFrame {
    pub header: NwkHeader,
    pub aux_sec: Option<NwkAuxSecHeader>,
    pub payload: Vec<u8>,
}

/// Encrypt a Zigbee PRO NWK frame in place into `out` using a pre-expanded [`Aes128`] cipher
/// with optional borrowed source-route relays and two-part plaintext `(p1, p2)` (zero heap allocations).
pub(crate) fn encrypt_nwk_frame_with_relays_parts_into(
    header: &NwkHeader,
    source_route: Option<(u8, &[u16])>,
    aux: &NwkAuxSecHeader,
    plaintext_head: &[u8],
    plaintext_tail: &[u8],
    aes: &Aes128,
    out: &mut [u8; MAX_PSDU_LEN],
) -> Result<usize, NwkError> {
    if !header.frame_ctrl.security {
        return Err(NwkError::SecurityNotEnabled);
    }
    let src_ieee = aux
        .source_ieee
        .or(header.src_ieee)
        .ok_or(NwkError::MissingSourceIeee)?;

    let hdr_len = header.encoded_len_with_relays(source_route);
    let aux_len = aux.encoded_len();
    let aad_len = hdr_len + aux_len;
    let plaintext_len = plaintext_head
        .len()
        .checked_add(plaintext_tail.len())
        .ok_or(NwkError::Crypto(CcmError::BufferTooSmall))?;
    let total_len = aad_len
        .checked_add(plaintext_len)
        .and_then(|n| n.checked_add(4))
        .ok_or(NwkError::Crypto(CcmError::BufferTooSmall))?;
    if total_len > MAX_PSDU_LEN {
        return Err(NwkError::Crypto(CcmError::BufferTooSmall));
    }

    let written_hdr = header.try_encode_with_relays_into(source_route, &mut out[..hdr_len])?;
    debug_assert_eq!(written_hdr, hdr_len);
    let sec_ctrl_crypto = aux.sec_ctrl_crypto();
    let written_aux = aux.try_encode_into(sec_ctrl_crypto, &mut out[hdr_len..aad_len])?;
    debug_assert_eq!(written_aux, aux_len);
    let head_end = aad_len + plaintext_head.len();
    out[aad_len..head_end].copy_from_slice(plaintext_head);
    if !plaintext_tail.is_empty() {
        out[head_end..aad_len + plaintext_len].copy_from_slice(plaintext_tail);
    }

    let nonce = build_zigbee_nonce(src_ieee, aux.frame_counter, sec_ctrl_crypto);
    let (aad, rest) = out.split_at_mut(aad_len);
    let (ct_buf, mic_rest) = rest.split_at_mut(plaintext_len);
    ccm_star_encrypt_with_cipher(
        aes,
        &nonce,
        aad,
        ct_buf,
        SecurityLevel::EncMic32,
        &mut mic_rest[..4],
    )?;

    // Flip the security control byte from crypto (sec_level=5) to wire (sec_level=0).
    out[hdr_len] = aux.sec_ctrl_wire();
    Ok(total_len)
}

/// Encrypt a Zigbee PRO NWK frame in place into `out` using a pre-expanded [`Aes128`] cipher
/// with optional borrowed source-route relays (zero heap allocations).
pub(crate) fn encrypt_nwk_frame_with_relays_into(
    header: &NwkHeader,
    source_route: Option<(u8, &[u16])>,
    aux: &NwkAuxSecHeader,
    plaintext: &[u8],
    aes: &Aes128,
    out: &mut [u8; MAX_PSDU_LEN],
) -> Result<usize, NwkError> {
    encrypt_nwk_frame_with_relays_parts_into(header, source_route, aux, plaintext, &[], aes, out)
}

/// Encrypt a Zigbee PRO NWK frame in place into `out` using a pre-expanded [`Aes128`] cipher
/// (`SecurityLevel::EncMic32`, zero heap allocations).
///
/// AAD = `NWK Header || NWK Aux Security Header (with sec_level = 5)`.
/// Output = `NWK Header || NWK Aux Security Header (wire) || Ciphertext || 4-byte MIC`.
pub fn encrypt_nwk_frame_into(
    header: &NwkHeader,
    aux: &NwkAuxSecHeader,
    plaintext: &[u8],
    aes: &Aes128,
    out: &mut [u8; MAX_PSDU_LEN],
) -> Result<usize, NwkError> {
    let source_route = header
        .source_route
        .as_ref()
        .map(|sr| (sr.relay_index, sr.relays.as_slice()));
    encrypt_nwk_frame_with_relays_into(header, source_route, aux, plaintext, aes, out)
}

/// Encrypt a Zigbee PRO NWK frame using a pre-expanded [`Aes128`] cipher
/// (`SecurityLevel::EncMic32`).
pub fn encrypt_nwk_frame_with_cipher(
    header: &NwkHeader,
    aux: &NwkAuxSecHeader,
    plaintext: &[u8],
    aes: &Aes128,
) -> Result<Vec<u8>, NwkError> {
    if !header.frame_ctrl.security {
        return Err(NwkError::SecurityNotEnabled);
    }
    let src_ieee = aux
        .source_ieee
        .or(header.src_ieee)
        .ok_or(NwkError::MissingSourceIeee)?;

    let hdr_len = header.encoded_len();
    let mut aux_buf = [0u8; 14];
    let aux_len = aux.try_encode_into(aux.sec_ctrl_crypto(), &mut aux_buf)?;
    let aad_len = hdr_len + aux_len;
    let total_len = aad_len
        .checked_add(plaintext.len())
        .and_then(|n| n.checked_add(4))
        .ok_or(NwkError::Crypto(CcmError::InputTooLong))?;

    let mut out = vec![0u8; total_len];
    header.try_encode_into(&mut out[..hdr_len])?;
    out[hdr_len..aad_len].copy_from_slice(&aux_buf[..aux_len]);
    out[aad_len..aad_len + plaintext.len()].copy_from_slice(plaintext);

    let nonce = build_zigbee_nonce(src_ieee, aux.frame_counter, aux.sec_ctrl_crypto());
    let (aad, rest) = out.split_at_mut(aad_len);
    let (ct_buf, mic_rest) = rest.split_at_mut(plaintext.len());
    if let Err(e) = ccm_star_encrypt_with_cipher(
        aes,
        &nonce,
        aad,
        ct_buf,
        SecurityLevel::EncMic32,
        &mut mic_rest[..4],
    ) {
        out.zeroize();
        return Err(e.into());
    }

    out[hdr_len] = aux.sec_ctrl_wire();
    Ok(out)
}

/// Encrypt a Zigbee PRO NWK frame with AES-128-CCM* (`SecurityLevel::EncMic32`).
///
/// AAD = `NWK Header || NWK Aux Security Header (with sec_level = 5)`.
/// Output = `NWK Header || NWK Aux Security Header (wire) || Ciphertext || 4-byte MIC`.
pub fn encrypt_nwk_frame(
    header: &NwkHeader,
    aux: &NwkAuxSecHeader,
    plaintext: &[u8],
    network_key: &[u8; 16],
) -> Result<Vec<u8>, NwkError> {
    if !header.frame_ctrl.security {
        return Err(NwkError::SecurityNotEnabled);
    }
    let aes = Aes128::new(network_key);
    encrypt_nwk_frame_with_cipher(header, aux, plaintext, &aes)
}

#[cold]
#[inline(never)]
fn decrypt_nwk_frame_large_aad(
    aes: &Aes128,
    nonce: &[u8; 13],
    header_and_aux: &[u8],
    hdr_len: usize,
    sec_ctrl_crypto: u8,
    out_plaintext: &mut [u8],
    mic: &[u8],
) -> Result<(), CcmError> {
    let mut aad_large = [0u8; MAX_PSDU_LEN];
    let aad = &mut aad_large[..header_and_aux.len()];
    aad.copy_from_slice(header_and_aux);
    aad[hdr_len] = sec_ctrl_crypto;
    ccm_star_decrypt_with_cipher(aes, nonce, aad, out_plaintext, mic, SecurityLevel::EncMic32)
}

/// Parse and decrypt a Zigbee PRO NWK frame into `out_plaintext` using a pre-expanded
/// [`Aes128`] cipher (`SecurityLevel::EncMic32`, zero heap allocations for payload/AAD).
///
/// Returns `(header, aux_sec, plaintext_len)`. If `header.frame_ctrl.security == false`,
/// copies the unencrypted payload directly into `out_plaintext`.
pub fn decrypt_nwk_frame_into(
    frame_bytes: &[u8],
    aes: &Aes128,
    fallback_src_ieee: Option<u64>,
    out_plaintext: &mut [u8; MAX_PSDU_LEN],
) -> Result<(NwkHeader, Option<NwkAuxSecHeader>, usize), NwkError> {
    let (header, hdr_len) = NwkHeader::parse(frame_bytes)?;
    if !header.frame_ctrl.security {
        let payload = &frame_bytes[hdr_len..];
        if payload.len() > MAX_PSDU_LEN {
            return Err(NwkError::Crypto(CcmError::BufferTooSmall));
        }
        out_plaintext[..payload.len()].copy_from_slice(payload);
        return Ok((header, None, payload.len()));
    }

    let (aux, aux_len) = NwkAuxSecHeader::parse(&frame_bytes[hdr_len..])?;
    if aux.key_type != ZigbeeKeyType::NetworkKey {
        return Err(NwkError::InvalidKeyType(aux.key_type as u8));
    }
    let body_start = hdr_len + aux_len;
    let mic_len = SecurityLevel::EncMic32.mic_len();
    if frame_bytes.len() < body_start + mic_len {
        return Err(NwkError::TooShort);
    }

    let mic_start = frame_bytes.len() - mic_len;
    let ct_len = mic_start - body_start;
    if ct_len > MAX_PSDU_LEN || body_start > MAX_PSDU_LEN {
        return Err(NwkError::Crypto(CcmError::BufferTooSmall));
    }
    let mic = &frame_bytes[mic_start..];

    let src_ieee = aux
        .source_ieee
        .or(fallback_src_ieee)
        .or(header.src_ieee)
        .ok_or(NwkError::MissingSourceIeee)?;

    out_plaintext[..ct_len].copy_from_slice(&frame_bytes[body_start..mic_start]);
    let sec_ctrl_crypto = aux.sec_ctrl_crypto();
    let nonce = build_zigbee_nonce(src_ieee, aux.frame_counter, sec_ctrl_crypto);
    if body_start <= 32 {
        let mut aad_small = [0u8; 32];
        let aad = &mut aad_small[..body_start];
        aad.copy_from_slice(&frame_bytes[..body_start]);
        aad[hdr_len] = sec_ctrl_crypto;
        ccm_star_decrypt_with_cipher(
            aes,
            &nonce,
            aad,
            &mut out_plaintext[..ct_len],
            mic,
            SecurityLevel::EncMic32,
        )?;
    } else {
        decrypt_nwk_frame_large_aad(
            aes,
            &nonce,
            &frame_bytes[..body_start],
            hdr_len,
            sec_ctrl_crypto,
            &mut out_plaintext[..ct_len],
            mic,
        )?;
    }

    Ok((header, Some(aux), ct_len))
}

/// Parse and decrypt a Zigbee PRO NWK frame using a pre-expanded [`Aes128`] cipher
/// (`SecurityLevel::EncMic32`).
///
/// If the NWK header has `security == false`, returns the unencrypted payload directly.
pub fn decrypt_nwk_frame_with_cipher(
    frame_bytes: &[u8],
    aes: &Aes128,
    fallback_src_ieee: Option<u64>,
) -> Result<DecryptedNwkFrame, NwkError> {
    if frame_bytes.len() <= MAX_PSDU_LEN {
        let mut out = [0u8; MAX_PSDU_LEN];
        let (header, aux_sec, len) =
            decrypt_nwk_frame_into(frame_bytes, aes, fallback_src_ieee, &mut out)?;
        return Ok(DecryptedNwkFrame {
            header,
            aux_sec,
            payload: out[..len].to_vec(),
        });
    }

    let (header, hdr_len) = NwkHeader::parse(frame_bytes)?;
    if !header.frame_ctrl.security {
        return Ok(DecryptedNwkFrame {
            header,
            aux_sec: None,
            payload: frame_bytes[hdr_len..].to_vec(),
        });
    }

    let (aux, aux_len) = NwkAuxSecHeader::parse(&frame_bytes[hdr_len..])?;
    if aux.key_type != ZigbeeKeyType::NetworkKey {
        return Err(NwkError::InvalidKeyType(aux.key_type as u8));
    }
    let body_start = hdr_len + aux_len;
    let mic_len = SecurityLevel::EncMic32.mic_len();
    if frame_bytes.len() < body_start + mic_len {
        return Err(NwkError::TooShort);
    }

    let mic_start = frame_bytes.len() - mic_len;
    let mut payload = frame_bytes[body_start..mic_start].to_vec();
    let mic = &frame_bytes[mic_start..];

    let src_ieee = aux
        .source_ieee
        .or(fallback_src_ieee)
        .or(header.src_ieee)
        .ok_or(NwkError::MissingSourceIeee)?;

    let mut aux_buf = [0u8; 14];
    let aux_crypto_len = aux.try_encode_into(aux.sec_ctrl_crypto(), &mut aux_buf)?;
    let mut aad = Vec::with_capacity(hdr_len + aux_crypto_len);
    aad.extend_from_slice(&frame_bytes[..hdr_len]);
    aad.extend_from_slice(&aux_buf[..aux_crypto_len]);

    let nonce = build_zigbee_nonce(src_ieee, aux.frame_counter, aux.sec_ctrl_crypto());
    ccm_star_decrypt_with_cipher(
        aes,
        &nonce,
        &aad,
        &mut payload,
        mic,
        SecurityLevel::EncMic32,
    )?;

    Ok(DecryptedNwkFrame {
        header,
        aux_sec: Some(aux),
        payload,
    })
}

/// Parse and decrypt a Zigbee PRO NWK frame with AES-128-CCM* (`SecurityLevel::EncMic32`).
///
/// If the NWK header has `security == false`, returns the unencrypted payload directly.
pub fn decrypt_nwk_frame(
    frame_bytes: &[u8],
    network_key: &[u8; 16],
    fallback_src_ieee: Option<u64>,
) -> Result<DecryptedNwkFrame, NwkError> {
    let aes = Aes128::new(network_key);
    decrypt_nwk_frame_with_cipher(frame_bytes, &aes, fallback_src_ieee)
}

/// Zigbee PRO 15-byte Beacon Payload (Zigbee spec Table 3.68).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZigbeeBeaconPayload {
    pub stack_profile: u8,
    pub protocol_version: u8,
    pub router_capacity: bool,
    pub device_depth: u8,
    pub end_device_capacity: bool,
    pub extended_pan_id: u64,
    pub tx_offset: [u8; 3],
    pub nwk_update_id: u8,
}

impl ZigbeeBeaconPayload {
    /// Construct a Zigbee PRO coordinator beacon payload respecting `max_end_device_children`.
    ///
    /// When `max_end_device_children == 0` (the MultiPAN default), `end_device_capacity` is
    /// `false` and `router_capacity` is `true`, steering sleepy end devices to mains routers.
    pub const fn for_coordinator(
        extended_pan_id: u64,
        nwk_update_id: u8,
        max_end_device_children: u8,
        current_end_device_children: u8,
    ) -> Self {
        Self {
            stack_profile: ZIGBEE_PRO_STACK_PROFILE,
            protocol_version: NWK_PROTOCOL_VERSION_PRO,
            router_capacity: true,
            device_depth: 0,
            end_device_capacity: current_end_device_children < max_end_device_children,
            extended_pan_id,
            tx_offset: [0xFF, 0xFF, 0xFF],
            nwk_update_id,
        }
    }
}

/// Encode a 15-byte Zigbee PRO Beacon payload.
pub fn encode_zigbee_beacon_payload(beacon: &ZigbeeBeaconPayload) -> [u8; 15] {
    let mut out = [0u8; 15];
    out[0] = 0x00; // Protocol ID = 0 (Zigbee)
    out[1] = (beacon.stack_profile & 0x0F) | ((beacon.protocol_version & 0x0F) << 4);
    out[2] = ((beacon.router_capacity as u8) << 2)
        | ((beacon.device_depth & 0x0F) << 3)
        | ((beacon.end_device_capacity as u8) << 7);
    out[3..11].copy_from_slice(&beacon.extended_pan_id.to_le_bytes());
    out[11..14].copy_from_slice(&beacon.tx_offset);
    out[14] = beacon.nwk_update_id;
    out
}

/// Parse a 15-byte Zigbee PRO Beacon payload.
pub fn parse_zigbee_beacon_payload(bytes: &[u8]) -> Result<ZigbeeBeaconPayload, NwkError> {
    if bytes.len() < 15 {
        return Err(NwkError::TooShort);
    }
    if bytes[0] != 0x00 {
        return Err(NwkError::UnsupportedProtocolVersion(bytes[0]));
    }
    let stack_profile = bytes[1] & 0x0F;
    let protocol_version = (bytes[1] >> 4) & 0x0F;
    let router_capacity = (bytes[2] & (1 << 2)) != 0;
    let device_depth = (bytes[2] >> 3) & 0x0F;
    let end_device_capacity = (bytes[2] & (1 << 7)) != 0;
    let mut epan = [0u8; 8];
    epan.copy_from_slice(&bytes[3..11]);
    let tx_offset = [bytes[11], bytes[12], bytes[13]];
    let nwk_update_id = bytes[14];

    Ok(ZigbeeBeaconPayload {
        stack_profile,
        protocol_version,
        router_capacity,
        device_depth,
        end_device_capacity,
        extended_pan_id: u64::from_le_bytes(epan),
        tx_offset,
        nwk_update_id,
    })
}

/// Zigbee logical device type.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeviceType {
    Coordinator,
    Router,
    EndDevice,
}

/// Entry in the coordinator's Neighbor / Router table.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NeighborEntry {
    pub short_addr: u16,
    pub ext_addr: Option<u64>,
    pub device_type: DeviceType,
    /// Link cost `1..=7` (1 = best, 7 = worst, 0 = unknown).
    pub incoming_cost: u8,
    /// Link cost `1..=7` (1 = best, 7 = worst, 0 = unknown).
    pub outgoing_cost: u8,
    pub age: u8,
    pub lqi: u8,
    pub last_seen_us: u64,
}

/// Maximum entries retained in [`NeighborTable`].
pub const MAX_NEIGHBORS: usize = 256;

/// Neighbor & Router table for Zigbee PRO Link Status and topology tracking.
#[derive(Clone, Debug, Default)]
pub struct NeighborTable {
    entries: FxHashMap<u16, NeighborEntry>,
}

impl NeighborTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert or update a neighbor entry.
    ///
    /// When inserting a new entry at capacity ([`MAX_NEIGHBORS`]), evicts the stalest / worst-cost
    /// non-end-device (router) entry (highest `age`, then worst `incoming_cost` where `0`/unknown
    /// is worst, then oldest `last_seen_us`) and returns its `short_addr`. Never evicts
    /// [`DeviceType::EndDevice`] children.
    pub fn upsert(&mut self, entry: NeighborEntry) -> Option<u16> {
        if let Some(existing) = self.entries.get_mut(&entry.short_addr) {
            *existing = entry;
            return None;
        }
        let mut evicted = None;
        if self.entries.len() >= MAX_NEIGHBORS {
            let victim = self
                .entries
                .values()
                .filter(|e| e.device_type != DeviceType::EndDevice)
                .max_by_key(|e| {
                    let cost_rank = if e.incoming_cost == 0 {
                        8
                    } else {
                        e.incoming_cost
                    };
                    (
                        e.age,
                        cost_rank,
                        core::cmp::Reverse(e.last_seen_us),
                        core::cmp::Reverse(e.short_addr),
                    )
                })
                .map(|e| e.short_addr);
            let victim_short = victim?;
            self.entries.remove(&victim_short);
            evicted = Some(victim_short);
        }
        self.entries.insert(entry.short_addr, entry);
        evicted
    }

    pub fn get(&self, short_addr: u16) -> Option<&NeighborEntry> {
        self.entries.get(&short_addr)
    }

    pub fn remove(&mut self, short_addr: u16) -> Option<NeighborEntry> {
        self.entries.remove(&short_addr)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Iterate over all neighbor entries.
    pub fn iter(&self) -> impl Iterator<Item = &NeighborEntry> {
        self.entries.values()
    }

    /// Reset a router neighbor's age to `0` and update its `last_seen_us` timestamp.
    pub fn touch(&mut self, short_addr: u16, now_us: u64) {
        if let Some(entry) = self.entries.get_mut(&short_addr) {
            entry.age = 0;
            entry.last_seen_us = now_us;
        }
    }

    /// Reset a neighbor's Link Status `age` to `0`, update `last_seen_us`, and optionally update
    /// `lqi` and `incoming_cost` from a real radio RX LQI measurement.
    ///
    /// Per `05-3474-23` §3.6.4.4.2, call this ONLY on incoming `Link Status` (`0x08`) frames;
    /// use [`Self::touch_activity_with_lqi`] for arbitrary data/command frames.
    pub fn touch_with_lqi(&mut self, short_addr: u16, now_us: u64, rx_lqi: Option<(u8, u8)>) {
        if let Some(entry) = self.entries.get_mut(&short_addr) {
            entry.age = 0;
            entry.last_seen_us = now_us;
            if let Some((incoming_cost, lqi)) = rx_lqi {
                entry.incoming_cost = incoming_cost;
                entry.lqi = lqi;
            }
        }
    }

    /// Update a neighbor's `last_seen_us` (and optionally `incoming_cost`/`lqi`) on incoming
    /// non-Link-Status traffic WITHOUT resetting its Link Status `age` (`05-3474-23` §3.6.4.4.2).
    pub fn touch_activity_with_lqi(
        &mut self,
        short_addr: u16,
        now_us: u64,
        rx_lqi: Option<(u8, u8)>,
    ) {
        if let Some(entry) = self.entries.get_mut(&short_addr) {
            entry.last_seen_us = now_us;
            if let Some((incoming_cost, lqi)) = rx_lqi {
                entry.incoming_cost = incoming_cost;
                entry.lqi = lqi;
            }
        }
    }

    /// Update a neighbor's `outgoing_cost` (e.g., from a neighbor's Link Status entry for
    /// the coordinator per Zigbee PRO §3.4.8).
    pub fn set_outgoing_cost(&mut self, short_addr: u16, outgoing_cost: u8) {
        if let Some(entry) = self.entries.get_mut(&short_addr) {
            entry.outgoing_cost = outgoing_cost;
        }
    }

    /// Increment `age` on all router neighbors per `05-3474-23` §3.6.4.4.4:
    /// - When `age > max_age` (`nwkRouterAgeLimit = 3`), zero `outgoing_cost` while retaining
    ///   the entry so the stale router is advertised with `outgoing_cost = 0` before eviction.
    /// - When `age > max_age + 1` (after advertising zeroed cost), evict the dead router and
    ///   return its short address.
    // EDGE-CASE: Filter RFDs, zero outgoing_cost after >3 misses before eviction, cap to Top-20 sorted ascending by short addr per PRO §3.4.8 & §3.6.4.4.4.
    pub fn age_and_evict_stale_routers(&mut self, max_age: u8) -> Vec<u16> {
        let evict_age = max_age.saturating_add(2);
        let mut evicted = Vec::new();
        self.entries.retain(|&short_addr, entry| {
            if entry.device_type != DeviceType::Router {
                return true;
            }
            entry.age = entry.age.saturating_add(1);
            if entry.age >= evict_age {
                evicted.push(short_addr);
                false
            } else {
                if entry.age > max_age {
                    entry.outgoing_cost = 0;
                }
                true
            }
        });
        crate::fxhash::insertion_sort_by_key(&mut evicted, |&a| a);
        evicted
    }

    /// Return all router neighbors sorted ascending by short address (as required by Zigbee Link Status).
    pub fn sorted_routers(&self) -> Vec<NeighborEntry> {
        let mut routers: Vec<NeighborEntry> = self
            .entries
            .values()
            .copied()
            .filter(|e| e.device_type == DeviceType::Router)
            .collect();
        crate::fxhash::insertion_sort_by_key(&mut routers, |e| e.short_addr);
        routers
    }

    /// Return at most `max_entries` (typically `LINK_STATUS_MAX_ENTRIES = 20`) strongest FFD
    /// router neighbors, sorted ascending by `short_addr` per Zigbee PRO §3.4.8.
    ///
    /// RFDs (`DeviceType::EndDevice`) and the coordinator are excluded. When more than
    /// `max_entries` routers exist, the best links (lowest non-zero `incoming_cost`, highest
    /// `lqi`) are selected first and then re-sorted ascending by `short_addr`.
    // EDGE-CASE: Filter RFDs, evict stale routers after 3 misses, cap to Top-20 sorted ascending by short addr per PRO §3.4.8.
    pub fn top_k_routers_sorted(&self, max_entries: usize) -> Vec<NeighborEntry> {
        let mut routers: Vec<NeighborEntry> = self
            .entries
            .values()
            .copied()
            .filter(|e| e.device_type == DeviceType::Router)
            .collect();
        if routers.len() > max_entries {
            crate::fxhash::insertion_sort_by_key(&mut routers, |e| {
                let cost = if e.incoming_cost == 0 {
                    8
                } else {
                    e.incoming_cost
                };
                (cost, core::cmp::Reverse(e.lqi), e.short_addr)
            });
            routers.truncate(max_entries);
        }
        crate::fxhash::insertion_sort_by_key(&mut routers, |e| e.short_addr);
        routers
    }

    /// Zero-allocation variant of [`Self::top_k_routers_sorted`] filling a stack array of
    /// [`LinkStatusEntry`] (at most [`LINK_STATUS_MAX_ENTRIES`], sorted ascending by short address).
    pub fn fill_link_status_entries(
        &self,
        out: &mut [LinkStatusEntry; LINK_STATUS_MAX_ENTRIES],
    ) -> usize {
        #[derive(Clone, Copy)]
        struct LinkCand {
            short_addr: u16,
            incoming_cost: u8,
            outgoing_cost: u8,
            lqi: u8,
        }

        #[inline]
        fn router_rank(e: &LinkCand) -> (u8, core::cmp::Reverse<u8>, u16) {
            let cost = if e.incoming_cost == 0 {
                8
            } else {
                e.incoming_cost
            };
            (cost, core::cmp::Reverse(e.lqi), e.short_addr)
        }

        let mut selected = [LinkCand {
            short_addr: 0,
            incoming_cost: 0,
            outgoing_cost: 0,
            lqi: 0,
        }; LINK_STATUS_MAX_ENTRIES];
        let mut count = 0usize;

        for entry in self.entries.values() {
            if entry.device_type != DeviceType::Router {
                continue;
            }
            let cand = LinkCand {
                short_addr: entry.short_addr,
                incoming_cost: entry.incoming_cost,
                outgoing_cost: entry.outgoing_cost,
                lqi: entry.lqi,
            };
            if count < LINK_STATUS_MAX_ENTRIES {
                selected[count] = cand;
                count += 1;
            } else {
                let mut worst_idx = 0usize;
                let mut worst_rank = router_rank(&selected[0]);
                for (i, s) in selected.iter().enumerate().skip(1) {
                    let r = router_rank(s);
                    if r > worst_rank {
                        worst_rank = r;
                        worst_idx = i;
                    }
                }
                if router_rank(&cand) < worst_rank {
                    selected[worst_idx] = cand;
                }
            }
        }

        crate::fxhash::insertion_sort_by_key(&mut selected[..count], |e| e.short_addr);
        for (dst, src) in out[..count].iter_mut().zip(selected[..count].iter()) {
            *dst = LinkStatusEntry {
                neighbor_addr: src.short_addr,
                incoming_cost: src.incoming_cost,
                outgoing_cost: src.outgoing_cost,
            };
        }
        count
    }
}

/// Fixed-capacity inline relay hop list for [`SourceRouteEntry`] (zero heap allocations).
#[derive(Clone, Copy, Eq)]
pub struct InlineRelays {
    len: u8,
    hops: [u16; MAX_SOURCE_ROUTE_HOPS],
}

impl InlineRelays {
    /// Construct an inline relay list from a slice (truncating to [`MAX_SOURCE_ROUTE_HOPS`]).
    pub fn from_slice(relays: &[u16]) -> Self {
        let len = relays.len().min(MAX_SOURCE_ROUTE_HOPS);
        let mut hops = [0u16; MAX_SOURCE_ROUTE_HOPS];
        hops[..len].copy_from_slice(&relays[..len]);
        Self {
            len: len as u8,
            hops,
        }
    }

    /// Borrow the active relay hops as a slice.
    #[inline]
    pub fn as_slice(&self) -> &[u16] {
        &self.hops[..usize::from(self.len)]
    }
}

impl core::ops::Deref for InlineRelays {
    type Target = [u16];

    #[inline]
    fn deref(&self) -> &[u16] {
        self.as_slice()
    }
}

impl AsRef<[u16]> for InlineRelays {
    #[inline]
    fn as_ref(&self) -> &[u16] {
        self.as_slice()
    }
}

impl PartialEq for InlineRelays {
    #[inline]
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl PartialEq<[u16]> for InlineRelays {
    #[inline]
    fn eq(&self, other: &[u16]) -> bool {
        self.as_slice() == other
    }
}

impl PartialEq<&[u16]> for InlineRelays {
    #[inline]
    fn eq(&self, other: &&[u16]) -> bool {
        self.as_slice() == *other
    }
}

impl PartialEq<Vec<u16>> for InlineRelays {
    #[inline]
    fn eq(&self, other: &Vec<u16>) -> bool {
        self.as_slice() == other.as_slice()
    }
}

impl core::fmt::Debug for InlineRelays {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        self.as_slice().fmt(f)
    }
}

/// Cached source route for a destination short address (populated from NWK `Route Record` `0x05`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SourceRouteEntry {
    pub dst_addr: u16,
    pub relays: InlineRelays,
    pub updated_us: u64,
}

/// Maximum number of distinct destination short addresses retained in [`SourceRouteCache`].
pub const MAX_SOURCE_ROUTE_DESTS: usize = 256;

/// Bounded Many-to-One Multi-Route Source Route cache (`K <= MAX_SOURCE_ROUTES_PER_DEST` per dest,
/// capped at [`MAX_SOURCE_ROUTE_DESTS`] distinct destinations).
#[derive(Clone, Debug, Default)]
pub struct SourceRouteCache {
    routes: FxHashMap<u16, Vec<SourceRouteEntry>>,
}

impl SourceRouteCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Zero-allocation slice variant of [`Self::insert`]: insert or refresh a source route for
    /// `dst_addr`, promoting it to the primary slot (index 0) while retaining up to
    /// [`MAX_SOURCE_ROUTES_PER_DEST`] (`3`) distinct backup routes.
    ///
    /// Routes exceeding [`MAX_SOURCE_ROUTE_HOPS`] (`12`) are ignored. When inserting a new
    /// destination at [`MAX_SOURCE_ROUTE_DESTS`], the oldest primary entry (`min updated_us`)
    /// is evicted.
    pub fn insert_slice(&mut self, dst_addr: u16, relays: &[u16], now_us: u64) {
        if relays.len() > MAX_SOURCE_ROUTE_HOPS {
            return;
        }
        if !self.routes.contains_key(&dst_addr) && self.routes.len() >= MAX_SOURCE_ROUTE_DESTS {
            if let Some(oldest_dst) = self
                .routes
                .iter()
                .min_by_key(|(_, list)| list.first().map_or(0, |e| e.updated_us))
                .map(|(&dst, _)| dst)
            {
                self.routes.remove(&oldest_dst);
            }
        }
        let list = self
            .routes
            .entry(dst_addr)
            .or_insert_with(|| Vec::with_capacity(1));
        if let Some(primary) = list.first_mut() {
            if primary.relays.as_slice() == relays {
                primary.updated_us = now_us;
                return;
            }
        }
        let inline = InlineRelays::from_slice(relays);
        if let Some(pos) = list.iter().position(|e| e.relays.as_slice() == relays) {
            list.remove(pos);
        } else if list.len() >= MAX_SOURCE_ROUTES_PER_DEST {
            list.truncate(MAX_SOURCE_ROUTES_PER_DEST - 1);
        }
        if list.len() == list.capacity() {
            list.reserve_exact(1);
        }
        list.insert(
            0,
            SourceRouteEntry {
                dst_addr,
                relays: inline,
                updated_us: now_us,
            },
        );
    }

    /// Insert or refresh a source route for `dst_addr`, promoting it to the primary slot (index 0)
    /// while retaining up to [`MAX_SOURCE_ROUTES_PER_DEST`] (`3`) distinct backup routes.
    ///
    /// Routes exceeding [`MAX_SOURCE_ROUTE_HOPS`] (`12`) are ignored.
    pub fn insert(&mut self, dst_addr: u16, relays: Vec<u16>, now_us: u64) {
        self.insert_slice(dst_addr, &relays, now_us);
    }

    /// Return the primary cached source route for `dst_addr`.
    pub fn get(&self, dst_addr: u16) -> Option<&SourceRouteEntry> {
        self.routes.get(&dst_addr).and_then(|v| v.first())
    }

    /// Return all cached source routes (up to [`MAX_SOURCE_ROUTES_PER_DEST`]) for `dst_addr`.
    pub fn get_all(&self, dst_addr: u16) -> &[SourceRouteEntry] {
        self.routes.get(&dst_addr).map_or(&[], Vec::as_slice)
    }

    /// Iterate over the primary source route entry for every cached destination.
    pub fn iter_primary(&self) -> impl Iterator<Item = &SourceRouteEntry> {
        self.routes.values().filter_map(|v| v.first())
    }

    /// Borrow the primary cached relay slice for `dst_addr` (if non-empty) without cloning.
    #[inline]
    pub fn get_relays(&self, dst_addr: u16) -> Option<&[u16]> {
        if self.routes.is_empty() {
            return None;
        }
        let entry = self.routes.get(&dst_addr)?.first()?;
        let slice = entry.relays.as_slice();
        if slice.is_empty() {
            None
        } else {
            Some(slice)
        }
    }

    /// Remove the failed primary route for `dst_addr` and promote the next backup route if one
    /// exists. Returns `true` if a backup route was promoted, `false` if no routes remain.
    pub fn failover(&mut self, dst_addr: u16) -> bool {
        let Some(list) = self.routes.get_mut(&dst_addr) else {
            return false;
        };
        if !list.is_empty() {
            list.remove(0);
        }
        if list.is_empty() {
            self.routes.remove(&dst_addr);
            false
        } else {
            true
        }
    }

    pub fn remove(&mut self, dst_addr: u16) -> Option<SourceRouteEntry> {
        self.routes.remove(&dst_addr).and_then(|mut v| {
            if v.is_empty() {
                None
            } else {
                Some(v.remove(0))
            }
        })
    }

    /// Purge all cached source routes for `addr` as destination AND any route for another
    /// destination that relays through `addr` (e.g. on `ADDRESS_CONFLICT`).
    pub fn invalidate_addr(&mut self, addr: u16) {
        self.routes.remove(&addr);
        self.routes.retain(|_, list| {
            list.retain(|entry| !entry.relays.as_slice().contains(&addr));
            !list.is_empty()
        });
    }

    /// Build a [`SourceRouteSubframe`] from the primary route ready to attach to an outbound [`NwkHeader`].
    pub fn build_subframe(&self, dst_addr: u16) -> Option<SourceRouteSubframe> {
        let entry = self.get(dst_addr)?;
        let slice = entry.relays.as_slice();
        if slice.is_empty() {
            return None;
        }
        Some(SourceRouteSubframe {
            relay_index: (slice.len() - 1) as u8,
            relays: slice.to_vec(),
        })
    }

    /// Expire cached source routes older than `max_age_us`.
    pub fn expire_stale(&mut self, now_us: u64, max_age_us: u64) {
        self.routes.retain(|_, list| {
            list.retain(|v| now_us.saturating_sub(v.updated_us) <= max_age_us);
            !list.is_empty()
        });
    }
}

/// Single entry inside a Zigbee NWK `Link Status` (`0x08`) command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LinkStatusEntry {
    pub neighbor_addr: u16,
    pub incoming_cost: u8,
    pub outgoing_cost: u8,
}

/// Build a Zigbee NWK `Link Status` (`0x08`) command payload.
pub fn build_link_status_cmd(
    entries: &[LinkStatusEntry],
    first_frame: bool,
    last_frame: bool,
) -> Vec<u8> {
    let count = entries.len().min(31);
    let opts: u8 = (count as u8) | ((first_frame as u8) << 5) | ((last_frame as u8) << 6);
    let mut out = Vec::with_capacity(2 + count * 3);
    out.push(NWK_CMD_LINK_STATUS);
    out.push(opts);
    for entry in entries.iter().take(count) {
        out.extend_from_slice(&entry.neighbor_addr.to_le_bytes());
        let cost_byte = (entry.incoming_cost & 0x07) | ((entry.outgoing_cost & 0x07) << 4);
        out.push(cost_byte);
    }
    out
}

/// Parse a Zigbee NWK `Link Status` (`0x08`) command payload.
pub fn parse_link_status_cmd(bytes: &[u8]) -> Result<(bool, bool, Vec<LinkStatusEntry>), NwkError> {
    if bytes.len() < 2 {
        return Err(NwkError::TooShort);
    }
    if bytes[0] != NWK_CMD_LINK_STATUS {
        return Err(NwkError::InvalidCommand(bytes[0]));
    }
    let opts = bytes[1];
    let count = (opts & 0x1F) as usize;
    let first_frame = (opts & (1 << 5)) != 0;
    let last_frame = (opts & (1 << 6)) != 0;
    if bytes.len() < 2 + count * 3 {
        return Err(NwkError::TooShort);
    }
    let mut entries = Vec::with_capacity(count);
    for i in 0..count {
        let base = 2 + i * 3;
        let neighbor_addr = u16::from_le_bytes([bytes[base], bytes[base + 1]]);
        let cost = bytes[base + 2];
        entries.push(LinkStatusEntry {
            neighbor_addr,
            incoming_cost: cost & 0x07,
            outgoing_cost: (cost >> 4) & 0x07,
        });
    }
    Ok((first_frame, last_frame, entries))
}

/// Zero-allocation scan of a Zigbee NWK `Link Status` (`0x08`) command payload for `target`.
pub fn find_link_status_entry_for_addr(
    bytes: &[u8],
    target: u16,
) -> Result<Option<LinkStatusEntry>, NwkError> {
    if bytes.len() < 2 {
        return Err(NwkError::TooShort);
    }
    if bytes[0] != NWK_CMD_LINK_STATUS {
        return Err(NwkError::InvalidCommand(bytes[0]));
    }
    let count = (bytes[1] & 0x1F) as usize;
    if bytes.len() < 2 + count * 3 {
        return Err(NwkError::TooShort);
    }
    for i in 0..count {
        let base = 2 + i * 3;
        let neighbor_addr = u16::from_le_bytes([bytes[base], bytes[base + 1]]);
        if neighbor_addr == target {
            let cost = bytes[base + 2];
            return Ok(Some(LinkStatusEntry {
                neighbor_addr,
                incoming_cost: cost & 0x07,
                outgoing_cost: (cost >> 4) & 0x07,
            }));
        }
    }
    Ok(None)
}

/// Build a Zigbee NWK Many-to-One Route Request (`MTORR`, command `0x01`) payload.
///
/// - `with_route_record_table = true` sets `many_to_one = 0b01` (routers send Route Records).
/// - `with_route_record_table = false` sets `many_to_one = 0b10` (no Route Records).
pub fn build_mtorr_cmd(route_req_id: u8, with_route_record_table: bool) -> Vec<u8> {
    let many_to_one: u8 = if with_route_record_table { 0x01 } else { 0x02 };
    let opts: u8 = many_to_one << 3;
    let mut out = Vec::with_capacity(6);
    out.push(NWK_CMD_ROUTE_REQUEST);
    out.push(opts);
    out.push(route_req_id);
    out.extend_from_slice(&NWK_BROADCAST_ROUTERS.to_le_bytes());
    out.push(0); // path cost = 0 at concentrator/coordinator
    out
}

/// Parse an incoming NWK `Route Record` (`0x05`) command payload into a caller-supplied stack
/// array without heap allocation, returning the number of relay hops written.
pub fn parse_route_record_cmd_into(
    bytes: &[u8],
    out: &mut [u16; MAX_SOURCE_ROUTE_HOPS],
) -> Result<usize, NwkError> {
    if bytes.len() < 2 {
        return Err(NwkError::TooShort);
    }
    if bytes[0] != NWK_CMD_ROUTE_RECORD {
        return Err(NwkError::InvalidCommand(bytes[0]));
    }
    let relay_count = bytes[1] as usize;
    if relay_count > MAX_SOURCE_ROUTE_HOPS {
        return Err(NwkError::BufferTooSmall);
    }
    if bytes.len() < 2 + relay_count * 2 {
        return Err(NwkError::TooShort);
    }
    for (i, slot) in out[..relay_count].iter_mut().enumerate() {
        let base = 2 + i * 2;
        *slot = u16::from_le_bytes([bytes[base], bytes[base + 1]]);
    }
    Ok(relay_count)
}

/// Parse an incoming NWK `Route Record` (`0x05`) command payload into its relay list.
pub fn parse_route_record_cmd(bytes: &[u8]) -> Result<Vec<u16>, NwkError> {
    let mut buf = [0u16; MAX_SOURCE_ROUTE_HOPS];
    let count = parse_route_record_cmd_into(bytes, &mut buf)?;
    Ok(buf[..count].to_vec())
}

/// Decoded Zigbee NWK `Route Request` (`0x01`) command payload (Zigbee PRO r22 §3.4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteRequestCmd {
    pub options: u8,
    pub route_req_id: u8,
    pub dst_addr: u16,
    pub path_cost: u8,
    pub dst_ieee: Option<u64>,
}

/// Build a Zigbee NWK `Route Request` (`0x01`) command payload.
pub fn build_route_request_cmd(cmd: &RouteRequestCmd) -> Vec<u8> {
    let mut opts = cmd.options & !(1 << 5);
    if cmd.dst_ieee.is_some() {
        opts |= 1 << 5;
    }
    let mut out = Vec::with_capacity(if cmd.dst_ieee.is_some() { 14 } else { 6 });
    out.push(NWK_CMD_ROUTE_REQUEST);
    out.push(opts);
    out.push(cmd.route_req_id);
    out.extend_from_slice(&cmd.dst_addr.to_le_bytes());
    out.push(cmd.path_cost);
    if let Some(ieee) = cmd.dst_ieee {
        out.extend_from_slice(&ieee.to_le_bytes());
    }
    out
}

/// Parse a Zigbee NWK `Route Request` (`0x01`) command payload.
pub fn parse_route_request_cmd(bytes: &[u8]) -> Result<RouteRequestCmd, NwkError> {
    if bytes.len() < 6 {
        return Err(NwkError::TooShort);
    }
    if bytes[0] != NWK_CMD_ROUTE_REQUEST {
        return Err(NwkError::InvalidCommand(bytes[0]));
    }
    let options = bytes[1];
    let route_req_id = bytes[2];
    let dst_addr = u16::from_le_bytes([bytes[3], bytes[4]]);
    let path_cost = bytes[5];
    let dst_ieee = if (options & (1 << 5)) != 0 {
        if bytes.len() < 14 {
            return Err(NwkError::TooShort);
        }
        let mut raw = [0u8; 8];
        raw.copy_from_slice(&bytes[6..14]);
        Some(u64::from_le_bytes(raw))
    } else {
        None
    };
    Ok(RouteRequestCmd {
        options,
        route_req_id,
        dst_addr,
        path_cost,
        dst_ieee,
    })
}

/// Decoded Zigbee NWK `Route Reply` (`0x02`) command payload (Zigbee PRO r22 §3.4.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteReplyCmd {
    pub options: u8,
    pub route_req_id: u8,
    pub originator_addr: u16,
    pub responder_addr: u16,
    pub path_cost: u8,
    pub originator_ieee: Option<u64>,
    pub responder_ieee: Option<u64>,
}

/// Build a Zigbee NWK `Route Reply` (`0x02`) command payload.
pub fn build_route_reply_cmd(cmd: &RouteReplyCmd) -> Vec<u8> {
    let mut opts = cmd.options & !((1 << 4) | (1 << 5));
    if cmd.originator_ieee.is_some() {
        opts |= 1 << 4;
    }
    if cmd.responder_ieee.is_some() {
        opts |= 1 << 5;
    }
    let extra = (if cmd.originator_ieee.is_some() { 8 } else { 0 })
        + (if cmd.responder_ieee.is_some() { 8 } else { 0 });
    let mut out = Vec::with_capacity(8 + extra);
    out.push(NWK_CMD_ROUTE_REPLY);
    out.push(opts);
    out.push(cmd.route_req_id);
    out.extend_from_slice(&cmd.originator_addr.to_le_bytes());
    out.extend_from_slice(&cmd.responder_addr.to_le_bytes());
    out.push(cmd.path_cost);
    if let Some(orig) = cmd.originator_ieee {
        out.extend_from_slice(&orig.to_le_bytes());
    }
    if let Some(resp) = cmd.responder_ieee {
        out.extend_from_slice(&resp.to_le_bytes());
    }
    out
}

/// Parse a Zigbee NWK `Route Reply` (`0x02`) command payload.
pub fn parse_route_reply_cmd(bytes: &[u8]) -> Result<RouteReplyCmd, NwkError> {
    if bytes.len() < 8 {
        return Err(NwkError::TooShort);
    }
    if bytes[0] != NWK_CMD_ROUTE_REPLY {
        return Err(NwkError::InvalidCommand(bytes[0]));
    }
    let options = bytes[1];
    let route_req_id = bytes[2];
    let originator_addr = u16::from_le_bytes([bytes[3], bytes[4]]);
    let responder_addr = u16::from_le_bytes([bytes[5], bytes[6]]);
    let path_cost = bytes[7];
    let mut pos = 8;
    let originator_ieee = if (options & (1 << 4)) != 0 {
        if bytes.len() < pos + 8 {
            return Err(NwkError::TooShort);
        }
        let mut raw = [0u8; 8];
        raw.copy_from_slice(&bytes[pos..pos + 8]);
        pos += 8;
        Some(u64::from_le_bytes(raw))
    } else {
        None
    };
    let responder_ieee = if (options & (1 << 5)) != 0 {
        if bytes.len() < pos + 8 {
            return Err(NwkError::TooShort);
        }
        let mut raw = [0u8; 8];
        raw.copy_from_slice(&bytes[pos..pos + 8]);
        Some(u64::from_le_bytes(raw))
    } else {
        None
    };
    Ok(RouteReplyCmd {
        options,
        route_req_id,
        originator_addr,
        responder_addr,
        path_cost,
        originator_ieee,
        responder_ieee,
    })
}

/// Return `true` if a Zigbee NWK `Network Status` (`0x03`) frame with `status_code` carries
/// the 2-octet Destination/Target Address field (`05-3474-23` §3.4.3.3.2, PDF p. 302):
/// present if and only if sent in response to a routing failure or an address conflict.
pub const fn network_status_has_target_addr(status_code: u8) -> bool {
    matches!(
        status_code,
        NWK_STATUS_NO_ROUTE_AVAILABLE
            | NWK_STATUS_LEGACY_LINK_FAILURE
            | NWK_STATUS_LINK_FAILURE
            | NWK_STATUS_SOURCE_ROUTE_FAILURE
            | NWK_STATUS_MANY_TO_ONE_ROUTE_FAILURE
            | NWK_STATUS_ADDRESS_CONFLICT
    )
}

/// Decoded Zigbee NWK `Network Status` (`0x03`) command payload (`05-3474-23` §3.4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetworkStatusCmd {
    pub status_code: u8,
    /// Present iff `status_code` indicates a routing failure or network address conflict
    /// (`05-3474-23` §3.4.3.3.2).
    pub target_addr: Option<u16>,
}

/// Build a 2-byte or 4-byte Zigbee NWK `Network Status` (`0x03`) command payload.
pub fn build_network_status_cmd(cmd: &NetworkStatusCmd) -> Vec<u8> {
    if let Some(target_addr) = cmd.target_addr {
        let addr = target_addr.to_le_bytes();
        vec![NWK_CMD_NETWORK_STATUS, cmd.status_code, addr[0], addr[1]]
    } else {
        vec![NWK_CMD_NETWORK_STATUS, cmd.status_code]
    }
}

/// Parse a 2-byte or 4-byte Zigbee NWK `Network Status` (`0x03`) command payload
/// (`05-3474-23` §3.4.3.3.1–3.4.3.3.2).
pub fn parse_network_status_cmd(bytes: &[u8]) -> Result<NetworkStatusCmd, NwkError> {
    if bytes.len() < 2 {
        return Err(NwkError::TooShort);
    }
    if bytes[0] != NWK_CMD_NETWORK_STATUS {
        return Err(NwkError::InvalidCommand(bytes[0]));
    }
    let status_code = bytes[1];
    let target_addr = if network_status_has_target_addr(status_code) {
        if bytes.len() < 4 {
            return Err(NwkError::TooShort);
        }
        Some(u16::from_le_bytes([bytes[2], bytes[3]]))
    } else {
        None
    };
    Ok(NetworkStatusCmd {
        status_code,
        target_addr,
    })
}

/// Decoded Zigbee NWK `Leave` (`0x04`) command payload (Zigbee PRO r22 §3.4.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeaveCmd {
    pub remove_children: bool,
    pub request: bool,
    pub rejoin: bool,
}

/// Build a 2-byte Zigbee NWK `Leave` (`0x04`) command payload.
pub fn build_leave_cmd(cmd: &LeaveCmd) -> [u8; 2] {
    let opts =
        ((cmd.rejoin as u8) << 5) | ((cmd.request as u8) << 6) | ((cmd.remove_children as u8) << 7);
    [NWK_CMD_LEAVE, opts]
}

/// Parse a 2-byte Zigbee NWK `Leave` (`0x04`) command payload.
pub fn parse_leave_cmd(bytes: &[u8]) -> Result<LeaveCmd, NwkError> {
    if bytes.len() < 2 {
        return Err(NwkError::TooShort);
    }
    if bytes[0] != NWK_CMD_LEAVE {
        return Err(NwkError::InvalidCommand(bytes[0]));
    }
    let opts = bytes[1];
    Ok(LeaveCmd {
        rejoin: (opts & (1 << 5)) != 0,
        request: (opts & (1 << 6)) != 0,
        remove_children: (opts & (1 << 7)) != 0,
    })
}

/// Decoded Zigbee NWK `Rejoin Request` (`0x06`) command payload (Zigbee PRO r22 §3.4.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RejoinRequestCmd {
    /// IEEE 802.15.4 MAC capability information byte (bit 1 = FFD/Router).
    pub capability: u8,
}

impl RejoinRequestCmd {
    /// Return `true` if the rejoining device advertises FFD / Router capability (bit 1).
    pub const fn is_ffd(&self) -> bool {
        (self.capability & (1 << 1)) != 0
    }
}

/// Build a 2-byte Zigbee NWK `Rejoin Request` (`0x06`) command payload.
pub fn build_rejoin_request_cmd(cmd: &RejoinRequestCmd) -> [u8; 2] {
    [NWK_CMD_REJOIN_REQUEST, cmd.capability]
}

/// Parse a 2-byte Zigbee NWK `Rejoin Request` (`0x06`) command payload.
pub fn parse_rejoin_request_cmd(bytes: &[u8]) -> Result<RejoinRequestCmd, NwkError> {
    if bytes.len() < 2 {
        return Err(NwkError::TooShort);
    }
    if bytes[0] != NWK_CMD_REJOIN_REQUEST {
        return Err(NwkError::InvalidCommand(bytes[0]));
    }
    Ok(RejoinRequestCmd {
        capability: bytes[1],
    })
}

/// Decoded Zigbee NWK `Rejoin Response` (`0x07`) command payload (Zigbee PRO r22 §3.4.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RejoinResponseCmd {
    pub network_addr: u16,
    pub status: u8,
}

/// Build a 4-byte Zigbee NWK `Rejoin Response` (`0x07`) command payload.
pub fn build_rejoin_response_cmd(cmd: &RejoinResponseCmd) -> [u8; 4] {
    let addr = cmd.network_addr.to_le_bytes();
    [NWK_CMD_REJOIN_RESPONSE, addr[0], addr[1], cmd.status]
}

/// Parse a 4-byte Zigbee NWK `Rejoin Response` (`0x07`) command payload.
pub fn parse_rejoin_response_cmd(bytes: &[u8]) -> Result<RejoinResponseCmd, NwkError> {
    if bytes.len() < 4 {
        return Err(NwkError::TooShort);
    }
    if bytes[0] != NWK_CMD_REJOIN_RESPONSE {
        return Err(NwkError::InvalidCommand(bytes[0]));
    }
    Ok(RejoinResponseCmd {
        network_addr: u16::from_le_bytes([bytes[1], bytes[2]]),
        status: bytes[3],
    })
}

/// Convert a Zigbee PRO Table 3-54 End Device Timeout index (`0..=14`) to seconds.
pub const fn end_device_timeout_secs(index: u8) -> Option<u64> {
    match index {
        0 => Some(10),
        1 => Some(2 * 60),
        2 => Some(4 * 60),
        3 => Some(8 * 60),
        4 => Some(16 * 60),
        5 => Some(32 * 60),
        6 => Some(64 * 60),
        7 => Some(128 * 60),
        8 => Some(256 * 60),
        9 => Some(512 * 60),
        10 => Some(1024 * 60),
        11 => Some(2048 * 60),
        12 => Some(4096 * 60),
        13 => Some(8192 * 60),
        14 => Some(16384 * 60),
        _ => None,
    }
}

/// Decoded Zigbee NWK `End Device Timeout Request` (`0x0B`) payload (Zigbee PRO r22 §3.4.11 / Table 3-54).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EndDeviceTimeoutReqCmd {
    /// Timeout index `0..=14` per Zigbee PRO Table 3-54.
    pub requested_timeout: u8,
    /// End Device Configuration bitmask (reserved = `0x00` in PRO r22).
    pub end_device_config: u8,
}

/// Build a 3-byte Zigbee NWK `End Device Timeout Request` (`0x0B`) command payload.
pub fn build_end_device_timeout_req_cmd(cmd: &EndDeviceTimeoutReqCmd) -> [u8; 3] {
    [
        NWK_CMD_END_DEVICE_TIMEOUT_REQ,
        cmd.requested_timeout,
        cmd.end_device_config,
    ]
}

/// Parse a 3-byte Zigbee NWK `End Device Timeout Request` (`0x0B`) command payload.
pub fn parse_end_device_timeout_req_cmd(bytes: &[u8]) -> Result<EndDeviceTimeoutReqCmd, NwkError> {
    if bytes.len() < 3 {
        return Err(NwkError::TooShort);
    }
    if bytes[0] != NWK_CMD_END_DEVICE_TIMEOUT_REQ {
        return Err(NwkError::InvalidCommand(bytes[0]));
    }
    Ok(EndDeviceTimeoutReqCmd {
        requested_timeout: bytes[1],
        end_device_config: bytes[2],
    })
}

/// Decoded Zigbee NWK `End Device Timeout Response` (`0x0C`) payload (Zigbee PRO r22 §3.4.12).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EndDeviceTimeoutRspCmd {
    pub status: u8,
    pub parent_info: u8,
}

/// Build a 3-byte Zigbee NWK `End Device Timeout Response` (`0x0C`) command payload.
pub fn build_end_device_timeout_rsp_cmd(cmd: &EndDeviceTimeoutRspCmd) -> [u8; 3] {
    [NWK_CMD_END_DEVICE_TIMEOUT_RSP, cmd.status, cmd.parent_info]
}

/// Parse a 3-byte Zigbee NWK `End Device Timeout Response` (`0x0C`) command payload.
pub fn parse_end_device_timeout_rsp_cmd(bytes: &[u8]) -> Result<EndDeviceTimeoutRspCmd, NwkError> {
    if bytes.len() < 3 {
        return Err(NwkError::TooShort);
    }
    if bytes[0] != NWK_CMD_END_DEVICE_TIMEOUT_RSP {
        return Err(NwkError::InvalidCommand(bytes[0]));
    }
    Ok(EndDeviceTimeoutRspCmd {
        status: bytes[1],
        parent_info: bytes[2],
    })
}

/// Zigbee NWK `Network Report` (`0x09`) command (`05-3474-23` §3.4.9, pp. 309–311).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NetworkReportCmd {
    /// Report Command Identifier (bits 5..7 of command options; `0x00` = PAN ID conflict).
    pub report_type: u8,
    /// 64-bit Extended PAN ID of the reporting device's network.
    pub epid: u64,
    /// List of conflicting 16-bit PAN IDs (for `report_type == 0x00`).
    pub pan_ids: Vec<u16>,
}

/// Build a Zigbee NWK `Network Report` (`0x09`) command payload.
pub fn build_network_report_cmd(cmd: &NetworkReportCmd) -> Vec<u8> {
    let count = cmd.pan_ids.len().min(0x1F) as u8;
    let opts = ((cmd.report_type & 0x07) << 5) | (count & 0x1F);
    let mut out = Vec::with_capacity(10 + usize::from(count) * 2);
    out.push(NWK_CMD_NETWORK_REPORT);
    out.push(opts);
    out.extend_from_slice(&cmd.epid.to_le_bytes());
    for &pan in cmd.pan_ids.iter().take(usize::from(count)) {
        out.extend_from_slice(&pan.to_le_bytes());
    }
    out
}

/// Parse a Zigbee NWK `Network Report` (`0x09`) command payload (`05-3474-23` §3.4.9.3, pp. 310–311).
pub fn parse_network_report_cmd(bytes: &[u8]) -> Result<NetworkReportCmd, NwkError> {
    if bytes.len() < 10 {
        return Err(NwkError::TooShort);
    }
    if bytes[0] != NWK_CMD_NETWORK_REPORT {
        return Err(NwkError::InvalidCommand(bytes[0]));
    }
    let opts = bytes[1];
    let count = usize::from(opts & 0x1F);
    let report_type = (opts >> 5) & 0x07;
    let epid = u64::from_le_bytes([
        bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9],
    ]);
    let needed = 10 + count * 2;
    if bytes.len() < needed {
        return Err(NwkError::TooShort);
    }
    let mut pan_ids = Vec::with_capacity(count);
    for i in 0..count {
        let off = 10 + i * 2;
        pan_ids.push(u16::from_le_bytes([bytes[off], bytes[off + 1]]));
    }
    Ok(NetworkReportCmd {
        report_type,
        epid,
        pan_ids,
    })
}

/// Zigbee NWK `Network Update` (`0x0A`) command (`05-3474-23` §3.4.10, pp. 311–312).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NetworkUpdateCmd {
    /// Update Command Identifier (bits 5..7 of command options; `0x00` = PAN ID update).
    pub update_type: u8,
    /// 64-bit Extended PAN ID of the network being updated.
    pub epid: u64,
    /// Updated `nwkUpdateId` value.
    pub update_id: u8,
    /// New 16-bit PAN ID.
    pub new_pan_id: u16,
}

/// Build a Zigbee NWK `Network Update` (`0x0A`) command payload (`05-3474-23` §3.4.10.3, p. 312).
pub fn build_network_update_cmd(cmd: &NetworkUpdateCmd) -> Vec<u8> {
    let opts = ((cmd.update_type & 0x07) << 5) | 0x01; // count = 1 record
    let mut out = Vec::with_capacity(13);
    out.push(NWK_CMD_NETWORK_UPDATE);
    out.push(opts);
    out.extend_from_slice(&cmd.epid.to_le_bytes());
    out.push(cmd.update_id);
    out.extend_from_slice(&cmd.new_pan_id.to_le_bytes());
    out
}

/// Parse a Zigbee NWK `Network Update` (`0x0A`) command payload (`05-3474-23` §3.4.10.3, p. 312).
pub fn parse_network_update_cmd(bytes: &[u8]) -> Result<NetworkUpdateCmd, NwkError> {
    if bytes.len() < 13 {
        return Err(NwkError::TooShort);
    }
    if bytes[0] != NWK_CMD_NETWORK_UPDATE {
        return Err(NwkError::InvalidCommand(bytes[0]));
    }
    let opts = bytes[1];
    let count = opts & 0x1F;
    let update_type = (opts >> 5) & 0x07;
    if count == 0 {
        return Err(NwkError::TooShort);
    }
    let epid = u64::from_le_bytes([
        bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7], bytes[8], bytes[9],
    ]);
    let update_id = bytes[10];
    let new_pan_id = u16::from_le_bytes([bytes[11], bytes[12]]);
    Ok(NetworkUpdateCmd {
        update_type,
        epid,
        update_id,
        new_pan_id,
    })
}
