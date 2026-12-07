//! Zigbee APS, ZDO, and ZCL Layers (Zigbee PRO `05-3474-23` §2.2, §2.4, §4.4 & BDB `13-0402` §10):
//! - APS Header, Delivery Modes (`Unicast`, `Broadcast`, `Group`), and APS ACK builder/parser (§2.2.5)
//! - Zigbee 3.0 Trust Center Link Key (`ZigBeeAlliance09`), AES-MMO Key-Transport / Key-Load Key
//!   derivation, and APS-encrypted `Transport-Key` / `Request-Key` / `Verify-Key` / `Confirm-Key`
//!   / `Update-Device` / `Tunnel-Data` command codecs (§4.4.9, BDB §10)
//! - ZDO `Device_annce` (`0x0013`), `Node_Desc`, `Active_EP` (`0x0005`), `Simple_Desc` (`0x0004`),
//!   `Match_Desc` (`0x0006`), `Mgmt_Permit_Joining` (`0x0036`) (§2.4)
//! - ZCL Header (defaulting to `disable_default_response = true` to cut airtime ~40%)
//! - ZCL `OnOff` (`0x0006`), `LevelControl` (`0x0008`), `Groups` (`0x0004`),
//!   `ConfigureReporting` (`0x06`, with `0xFFFF` disable support), and `ReportAttributes` (`0x0A`)

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use ieee802154_core::aes_ccm::{
    ccm_star_decrypt, ccm_star_decrypt_with_cipher, ccm_star_encrypt_with_cipher,
    encrypt_block_oneshot, Aes128, Aes128BlockCipher, CcmError, SecurityLevel,
};
use ieee802154_core::crc::hdlc_fcs;
use subtle::ConstantTimeEq;
use zeroize::Zeroize;

use crate::nwk::{build_zigbee_nonce, NwkAuxSecHeader, NwkError, ZigbeeKeyType};

/// Zigbee 3.0 Well-Known Global Trust Center Link Key (`"ZigBeeAlliance09"`).
pub const ZIGBEE_ALLIANCE_09_KEY: [u8; 16] = *b"ZigBeeAlliance09";

/// Zigbee Device Profile (ZDO) Profile ID (`0x0000`).
pub const PROFILE_ZDO: u16 = 0x0000;
/// Zigbee Home Automation (HA) Profile ID (`0x0104`).
pub const PROFILE_HA: u16 = 0x0104;
/// Zigbee Green Power (GP) Profile ID (`0xA1E0`, ZGP `14-0563`).
pub const PROFILE_GP: u16 = 0xA1E0;
/// Zigbee Light Link (ZLL) / Touchlink Profile ID (`0xC05E`, BDB `13-0402` §10).
pub const PROFILE_ZLL: u16 = 0xC05E;
/// Zigbee Green Power reserved Endpoint (`242` / `0xF2`, ZGP `14-0563`).
pub const ENDPOINT_GREEN_POWER: u8 = 242;

/// APS Command ID: Transport-Key (`0x05`).
pub const APS_CMD_TRANSPORT_KEY: u8 = 0x05;
/// APS Command ID: Update-Device (`0x06`).
pub const APS_CMD_UPDATE_DEVICE: u8 = 0x06;
/// APS Command ID: Remove-Device (`0x07`, `05-3474-23` §4.4.11.3, Table 4-31 p. 462).
pub const APS_CMD_REMOVE_DEVICE: u8 = 0x07;
/// APS Command ID: Request-Key (`0x08`).
pub const APS_CMD_REQUEST_KEY: u8 = 0x08;
/// APS Command ID: Switch-Key (`0x09`, `05-3474-23` §4.4.11.5, Table 4-31 p. 462).
pub const APS_CMD_SWITCH_KEY: u8 = 0x09;
/// APS Command ID: Tunnel-Data (`0x0E`).
pub const APS_CMD_TUNNEL_DATA: u8 = 0x0E;
/// APS Command ID: Verify-Key (`0x0F`).
pub const APS_CMD_VERIFY_KEY: u8 = 0x0F;
/// APS Command ID: Confirm-Key (`0x10`).
pub const APS_CMD_CONFIRM_KEY: u8 = 0x10;

/// APS Transport-Key Key Type: Standard Network Key (`0x01`).
pub const TRANSPORT_KEY_TYPE_STANDARD_NWK: u8 = 0x01;
/// APS Transport-Key / Request-Key / Verify-Key Key Type: Trust Center Link Key (`0x04`).
pub const TRANSPORT_KEY_TYPE_TC_LINK_KEY: u8 = 0x04;
/// APS Request-Key Key Type: Application Link Key (`0x02`, `05-3474-23` §4.6.3.5.4).
pub const REQUEST_KEY_TYPE_APP_LINK_KEY: u8 = 0x02;
/// APS Transport-Key / Verify-Key / Confirm-Key `StandardKeyType`: Application Link Key (`0x03`, `05-3474-23` Table 4-9, p. 431).
pub const STANDARD_KEY_TYPE_APP_LINK_KEY: u8 = 0x03;
/// APS Request-Key / Verify-Key / Confirm-Key Key Type: Trust Center Link Key (`0x04`).
pub const REQUEST_KEY_TYPE_TC_LINK_KEY: u8 = 0x04;

/// APS Security Status: Success (`0x00`).
pub const APS_STATUS_SUCCESS: u8 = 0x00;
/// APS Security Status: Illegal Request (`0xA3`, `05-3474-23` §4.4.7.2.3 step 2, p. 448).
pub const APS_STATUS_ILLEGAL_REQUEST: u8 = 0xA3;
/// APS Security Status: Not Supported (`0xAA`, `05-3474-23` §4.4.7.2.3 step 3, p. 448).
pub const APS_STATUS_NOT_SUPPORTED: u8 = 0xAA;
/// APS Security Status: Security Fail (`0xAD`).
pub const APS_STATUS_SECURITY_FAIL: u8 = 0xAD;

/// ZDO Status: Success (`0x00`).
pub const ZDO_STATUS_SUCCESS: u8 = 0x00;
/// ZDO Status: Invalid Request Type (`0x80`, Zigbee PRO §2.4.5).
pub const ZDO_STATUS_INV_REQUESTTYPE: u8 = 0x80;
/// ZDO Status: Device Not Found (`0x81`, Zigbee PRO §2.4.5).
pub const ZDO_STATUS_DEVICE_NOT_FOUND: u8 = 0x81;
/// ZDO Status: Invalid Endpoint (`0x82`, Zigbee PRO §2.4.5).
pub const ZDO_STATUS_INVALID_EP: u8 = 0x82;
/// ZDO Status: Endpoint Not Active (`0x83`, Zigbee PRO §2.4.5).
pub const ZDO_STATUS_NOT_ACTIVE: u8 = 0x83;
/// ZDO Cluster ID: NWK_addr_req (`0x0000`).
pub const ZDO_NWK_ADDR_REQ: u16 = 0x0000;
/// ZDO Cluster ID: IEEE_addr_req (`0x0001`).
pub const ZDO_IEEE_ADDR_REQ: u16 = 0x0001;
/// ZDO Cluster ID: Node_Desc_req (`0x0002`).
pub const ZDO_NODE_DESC_REQ: u16 = 0x0002;
/// ZDO Cluster ID: Power_Desc_req (`0x0003`).
pub const ZDO_POWER_DESC_REQ: u16 = 0x0003;
/// ZDO Cluster ID: Simple_Desc_req (`0x0004`).
pub const ZDO_SIMPLE_DESC_REQ: u16 = 0x0004;
/// ZDO Cluster ID: Active_EP_req (`0x0005`).
pub const ZDO_ACTIVE_EP_REQ: u16 = 0x0005;
/// ZDO Cluster ID: Match_Desc_req (`0x0006`).
pub const ZDO_MATCH_DESC_REQ: u16 = 0x0006;
/// ZDO Cluster ID: Device_annce (`0x0013`).
pub const ZDO_DEVICE_ANNCE: u16 = 0x0013;
/// ZDO Cluster ID: Parent_annce (`0x001F`, Zigbee PRO §2.4.3.1.13).
pub const ZDO_PARENT_ANNCE: u16 = 0x001F;
/// ZDO Cluster ID: Mgmt_Lqi_req (`0x0031`).
pub const ZDO_MGMT_LQI_REQ: u16 = 0x0031;
/// ZDO Cluster ID: Mgmt_Rtg_req (`0x0032`).
pub const ZDO_MGMT_RTG_REQ: u16 = 0x0032;
/// ZDO Cluster ID: Mgmt_Permit_Joining_req (`0x0036`).
pub const ZDO_CLUSTER_MGMT_PERMIT_JOINING_REQ: u16 = 0x0036;
/// ZDO Cluster ID: NWK_addr_rsp (`0x8000`).
pub const ZDO_NWK_ADDR_RSP: u16 = 0x8000;
/// ZDO Cluster ID: IEEE_addr_rsp (`0x8001`).
pub const ZDO_IEEE_ADDR_RSP: u16 = 0x8001;
/// ZDO Cluster ID: Node_Desc_rsp (`0x8002`).
pub const ZDO_NODE_DESC_RSP: u16 = 0x8002;
/// ZDO Cluster ID: Power_Desc_rsp (`0x8003`).
pub const ZDO_POWER_DESC_RSP: u16 = 0x8003;
/// ZDO Cluster ID: Simple_Desc_rsp (`0x8004`).
pub const ZDO_SIMPLE_DESC_RSP: u16 = 0x8004;
/// ZDO Cluster ID: Active_EP_rsp (`0x8005`).
pub const ZDO_ACTIVE_EP_RSP: u16 = 0x8005;
/// ZDO Cluster ID: Match_Desc_rsp (`0x8006`).
pub const ZDO_MATCH_DESC_RSP: u16 = 0x8006;
/// ZDO Cluster ID: Parent_annce_rsp (`0x801F`, Zigbee PRO §2.4.4.1.10).
pub const ZDO_PARENT_ANNCE_RSP: u16 = 0x801F;
/// ZDO Cluster ID: Mgmt_Lqi_rsp (`0x8031`).
pub const ZDO_MGMT_LQI_RSP: u16 = 0x8031;
/// ZDO Cluster ID: Mgmt_Rtg_rsp (`0x8032`).
pub const ZDO_MGMT_RTG_RSP: u16 = 0x8032;

/// Default APS duplicate rejection window (`8 s` = `8_000_000` us, Zigbee PRO §2.2.8.4.2).
pub const APS_DUP_TTL_US: u64 = 8_000_000;

/// Maximum neighbor entries carried per `Mgmt_Lqi_rsp` frame to fit inside the 127-byte 802.15.4 MTU.
pub const MGMT_LQI_MAX_ENTRIES_PER_RSP: usize = 2;
/// Maximum routing entries carried per `Mgmt_Rtg_rsp` frame to fit inside the 127-byte 802.15.4 MTU.
pub const MGMT_RTG_MAX_ENTRIES_PER_RSP: usize = 10;

/// Coordinator Power Descriptor (mains-powered, 100%, receiver always on: `0xC110`).
pub const COORDINATOR_POWER_DESC: u16 = 0xC110;

/// ZCL Cluster ID: Groups (`0x0004`).
pub const CLUSTER_GROUPS: u16 = 0x0004;
/// ZCL Cluster ID: On/Off (`0x0006`).
pub const CLUSTER_ON_OFF: u16 = 0x0006;
/// ZCL Cluster ID: Level Control (`0x0008`).
pub const CLUSTER_LEVEL_CONTROL: u16 = 0x0008;
/// ZCL Cluster ID: Green Power (`0x0021`, ZGP `14-0563`).
pub const CLUSTER_GREEN_POWER: u16 = 0x0021;
/// ZCL Cluster ID: Color Control (`0x0300`).
pub const CLUSTER_COLOR_CONTROL: u16 = 0x0300;
/// ZCL Cluster ID: Touchlink Commissioning (`0x1000`, BDB `13-0402` §10).
pub const CLUSTER_TOUCHLINK: u16 = 0x1000;

/// ZCL LevelControl (`0x0008`) Cluster Command: Move to Level (`0x00`).
pub const ZCL_CMD_LEVEL_MOVE_TO_LEVEL: u8 = 0x00;
/// ZCL LevelControl (`0x0008`) Cluster Command: Move to Level (with On/Off) (`0x04`).
pub const ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF: u8 = 0x04;

/// ZCL ColorControl (`0x0300`) Cluster Command: Move to Hue (`0x00`, ZCL `07-5123-08` §5.2.2.3.4).
pub const ZCL_CMD_COLOR_MOVE_TO_HUE: u8 = 0x00;
/// ZCL ColorControl (`0x0300`) Cluster Command: Move to Saturation (`0x03`, ZCL `07-5123-08` §5.2.2.3.7).
pub const ZCL_CMD_COLOR_MOVE_TO_SATURATION: u8 = 0x03;
/// ZCL ColorControl (`0x0300`) Cluster Command: Move to Hue and Saturation (`0x06`).
pub const ZCL_CMD_COLOR_MOVE_TO_HUE_AND_SATURATION: u8 = 0x06;
/// ZCL ColorControl (`0x0300`) Cluster Command: Move to Color (`0x07`).
pub const ZCL_CMD_COLOR_MOVE_TO_COLOR: u8 = 0x07;
/// ZCL ColorControl (`0x0300`) Cluster Command: Move to Color Temperature (`0x0A`).
pub const ZCL_CMD_COLOR_MOVE_TO_COLOR_TEMPERATURE: u8 = 0x0A;

/// ZCL Global Command: Read Attributes (`0x00`).
pub const ZCL_CMD_READ_ATTRIBUTES: u8 = 0x00;
/// ZCL Global Command: Read Attributes Response (`0x01`).
pub const ZCL_CMD_READ_ATTRIBUTES_RESPONSE: u8 = 0x01;
/// ZCL Global Command: Configure Reporting (`0x06`).
pub const ZCL_CMD_CONFIGURE_REPORTING: u8 = 0x06;
/// ZCL Global Command: Report Attributes (`0x0A`).
pub const ZCL_CMD_REPORT_ATTRIBUTES: u8 = 0x0A;

/// ZCL Status: Success (`0x00`).
pub const ZCL_STATUS_SUCCESS: u8 = 0x00;

/// ZCL On/Off (`0x0006`) Cluster Attribute ID: `OnOff` (`0x0000`, Boolean).
pub const ZCL_ATTR_ON_OFF: u16 = 0x0000;

/// ZCL ConfigureReporting `max_interval` sentinel (`0xFFFF`) to disable periodic reporting
/// and silence chatty plugs/sensors.
pub const REPORTING_DISABLED_INTERVAL: u16 = 0xFFFF;

/// ZCL Data Type IDs commonly used in reporting and COTS Zigbee 3.0 devices (ZCL r8 Table 2-10).
pub const ZCL_TYPE_DATA8: u8 = 0x08;
pub const ZCL_TYPE_DATA16: u8 = 0x09;
pub const ZCL_TYPE_DATA32: u8 = 0x0B;
pub const ZCL_TYPE_BOOL: u8 = 0x10;
pub const ZCL_TYPE_BITMAP8: u8 = 0x18;
pub const ZCL_TYPE_BITMAP16: u8 = 0x19;
pub const ZCL_TYPE_BITMAP32: u8 = 0x1B;
pub const ZCL_TYPE_UINT8: u8 = 0x20;
pub const ZCL_TYPE_UINT16: u8 = 0x21;
pub const ZCL_TYPE_UINT24: u8 = 0x22;
pub const ZCL_TYPE_UINT32: u8 = 0x23;
pub const ZCL_TYPE_UINT40: u8 = 0x24;
pub const ZCL_TYPE_UINT48: u8 = 0x25;
pub const ZCL_TYPE_UINT56: u8 = 0x26;
pub const ZCL_TYPE_UINT64: u8 = 0x27;
pub const ZCL_TYPE_INT8: u8 = 0x28;
pub const ZCL_TYPE_INT16: u8 = 0x29;
pub const ZCL_TYPE_INT24: u8 = 0x2A;
pub const ZCL_TYPE_INT32: u8 = 0x2B;
pub const ZCL_TYPE_INT64: u8 = 0x2F;
pub const ZCL_TYPE_ENUM8: u8 = 0x30;
pub const ZCL_TYPE_ENUM16: u8 = 0x31;
pub const ZCL_TYPE_SINGLE_FLOAT: u8 = 0x39;
pub const ZCL_TYPE_OCTET_STRING: u8 = 0x41;
pub const ZCL_TYPE_CHAR_STRING: u8 = 0x42;
pub const ZCL_TYPE_IEEE_ADDR: u8 = 0xF0;

/// Errors returned by APS, ZDO, or ZCL encoding/decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApsZclError {
    TooShort,
    BufferTooSmall,
    InvalidFrameType(u8),
    InvalidFrameControl,
    InvalidDeliveryMode(u8),
    InvalidCommand(u8),
    InvalidStatus(u8),
    InvalidInstallCodeLength(usize),
    InvalidInstallCodeCrc,
    KeyVerificationFailed,
    UnsupportedDataType(u8),
    UnsupportedExtendedHeader,
    SecurityNotEnabled,
    MissingSourceIeee,
    ReplayDetected,
    Nwk(NwkError),
    Crypto(CcmError),
}

impl core::fmt::Display for ApsZclError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::TooShort => f.write_str("APS/ZCL frame too short"),
            Self::BufferTooSmall => f.write_str("APS/ZCL output buffer too small"),
            Self::InvalidFrameType(v) => write!(f, "invalid APS/ZCL frame type: {v}"),
            Self::InvalidFrameControl => f.write_str("invalid APS/ZCL frame control"),
            Self::InvalidDeliveryMode(v) => write!(f, "invalid APS delivery mode: {v}"),
            Self::InvalidCommand(v) => write!(f, "invalid APS/ZCL command ID: 0x{v:02x}"),
            Self::InvalidStatus(v) => write!(f, "invalid APS/ZCL status: 0x{v:02x}"),
            Self::InvalidInstallCodeLength(len) => {
                write!(f, "invalid install code length: {len}")
            }
            Self::InvalidInstallCodeCrc => f.write_str("invalid install code CRC-16"),
            Self::KeyVerificationFailed => f.write_str("APS key verification failed"),
            Self::UnsupportedDataType(v) => write!(f, "unsupported ZCL data type: 0x{v:02x}"),
            Self::UnsupportedExtendedHeader => f.write_str("unsupported APS extended header"),
            Self::SecurityNotEnabled => f.write_str("APS security not enabled"),
            Self::MissingSourceIeee => f.write_str("missing APS source IEEE address"),
            Self::ReplayDetected => f.write_str("APS frame counter replay detected"),
            Self::Nwk(e) => write!(f, "NWK error in APS: {e}"),
            Self::Crypto(e) => write!(f, "APS crypto error: {e}"),
        }
    }
}

impl core::error::Error for ApsZclError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Nwk(e) => Some(e),
            Self::Crypto(e) => Some(e),
            _ => None,
        }
    }
}

impl From<NwkError> for ApsZclError {
    fn from(e: NwkError) -> Self {
        Self::Nwk(e)
    }
}

impl From<CcmError> for ApsZclError {
    fn from(e: CcmError) -> Self {
        Self::Crypto(e)
    }
}

/// APS Frame Type (FCF bits 0..2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ApsFrameType {
    Data = 0,
    Command = 1,
    Ack = 2,
    InterPan = 3,
}

impl ApsFrameType {
    pub const fn from_u8(v: u8) -> Result<Self, ApsZclError> {
        match v & 0x03 {
            0 => Ok(Self::Data),
            1 => Ok(Self::Command),
            2 => Ok(Self::Ack),
            3 => Ok(Self::InterPan),
            other => Err(ApsZclError::InvalidFrameType(other)),
        }
    }
}

/// APS Delivery Mode (FCF bits 2..4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ApsDeliveryMode {
    Unicast = 0,
    Broadcast = 2,
    Group = 3,
}

impl ApsDeliveryMode {
    pub const fn from_u8(v: u8) -> Result<Self, ApsZclError> {
        match v & 0x03 {
            0 => Ok(Self::Unicast),
            2 => Ok(Self::Broadcast),
            3 => Ok(Self::Group),
            other => Err(ApsZclError::InvalidDeliveryMode(other)),
        }
    }
}

/// Zigbee APS Extended Header sub-frame (`05-3474-23` §2.2.5.1.8, p. 89).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApsExtendedHeader {
    /// Fragmentation sub-field (bits 0..1):
    /// `0` = not fragmented, `1` = first fragment, `2` = subsequent fragment (`3` reserved).
    pub fragmentation: u8,
    /// Present when `fragmentation == 1` (total blocks) or `fragmentation == 2` (0-based block index),
    /// and in fragmented APS ACKs (lowest block number in window).
    pub block_number: Option<u8>,
    /// Present ONLY in fragmented APS ACK frames (`05-3474-23` §2.2.5.1.8.3, p. 89).
    pub ack_bitfield: Option<u8>,
}

/// Zigbee APS Frame Header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApsHeader {
    pub frame_type: ApsFrameType,
    pub delivery_mode: ApsDeliveryMode,
    pub ack_format: bool,
    pub security: bool,
    pub ack_request: bool,
    pub extended_header: bool,
    pub dst_endpoint: Option<u8>,
    pub group_id: Option<u16>,
    pub cluster_id: Option<u16>,
    pub profile_id: Option<u16>,
    pub src_endpoint: Option<u8>,
    pub aps_counter: u8,
    pub ext_hdr: Option<ApsExtendedHeader>,
}

impl ApsHeader {
    /// Create a Unicast APS Data header for Zigbee Home Automation (`0x0104`).
    pub const fn unicast_ha(
        dst_endpoint: u8,
        src_endpoint: u8,
        cluster_id: u16,
        aps_counter: u8,
        ack_request: bool,
    ) -> Self {
        Self {
            frame_type: ApsFrameType::Data,
            delivery_mode: ApsDeliveryMode::Unicast,
            ack_format: false,
            security: false,
            ack_request,
            extended_header: false,
            dst_endpoint: Some(dst_endpoint),
            group_id: None,
            cluster_id: Some(cluster_id),
            profile_id: Some(PROFILE_HA),
            src_endpoint: Some(src_endpoint),
            aps_counter,
            ext_hdr: None,
        }
    }

    /// Create an APS Groupcast Data header for Zigbee Home Automation (`0x0104`).
    ///
    /// Groupcasts never request APS ACKs (`ack_request = false`) and omit `dst_endpoint`.
    pub const fn groupcast_ha(
        group_id: u16,
        src_endpoint: u8,
        cluster_id: u16,
        aps_counter: u8,
    ) -> Self {
        Self {
            frame_type: ApsFrameType::Data,
            delivery_mode: ApsDeliveryMode::Group,
            ack_format: false,
            security: false,
            ack_request: false,
            extended_header: false,
            dst_endpoint: None,
            group_id: Some(group_id),
            cluster_id: Some(cluster_id),
            profile_id: Some(PROFILE_HA),
            src_endpoint: Some(src_endpoint),
            aps_counter,
            ext_hdr: None,
        }
    }

    /// Create a ZDO (`profile_id = 0x0000`, `src_ep = 0`, `dst_ep = 0`) APS Data header.
    pub const fn zdo(
        delivery_mode: ApsDeliveryMode,
        cluster_id: u16,
        aps_counter: u8,
        ack_request: bool,
    ) -> Self {
        Self {
            frame_type: ApsFrameType::Data,
            delivery_mode,
            ack_format: false,
            security: false,
            ack_request,
            extended_header: false,
            dst_endpoint: Some(0),
            group_id: None,
            cluster_id: Some(cluster_id),
            profile_id: Some(PROFILE_ZDO),
            src_endpoint: Some(0),
            aps_counter,
            ext_hdr: None,
        }
    }

    /// Create an APS Command header (e.g., for `Transport-Key`).
    pub const fn command(aps_counter: u8, security: bool, ack_request: bool) -> Self {
        Self {
            frame_type: ApsFrameType::Command,
            delivery_mode: ApsDeliveryMode::Unicast,
            ack_format: false,
            security,
            ack_request,
            extended_header: false,
            dst_endpoint: None,
            group_id: None,
            cluster_id: None,
            profile_id: None,
            src_endpoint: None,
            aps_counter,
            ext_hdr: None,
        }
    }

    /// Create an Inter-PAN APS header (Zigbee PRO `05-3474-23` §2.2.5.1.1 / BDB `13-0402` §10.2.1).
    ///
    /// Wire layout: `[fc(1), (group_id(2 LE) if Group), cluster_id(2 LE), profile_id(2 LE)]`
    /// with no endpoints and no `aps_counter`.
    pub const fn interpan(
        delivery_mode: ApsDeliveryMode,
        group_id: Option<u16>,
        cluster_id: u16,
        profile_id: u16,
    ) -> Self {
        Self {
            frame_type: ApsFrameType::InterPan,
            delivery_mode,
            ack_format: false,
            security: false,
            ack_request: false,
            extended_header: false,
            dst_endpoint: None,
            group_id: match delivery_mode {
                ApsDeliveryMode::Group => group_id,
                _ => None,
            },
            cluster_id: Some(cluster_id),
            profile_id: Some(profile_id),
            src_endpoint: None,
            aps_counter: 0,
            ext_hdr: None,
        }
    }

    /// Encode the 1-byte APS Frame Control Field.
    pub const fn frame_control_byte(&self) -> u8 {
        (self.frame_type as u8)
            | ((self.delivery_mode as u8) << 2)
            | ((self.ack_format as u8) << 4)
            | ((self.security as u8) << 5)
            | ((self.ack_request as u8) << 6)
            | ((self.extended_header as u8) << 7)
    }

    /// Return the exact encoded byte length of this APS header (`2`..=`12`).
    pub const fn encoded_len(&self) -> usize {
        let base = match self.frame_type {
            ApsFrameType::Data => {
                if matches!(self.delivery_mode, ApsDeliveryMode::Group) {
                    9
                } else {
                    8
                }
            }
            ApsFrameType::Ack => {
                if self.ack_format {
                    2
                } else {
                    8
                }
            }
            ApsFrameType::Command => 2,
            ApsFrameType::InterPan => {
                if matches!(self.delivery_mode, ApsDeliveryMode::Group) {
                    7
                } else {
                    5
                }
            }
        };
        if self.extended_header {
            let ext_len = match self.ext_hdr {
                Some(eh) if (eh.fragmentation & 0x03) == 1 || (eh.fragmentation & 0x03) == 2 => {
                    if matches!(self.frame_type, ApsFrameType::Ack) {
                        3
                    } else {
                        2
                    }
                }
                _ => 1,
            };
            base + ext_len
        } else {
            base
        }
    }

    /// Fallibly encode the APS header into `buf` (needs 9 bytes for Groupcast, 8 for Unicast/Data-ACK,
    /// 7 for Inter-PAN Groupcast, 5 for Inter-PAN Unicast/Broadcast, 2 for Command/Command-ACK),
    /// returning bytes written or [`ApsZclError::BufferTooSmall`].
    pub fn try_encode_into(&self, buf: &mut [u8]) -> Result<usize, ApsZclError> {
        let needed = self.encoded_len();
        if buf.len() < needed {
            return Err(ApsZclError::BufferTooSmall);
        }
        buf[0] = self.frame_control_byte();
        let mut pos = 1;

        match self.frame_type {
            ApsFrameType::Data => {
                if self.delivery_mode == ApsDeliveryMode::Group {
                    buf[pos..pos + 2].copy_from_slice(&self.group_id.unwrap_or(0).to_le_bytes());
                    pos += 2;
                } else {
                    buf[pos] = self.dst_endpoint.unwrap_or(0);
                    pos += 1;
                }
                buf[pos..pos + 2].copy_from_slice(&self.cluster_id.unwrap_or(0).to_le_bytes());
                pos += 2;
                buf[pos..pos + 2]
                    .copy_from_slice(&self.profile_id.unwrap_or(PROFILE_HA).to_le_bytes());
                pos += 2;
                buf[pos] = self.src_endpoint.unwrap_or(0);
                pos += 1;
                buf[pos] = self.aps_counter;
                pos += 1;
            }
            ApsFrameType::Ack => {
                if !self.ack_format {
                    buf[pos] = self.dst_endpoint.unwrap_or(0);
                    pos += 1;
                    buf[pos..pos + 2].copy_from_slice(&self.cluster_id.unwrap_or(0).to_le_bytes());
                    pos += 2;
                    buf[pos..pos + 2]
                        .copy_from_slice(&self.profile_id.unwrap_or(PROFILE_HA).to_le_bytes());
                    pos += 2;
                    buf[pos] = self.src_endpoint.unwrap_or(0);
                    pos += 1;
                }
                buf[pos] = self.aps_counter;
                pos += 1;
            }
            ApsFrameType::Command => {
                buf[pos] = self.aps_counter;
                pos += 1;
            }
            ApsFrameType::InterPan => {
                if self.delivery_mode == ApsDeliveryMode::Group {
                    buf[pos..pos + 2].copy_from_slice(&self.group_id.unwrap_or(0).to_le_bytes());
                    pos += 2;
                }
                buf[pos..pos + 2].copy_from_slice(&self.cluster_id.unwrap_or(0).to_le_bytes());
                pos += 2;
                buf[pos..pos + 2]
                    .copy_from_slice(&self.profile_id.unwrap_or(PROFILE_ZLL).to_le_bytes());
                pos += 2;
                // Per Zigbee PRO §2.2.5.1.1 / BDB §10.2.1: Inter-PAN carries NO aps_counter.
            }
        }

        if self.extended_header {
            let frag = self.ext_hdr.map_or(0, |eh| eh.fragmentation & 0x03);
            buf[pos] = frag;
            pos += 1;
            if frag == 1 || frag == 2 {
                buf[pos] = self.ext_hdr.and_then(|eh| eh.block_number).unwrap_or(0);
                pos += 1;
                if self.frame_type == ApsFrameType::Ack {
                    buf[pos] = self.ext_hdr.and_then(|eh| eh.ack_bitfield).unwrap_or(0xFF);
                    pos += 1;
                }
            }
        }

        Ok(pos)
    }

    /// Encode the APS header into `buf` (needs at most 12 bytes with extended header),
    /// returning the number of bytes written.
    ///
    /// # Panics
    /// Panics if `buf.len() < self.encoded_len()`. Prefer [`Self::try_encode_into`].
    pub fn encode_into(&self, buf: &mut [u8]) -> usize {
        let Ok(n) = self.try_encode_into(buf) else {
            panic!("ApsHeader::encode_into: buffer too small");
        };
        n
    }

    /// Encode the APS header into bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut buf = [0u8; 12];
        let len = self.encode_into(&mut buf);
        buf[..len].to_vec()
    }

    /// Parse an APS header from `bytes`, returning `(header, bytes_consumed)`.
    pub fn parse(bytes: &[u8]) -> Result<(Self, usize), ApsZclError> {
        if bytes.len() < 2 {
            return Err(ApsZclError::TooShort);
        }
        let (&fc, mut cur) = bytes.split_first().ok_or(ApsZclError::TooShort)?;
        let frame_type = ApsFrameType::from_u8(fc & 0x03)?;
        let delivery_mode = ApsDeliveryMode::from_u8((fc >> 2) & 0x03)?;
        let ack_format = (fc & (1 << 4)) != 0;
        let security = (fc & (1 << 5)) != 0;
        let ack_request = (fc & (1 << 6)) != 0;
        let extended_header = (fc & (1 << 7)) != 0;

        let mut dst_endpoint = None;
        let mut group_id = None;
        let mut cluster_id = None;
        let mut profile_id = None;
        let mut src_endpoint = None;
        let aps_counter;

        match frame_type {
            ApsFrameType::Data => {
                if delivery_mode == ApsDeliveryMode::Group {
                    let (grp, rest) = cur.split_first_chunk::<2>().ok_or(ApsZclError::TooShort)?;
                    group_id = Some(u16::from_le_bytes(*grp));
                    cur = rest;
                } else {
                    let (&ep, rest) = cur.split_first().ok_or(ApsZclError::TooShort)?;
                    dst_endpoint = Some(ep);
                    cur = rest;
                }
                let (fields, rest) = cur.split_first_chunk::<5>().ok_or(ApsZclError::TooShort)?;
                cluster_id = Some(u16::from_le_bytes([fields[0], fields[1]]));
                profile_id = Some(u16::from_le_bytes([fields[2], fields[3]]));
                src_endpoint = Some(fields[4]);
                cur = rest;
                let (&cnt, rest) = cur.split_first().ok_or(ApsZclError::TooShort)?;
                aps_counter = cnt;
                cur = rest;
            }
            ApsFrameType::Ack => {
                if !ack_format {
                    let (fields, rest) =
                        cur.split_first_chunk::<6>().ok_or(ApsZclError::TooShort)?;
                    dst_endpoint = Some(fields[0]);
                    cluster_id = Some(u16::from_le_bytes([fields[1], fields[2]]));
                    profile_id = Some(u16::from_le_bytes([fields[3], fields[4]]));
                    src_endpoint = Some(fields[5]);
                    cur = rest;
                }
                let (&cnt, rest) = cur.split_first().ok_or(ApsZclError::TooShort)?;
                aps_counter = cnt;
                cur = rest;
            }
            ApsFrameType::Command => {
                let (&cnt, rest) = cur.split_first().ok_or(ApsZclError::TooShort)?;
                aps_counter = cnt;
                cur = rest;
            }
            ApsFrameType::InterPan => {
                if delivery_mode == ApsDeliveryMode::Group {
                    let (grp, rest) = cur.split_first_chunk::<2>().ok_or(ApsZclError::TooShort)?;
                    group_id = Some(u16::from_le_bytes(*grp));
                    cur = rest;
                }
                let (fields, rest) = cur.split_first_chunk::<4>().ok_or(ApsZclError::TooShort)?;
                cluster_id = Some(u16::from_le_bytes([fields[0], fields[1]]));
                profile_id = Some(u16::from_le_bytes([fields[2], fields[3]]));
                cur = rest;
                aps_counter = 0;
            }
        }

        let ext_hdr = if extended_header {
            let (&ext_fc, rest) = cur.split_first().ok_or(ApsZclError::TooShort)?;
            cur = rest;
            let fragmentation = ext_fc & 0x03;
            if fragmentation == 0x03 {
                return Err(ApsZclError::UnsupportedExtendedHeader);
            }
            if fragmentation == 0x01 || fragmentation == 0x02 {
                let (&blk, rest) = cur.split_first().ok_or(ApsZclError::TooShort)?;
                cur = rest;
                let ack_bitfield = if frame_type == ApsFrameType::Ack {
                    let (&bf, rest) = cur.split_first().ok_or(ApsZclError::TooShort)?;
                    cur = rest;
                    Some(bf)
                } else {
                    None
                };
                Some(ApsExtendedHeader {
                    fragmentation,
                    block_number: Some(blk),
                    ack_bitfield,
                })
            } else {
                Some(ApsExtendedHeader {
                    fragmentation,
                    block_number: None,
                    ack_bitfield: None,
                })
            }
        } else {
            None
        };

        let consumed = bytes.len() - cur.len();

        Ok((
            Self {
                frame_type,
                delivery_mode,
                ack_format,
                security,
                ack_request,
                extended_header,
                dst_endpoint,
                group_id,
                cluster_id,
                profile_id,
                src_endpoint,
                aps_counter,
                ext_hdr,
            },
            consumed,
        ))
    }
}

/// Build an APS Acknowledgment frame into `buf` (max 8 bytes) without heap allocation,
/// returning the number of bytes written.
pub fn build_aps_ack_into(received: &ApsHeader, buf: &mut [u8]) -> usize {
    let ack = match received.frame_type {
        ApsFrameType::Data => ApsHeader {
            frame_type: ApsFrameType::Ack,
            delivery_mode: ApsDeliveryMode::Unicast,
            ack_format: false,
            security: false,
            ack_request: false,
            extended_header: false,
            dst_endpoint: received.src_endpoint,
            group_id: None,
            cluster_id: received.cluster_id,
            profile_id: received.profile_id,
            src_endpoint: received.dst_endpoint,
            aps_counter: received.aps_counter,
            ext_hdr: None,
        },
        _ => ApsHeader {
            frame_type: ApsFrameType::Ack,
            delivery_mode: ApsDeliveryMode::Unicast,
            ack_format: true,
            security: false,
            ack_request: false,
            extended_header: false,
            dst_endpoint: None,
            group_id: None,
            cluster_id: None,
            profile_id: None,
            src_endpoint: None,
            aps_counter: received.aps_counter,
            ext_hdr: None,
        },
    };
    ack.encode_into(buf)
}

/// Build an extended-header fragmented APS Acknowledgment frame into `buf` (max 11 bytes)
/// per `05-3474-23` §2.2.5.1.8 (p. 89) & §2.2.8.4.5.4 (p. 105).
pub fn build_aps_frag_ack_into(
    received: &ApsHeader,
    block_number: u8,
    ack_bitfield: u8,
    buf: &mut [u8],
) -> usize {
    let ack = ApsHeader {
        frame_type: ApsFrameType::Ack,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: false,
        ack_request: false,
        extended_header: true,
        dst_endpoint: received.src_endpoint,
        group_id: None,
        cluster_id: received.cluster_id,
        profile_id: received.profile_id,
        src_endpoint: received.dst_endpoint,
        aps_counter: received.aps_counter,
        ext_hdr: Some(ApsExtendedHeader {
            fragmentation: if block_number == 0 { 0x01 } else { 0x02 },
            block_number: Some(block_number),
            ack_bitfield: Some(ack_bitfield),
        }),
    };
    ack.encode_into(buf)
}

/// Build an APS Acknowledgment frame in response to a received APS Data or Command header.
pub fn build_aps_ack(received: &ApsHeader) -> Vec<u8> {
    let mut buf = [0u8; 8];
    let len = build_aps_ack_into(received, &mut buf);
    buf[..len].to_vec()
}

/// Parse an APS ACK frame and return its [`ApsHeader`] (verifying `frame_type == ApsFrameType::Ack`).
pub fn parse_aps_ack(bytes: &[u8]) -> Result<ApsHeader, ApsZclError> {
    let (hdr, _) = ApsHeader::parse(bytes)?;
    if hdr.frame_type != ApsFrameType::Ack {
        return Err(ApsZclError::InvalidFrameType(hdr.frame_type as u8));
    }
    Ok(hdr)
}

/// Fixed capacity of [`ApsDupTable`] (64 slots, strictly bounded SRAM, zero heap allocations).
pub const APS_DUP_CAP: usize = 64;

#[derive(Clone, Copy, Debug, Default)]
struct ApsDupSlot {
    src_addr: u16,
    aps_counter: u8,
    occupied: bool,
    ts_us: u64,
}

/// Fixed-capacity bounded APS duplicate rejection table keyed by `(src16, aps_counter)` with
/// zero heap allocations (default TTL = [`APS_DUP_TTL_US`] = 8 s, Zigbee PRO §2.2.8.4.2).
#[derive(Clone, Debug)]
pub struct ApsDupTable {
    ttl_us: u64,
    slots: [ApsDupSlot; APS_DUP_CAP],
    count: usize,
}

impl Default for ApsDupTable {
    fn default() -> Self {
        Self::new(APS_DUP_TTL_US)
    }
}

impl ApsDupTable {
    /// Create a new APS duplicate rejection table with the given TTL in microseconds.
    pub fn new(ttl_us: u64) -> Self {
        Self {
            ttl_us,
            slots: [ApsDupSlot::default(); APS_DUP_CAP],
            count: 0,
        }
    }

    /// Check whether `(src_addr, aps_counter)` was already seen within the TTL window.
    ///
    /// Returns `true` if the frame is a duplicate (and leaves the entry unchanged),
    /// or `false` if fresh (inserting `(src_addr, aps_counter)` at `now_us`, evicting
    /// the oldest entry if all [`APS_DUP_CAP`] slots are occupied).
    pub fn check_and_insert(&mut self, src_addr: u16, aps_counter: u8, now_us: u64) -> bool {
        let mut first_free: Option<usize> = None;
        let mut oldest_idx = 0usize;
        let mut oldest_ts = u64::MAX;
        let mut is_dup = false;

        for (i, slot) in self.slots.iter_mut().enumerate() {
            if slot.occupied {
                if now_us.saturating_sub(slot.ts_us) >= self.ttl_us {
                    slot.occupied = false;
                    self.count -= 1;
                    if first_free.is_none() {
                        first_free = Some(i);
                    }
                    continue;
                }
                if slot.src_addr == src_addr && slot.aps_counter == aps_counter {
                    is_dup = true;
                }
                if slot.ts_us < oldest_ts {
                    oldest_ts = slot.ts_us;
                    oldest_idx = i;
                }
            } else if first_free.is_none() {
                first_free = Some(i);
            }
        }

        if is_dup {
            return true;
        }

        let target = first_free.unwrap_or(oldest_idx);
        if !self.slots[target].occupied {
            self.count += 1;
        }
        self.slots[target] = ApsDupSlot {
            src_addr,
            aps_counter,
            occupied: true,
            ts_us: now_us,
        };
        false
    }

    /// Read-only check returning `true` if a non-expired `(src_addr, aps_counter)` entry is
    /// present in the table at `now_us`.
    pub fn contains(&self, src_addr: u16, aps_counter: u8, now_us: u64) -> bool {
        if self.count == 0 {
            return false;
        }
        self.slots.iter().any(|slot| {
            slot.occupied
                && slot.src_addr == src_addr
                && slot.aps_counter == aps_counter
                && now_us.saturating_sub(slot.ts_us) < self.ttl_us
        })
    }

    /// Remove all tracked entries for `src_addr` (e.g., when a device leaves or rejoins).
    pub fn remove_src(&mut self, src_addr: u16) {
        if self.count == 0 {
            return;
        }
        for slot in &mut self.slots {
            if slot.occupied && slot.src_addr == src_addr {
                slot.occupied = false;
                self.count -= 1;
            }
        }
    }

    /// Return the number of active (non-expired) entries in the table.
    pub fn len(&self) -> usize {
        self.count
    }

    /// Return `true` if the table has no active entries.
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
}

#[inline]
fn xor_block_into(dst: &mut [u8; 16], a: &[u8; 16], b: &[u8; 16]) {
    let (da, _) = dst.as_chunks_mut::<4>();
    let (aa, _) = a.as_chunks::<4>();
    let (ba, _) = b.as_chunks::<4>();
    for i in 0..4 {
        da[i] = (u32::from_ne_bytes(aa[i]) ^ u32::from_ne_bytes(ba[i])).to_ne_bytes();
    }
}

#[inline]
fn aes_mmo_compress(hash: &mut [u8; 16], block: &[u8; 16]) {
    let mut encrypted = *block;
    encrypt_block_oneshot(hash, &mut encrypted);
    xor_block_into(hash, &encrypted, block);
    encrypted.zeroize();
}

/// Zigbee Matyas-Meyer-Oseas (AES-MMO) 128-bit cryptographic hash (Zigbee PRO Annex B.6).
///
/// Streams 16-byte stack blocks with zero heap allocations, supporting both `< 8192`-byte
/// (16-bit length trailer) and `>= 8192`-byte (32-bit length + 2-byte zero trailer) inputs.
pub fn aes_mmo_hash(data: &[u8]) -> [u8; 16] {
    let mut hash = [0u8; 16];
    let (chunks, rem) = data.as_chunks::<16>();
    for block in chunks {
        aes_mmo_compress(&mut hash, block);
    }

    let mut block = [0u8; 16];
    block[..rem.len()].copy_from_slice(rem);
    block[rem.len()] = 0x80;
    let used = rem.len() + 1;

    let bit_len = (data.len() as u64) * 8;
    if bit_len < 0x1_0000 {
        if used > 14 {
            aes_mmo_compress(&mut hash, &block);
            block.zeroize();
        }
        block[14..16].copy_from_slice(&(bit_len as u16).to_be_bytes());
        aes_mmo_compress(&mut hash, &block);
    } else {
        if used > 10 {
            aes_mmo_compress(&mut hash, &block);
            block.zeroize();
        }
        block[10..14].copy_from_slice(&(bit_len as u32).to_be_bytes());
        aes_mmo_compress(&mut hash, &block);
    }
    block.zeroize();
    hash
}

/// Derive a 16-byte domain-separated key via `AES-MMO-128(domain || seed || ieee_le)`,
/// zeroizing the temporary input buffer before returning.
pub fn derive_domain_key(domain: &[u8], seed: &[u8; 32], ieee: u64) -> [u8; 16] {
    let mut material = Vec::with_capacity(domain.len() + 32 + 8);
    material.extend_from_slice(domain);
    material.extend_from_slice(seed);
    material.extend_from_slice(&ieee.to_le_bytes());
    let key = aes_mmo_hash(&material);
    material.zeroize();
    key
}

/// Precomputed Key-Transport Key derived from [`ZIGBEE_ALLIANCE_09_KEY`] via
/// `HMAC-AES-MMO-128(ZigBeeAlliance09, 0x00)` (Zigbee PRO `05-3474-23` §4.5.3).
pub const ZIGBEE_ALLIANCE_09_KEY_TRANSPORT_KEY: [u8; 16] = [
    0x4B, 0xAB, 0x0F, 0x17, 0x3E, 0x14, 0x34, 0xA2, 0xD5, 0x72, 0xE1, 0xC1, 0xEF, 0x47, 0x87, 0x82,
];

/// Precomputed Key-Load Key derived from [`ZIGBEE_ALLIANCE_09_KEY`] via
/// `HMAC-AES-MMO-128(ZigBeeAlliance09, 0x02)` (Zigbee PRO `05-3474-23` §4.5.3).
pub const ZIGBEE_ALLIANCE_09_KEY_LOAD_KEY: [u8; 16] = [
    0xC5, 0xA4, 0x70, 0x35, 0xC3, 0x32, 0xCC, 0xBF, 0x25, 0x15, 0x71, 0xD8, 0xBA, 0xDE, 0xD1, 0x88,
];

/// Return the precomputed Key-Transport Key derived from [`ZIGBEE_ALLIANCE_09_KEY`].
pub const fn zigbee_alliance_09_key_transport_key() -> &'static [u8; 16] {
    &ZIGBEE_ALLIANCE_09_KEY_TRANSPORT_KEY
}

/// Return the precomputed Key-Load Key derived from [`ZIGBEE_ALLIANCE_09_KEY`].
pub const fn zigbee_alliance_09_key_load_key() -> &'static [u8; 16] {
    &ZIGBEE_ALLIANCE_09_KEY_LOAD_KEY
}

/// Compute the IEEE 802.15.4 / Zigbee BDB §10.1 CRC-16-CCITT FCS
/// (reflected polynomial `0x8408`, init `0xFFFF`, final XOR `0xFFFF`).
pub fn zigbee_install_code_crc16(data: &[u8]) -> u16 {
    hdlc_fcs(data)
}

/// Validate a Zigbee 3.0 Install Code (6, 8, 12, or 16-byte code + 2-byte little-endian CRC-16)
/// and derive its 16-byte preconfigured Trust Center Link Key via `AES-MMO-128` (Zigbee BDB §10.1).
pub fn derive_install_code_link_key(install_code_with_crc: &[u8]) -> Result<[u8; 16], ApsZclError> {
    if !matches!(install_code_with_crc.len(), 8 | 10 | 14 | 18) {
        return Err(ApsZclError::InvalidInstallCodeLength(
            install_code_with_crc.len(),
        ));
    }
    let (code, crc_bytes) = install_code_with_crc.split_at(install_code_with_crc.len() - 2);
    let expected_crc = u16::from_le_bytes([crc_bytes[0], crc_bytes[1]]);
    if zigbee_install_code_crc16(code) != expected_crc {
        return Err(ApsZclError::InvalidInstallCodeCrc);
    }
    Ok(aes_mmo_hash(install_code_with_crc))
}

#[inline]
fn hmac_aes_mmo_byte(key: &[u8; 16], tag: u8) -> [u8; 16] {
    let mut ipad = [0u8; 16];
    let mut opad = [0u8; 16];
    for i in 0..16 {
        ipad[i] = key[i] ^ 0x36;
        opad[i] = key[i] ^ 0x5C;
    }

    // Both inner and outer AES-MMO hashes start from H_0 = [0u8; 16]; batch their
    // block-0 encryptions with a single zero-key expansion.
    let mut enc_ipad = ipad;
    let mut enc_opad = opad;
    let zero_aes = Aes128::new(&[0u8; 16]);
    <Aes128 as Aes128BlockCipher>::encrypt_two_blocks(&zero_aes, &mut enc_ipad, &mut enc_opad);

    let mut inner_hash = [0u8; 16];
    xor_block_into(&mut inner_hash, &enc_ipad, &ipad);
    let mut outer_hash = [0u8; 16];
    xor_block_into(&mut outer_hash, &enc_opad, &opad);

    // Inner block 1: [tag, 0x80, 0..0, bit_len_be16 = 17 * 8]
    let mut pad_block = [0u8; 16];
    pad_block[0] = tag;
    pad_block[1] = 0x80;
    pad_block[14..16].copy_from_slice(&(17u16 * 8).to_be_bytes());
    aes_mmo_compress(&mut inner_hash, &pad_block);

    // Outer block 1: inner_hash
    aes_mmo_compress(&mut outer_hash, &inner_hash);

    // Outer block 2: [0x80, 0..0, bit_len_be16 = 32 * 8]
    pad_block.zeroize();
    pad_block[0] = 0x80;
    pad_block[14..16].copy_from_slice(&(32u16 * 8).to_be_bytes());
    aes_mmo_compress(&mut outer_hash, &pad_block);

    ipad.zeroize();
    opad.zeroize();
    enc_ipad.zeroize();
    enc_opad.zeroize();
    inner_hash.zeroize();
    pad_block.zeroize();
    outer_hash
}

/// Derive the Zigbee Key-Transport Key from a Trust Center Link Key via
/// `HMAC-AES-MMO(tc_link_key, 0x00)` (Zigbee PRO §4.5.1.1.2).
pub fn derive_key_transport_key(tc_link_key: &[u8; 16]) -> [u8; 16] {
    hmac_aes_mmo_byte(tc_link_key, 0x00)
}

/// Derive the Zigbee Key-Load Key from a Trust Center Link Key via
/// `HMAC-AES-MMO(tc_link_key, 0x02)` (Zigbee PRO §4.5.1.1.2).
pub fn derive_key_load_key(tc_link_key: &[u8; 16]) -> [u8; 16] {
    hmac_aes_mmo_byte(tc_link_key, 0x02)
}

/// Derive the Zigbee 3.0 Verify-Key initiator hash from a Trust Center Link Key via
/// `HMAC-AES-MMO(tclk, 0x03)` (Zigbee PRO §4.4.10.2).
pub fn derive_key_verify_hash(tclk: &[u8; 16]) -> [u8; 16] {
    hmac_aes_mmo_byte(tclk, 0x03)
}

#[inline]
fn resolve_key_transport_key(tc_link_key: &[u8; 16]) -> [u8; 16] {
    if bool::from(tc_link_key.ct_eq(&ZIGBEE_ALLIANCE_09_KEY)) {
        *zigbee_alliance_09_key_transport_key()
    } else {
        derive_key_transport_key(tc_link_key)
    }
}

#[inline]
fn resolve_key_load_key(tc_link_key: &[u8; 16]) -> [u8; 16] {
    if bool::from(tc_link_key.ct_eq(&ZIGBEE_ALLIANCE_09_KEY)) {
        *zigbee_alliance_09_key_load_key()
    } else {
        derive_key_load_key(tc_link_key)
    }
}

/// Payload of a Zigbee APS `Transport-Key` (`0x05`) Standard Network Key command.
#[derive(Clone, Eq)]
pub struct TransportKeyCommand {
    pub network_key: [u8; 16],
    pub key_seq_num: u8,
    pub dst_ieee: u64,
    pub src_ieee: u64,
}

impl PartialEq for TransportKeyCommand {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.network_key.ct_eq(&other.network_key))
            && self.key_seq_num == other.key_seq_num
            && self.dst_ieee == other.dst_ieee
            && self.src_ieee == other.src_ieee
    }
}

impl core::fmt::Debug for TransportKeyCommand {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TransportKeyCommand")
            .field("network_key", &"[REDACTED]")
            .field("key_seq_num", &self.key_seq_num)
            .field("dst_ieee", &self.dst_ieee)
            .field("src_ieee", &self.src_ieee)
            .finish()
    }
}

impl Drop for TransportKeyCommand {
    fn drop(&mut self) {
        self.network_key.zeroize();
    }
}

impl TransportKeyCommand {
    /// Encode the 35-byte plaintext `Transport-Key` command payload.
    pub fn encode(&self) -> [u8; 35] {
        let mut out = [0u8; 35];
        out[0] = APS_CMD_TRANSPORT_KEY;
        out[1] = TRANSPORT_KEY_TYPE_STANDARD_NWK;
        out[2..18].copy_from_slice(&self.network_key);
        out[18] = self.key_seq_num;
        out[19..27].copy_from_slice(&self.dst_ieee.to_le_bytes());
        out[27..35].copy_from_slice(&self.src_ieee.to_le_bytes());
        out
    }

    /// Parse a 35-byte plaintext `Transport-Key` command payload.
    pub fn parse(bytes: &[u8]) -> Result<Self, ApsZclError> {
        if bytes.len() < 35 {
            return Err(ApsZclError::TooShort);
        }
        if bytes[0] != APS_CMD_TRANSPORT_KEY {
            return Err(ApsZclError::InvalidCommand(bytes[0]));
        }
        if bytes[1] != TRANSPORT_KEY_TYPE_STANDARD_NWK {
            return Err(ApsZclError::InvalidCommand(bytes[1]));
        }
        let mut network_key = [0u8; 16];
        network_key.copy_from_slice(&bytes[2..18]);
        let key_seq_num = bytes[18];
        let mut dst = [0u8; 8];
        dst.copy_from_slice(&bytes[19..27]);
        let mut src = [0u8; 8];
        src.copy_from_slice(&bytes[27..35]);
        Ok(Self {
            network_key,
            key_seq_num,
            dst_ieee: u64::from_le_bytes(dst),
            src_ieee: u64::from_le_bytes(src),
        })
    }
}

/// Build an APS-encrypted `Transport-Key` command frame using a pre-expanded Key-Transport Key
/// [`Aes128`] cipher.
pub fn build_transport_key_aps_with_cipher(
    cmd: &TransportKeyCommand,
    aps_counter: u8,
    aps_frame_counter: u32,
    ktk_cipher: &Aes128,
) -> Result<Vec<u8>, ApsZclError> {
    // Zigbee PRO `05-3474-23` §4.4.11 rule 4 (p. 461): initial/rejoin Transport-Key(NWK)
    // commands set ack_request = false.
    let aps_hdr = ApsHeader::command(aps_counter, true, false);
    let mut aps_hdr_buf = [0u8; 9];
    let aps_hdr_len = aps_hdr.try_encode_into(&mut aps_hdr_buf)?;

    let aux = NwkAuxSecHeader {
        key_type: ZigbeeKeyType::KeyTransportKey,
        extended_nonce: true,
        sec_ctrl_upper: 0,
        frame_counter: aps_frame_counter,
        source_ieee: Some(cmd.src_ieee),
        key_seq_num: None,
    };
    let mut aux_crypto_buf = [0u8; 14];
    let aux_len = aux.try_encode_into(aux.sec_ctrl_crypto(), &mut aux_crypto_buf)?;

    let aad_len = aps_hdr_len + aux_len;
    let mut aad = [0u8; 23];
    aad[..aps_hdr_len].copy_from_slice(&aps_hdr_buf[..aps_hdr_len]);
    aad[aps_hdr_len..aad_len].copy_from_slice(&aux_crypto_buf[..aux_len]);

    let nonce = build_zigbee_nonce(cmd.src_ieee, aps_frame_counter, aux.sec_ctrl_crypto());

    let mut payload = cmd.encode();
    let mut mic = [0u8; 4];
    let enc_res = ccm_star_encrypt_with_cipher(
        ktk_cipher,
        &nonce,
        &aad[..aad_len],
        &mut payload,
        SecurityLevel::EncMic32,
        &mut mic,
    );
    if let Err(err) = enc_res {
        payload.zeroize();
        return Err(err.into());
    }

    let mut out = Vec::with_capacity(aad_len + payload.len() + 4);
    out.extend_from_slice(&aps_hdr_buf[..aps_hdr_len]);
    out.push(aux.sec_ctrl_wire());
    out.extend_from_slice(&aux_crypto_buf[1..aux_len]);
    out.extend_from_slice(&payload);
    out.extend_from_slice(&mic);
    payload.zeroize();
    Ok(out)
}

/// Build an APS-encrypted `Transport-Key` command frame using CCM* and the Trust Center Link Key
/// (e.g., [`ZIGBEE_ALLIANCE_09_KEY`]).
pub fn build_transport_key_aps(
    cmd: &TransportKeyCommand,
    aps_counter: u8,
    aps_frame_counter: u32,
    tc_link_key: &[u8; 16],
) -> Result<Vec<u8>, ApsZclError> {
    let mut key_transport_key = resolve_key_transport_key(tc_link_key);
    let cipher = Aes128::new(&key_transport_key);
    key_transport_key.zeroize();
    build_transport_key_aps_with_cipher(cmd, aps_counter, aps_frame_counter, &cipher)
}

/// Decrypt and parse an APS-encrypted `Transport-Key` command frame using the Trust Center Link Key.
pub fn parse_transport_key_aps(
    bytes: &[u8],
    tc_link_key: &[u8; 16],
    fallback_tc_ieee: Option<u64>,
) -> Result<(ApsHeader, u32, TransportKeyCommand), ApsZclError> {
    let (aps_hdr, hdr_len) = ApsHeader::parse(bytes)?;
    if aps_hdr.frame_type != ApsFrameType::Command {
        return Err(ApsZclError::InvalidFrameType(aps_hdr.frame_type as u8));
    }
    if !aps_hdr.security {
        return Err(ApsZclError::SecurityNotEnabled);
    }
    let (aux, aux_len) = NwkAuxSecHeader::parse(&bytes[hdr_len..])?;
    if aux.key_type != ZigbeeKeyType::KeyTransportKey {
        return Err(ApsZclError::Nwk(NwkError::InvalidKeyType(
            aux.key_type as u8,
        )));
    }
    let body_start = hdr_len + aux_len;
    if bytes.len() < body_start + 4 {
        return Err(ApsZclError::TooShort);
    }
    let mic_start = bytes.len() - 4;
    let mut plaintext = bytes[body_start..mic_start].to_vec();
    let mic = &bytes[mic_start..];

    let src_ieee = aux
        .source_ieee
        .or(fallback_tc_ieee)
        .ok_or(ApsZclError::MissingSourceIeee)?;

    let mut aux_crypto_buf = [0u8; 14];
    let aux_crypto_len = aux.try_encode_into(aux.sec_ctrl_crypto(), &mut aux_crypto_buf)?;
    let aad_len = hdr_len + aux_crypto_len;
    let mut aad = [0u8; 23];
    aad[..hdr_len].copy_from_slice(&bytes[..hdr_len]);
    aad[hdr_len..aad_len].copy_from_slice(&aux_crypto_buf[..aux_crypto_len]);

    let mut key_transport_key = resolve_key_transport_key(tc_link_key);
    let nonce = build_zigbee_nonce(src_ieee, aux.frame_counter, aux.sec_ctrl_crypto());

    let dec_res = ccm_star_decrypt(
        &key_transport_key,
        &nonce,
        &aad[..aad_len],
        &mut plaintext,
        mic,
        SecurityLevel::EncMic32,
    );
    key_transport_key.zeroize();
    if let Err(err) = dec_res {
        plaintext.as_mut_slice().zeroize();
        return Err(err.into());
    }

    let parse_res = TransportKeyCommand::parse(&plaintext);
    plaintext.as_mut_slice().zeroize();
    let cmd = parse_res?;
    Ok((aps_hdr, aux.frame_counter, cmd))
}

/// Payload of a Zigbee APS `Transport-Key` (`0x05`) Trust Center Link Key (`0x04`) command
/// (Zigbee PRO r22 §4.4.9.1.2).
#[derive(Clone, Eq)]
pub struct TransportLinkKeyCommand {
    pub link_key: [u8; 16],
    pub dst_ieee: u64,
    pub src_ieee: u64,
}

impl PartialEq for TransportLinkKeyCommand {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.link_key.ct_eq(&other.link_key))
            && self.dst_ieee == other.dst_ieee
            && self.src_ieee == other.src_ieee
    }
}

impl core::fmt::Debug for TransportLinkKeyCommand {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TransportLinkKeyCommand")
            .field("link_key", &"[REDACTED]")
            .field("dst_ieee", &self.dst_ieee)
            .field("src_ieee", &self.src_ieee)
            .finish()
    }
}

impl Drop for TransportLinkKeyCommand {
    fn drop(&mut self) {
        self.link_key.zeroize();
    }
}

impl TransportLinkKeyCommand {
    /// Encode the 34-byte plaintext `Transport-Key` (TCLK) command payload.
    pub fn encode(&self) -> [u8; 34] {
        let mut out = [0u8; 34];
        out[0] = APS_CMD_TRANSPORT_KEY;
        out[1] = TRANSPORT_KEY_TYPE_TC_LINK_KEY;
        out[2..18].copy_from_slice(&self.link_key);
        out[18..26].copy_from_slice(&self.dst_ieee.to_le_bytes());
        out[26..34].copy_from_slice(&self.src_ieee.to_le_bytes());
        out
    }

    /// Parse a 34-byte plaintext `Transport-Key` (TCLK) command payload.
    pub fn parse(bytes: &[u8]) -> Result<Self, ApsZclError> {
        if bytes.len() < 34 {
            return Err(ApsZclError::TooShort);
        }
        if bytes[0] != APS_CMD_TRANSPORT_KEY {
            return Err(ApsZclError::InvalidCommand(bytes[0]));
        }
        if bytes[1] != TRANSPORT_KEY_TYPE_TC_LINK_KEY {
            return Err(ApsZclError::InvalidCommand(bytes[1]));
        }
        let mut link_key = [0u8; 16];
        link_key.copy_from_slice(&bytes[2..18]);
        let mut dst = [0u8; 8];
        dst.copy_from_slice(&bytes[18..26]);
        let mut src = [0u8; 8];
        src.copy_from_slice(&bytes[26..34]);
        Ok(Self {
            link_key,
            dst_ieee: u64::from_le_bytes(dst),
            src_ieee: u64::from_le_bytes(src),
        })
    }
}

/// Build an APS-encrypted `Transport-Key` (`0x04` Trust Center Link Key) command frame using
/// a pre-expanded Key-Load Key [`Aes128`] cipher.
pub fn build_transport_link_key_aps_with_cipher(
    cmd: &TransportLinkKeyCommand,
    aps_counter: u8,
    aps_frame_counter: u32,
    klk_cipher: &Aes128,
) -> Result<Vec<u8>, ApsZclError> {
    let aps_hdr = ApsHeader::command(aps_counter, true, true);
    let mut aps_hdr_buf = [0u8; 9];
    let aps_hdr_len = aps_hdr.try_encode_into(&mut aps_hdr_buf)?;

    let aux = NwkAuxSecHeader {
        key_type: ZigbeeKeyType::KeyLoadKey,
        extended_nonce: true,
        sec_ctrl_upper: 0,
        frame_counter: aps_frame_counter,
        source_ieee: Some(cmd.src_ieee),
        key_seq_num: None,
    };
    let mut aux_crypto_buf = [0u8; 14];
    let aux_len = aux.try_encode_into(aux.sec_ctrl_crypto(), &mut aux_crypto_buf)?;

    let aad_len = aps_hdr_len + aux_len;
    let mut aad = [0u8; 23];
    aad[..aps_hdr_len].copy_from_slice(&aps_hdr_buf[..aps_hdr_len]);
    aad[aps_hdr_len..aad_len].copy_from_slice(&aux_crypto_buf[..aux_len]);

    let nonce = build_zigbee_nonce(cmd.src_ieee, aps_frame_counter, aux.sec_ctrl_crypto());

    let mut payload = cmd.encode();
    let mut mic = [0u8; 4];
    let enc_res = ccm_star_encrypt_with_cipher(
        klk_cipher,
        &nonce,
        &aad[..aad_len],
        &mut payload,
        SecurityLevel::EncMic32,
        &mut mic,
    );
    if let Err(err) = enc_res {
        payload.zeroize();
        return Err(err.into());
    }

    let mut out = Vec::with_capacity(aad_len + payload.len() + 4);
    out.extend_from_slice(&aps_hdr_buf[..aps_hdr_len]);
    out.push(aux.sec_ctrl_wire());
    out.extend_from_slice(&aux_crypto_buf[1..aux_len]);
    out.extend_from_slice(&payload);
    out.extend_from_slice(&mic);
    payload.zeroize();
    Ok(out)
}

/// Build an APS-encrypted `Transport-Key` (`0x04` Trust Center Link Key) command frame using
/// CCM* with the Key-Load Key (`HMAC-AES-MMO(current_tc_link_key, 0x02)`) per Zigbee PRO r22
/// §4.5.1.1.2 / §4.6.3.1 / Table 4.35.
pub fn build_transport_link_key_aps(
    cmd: &TransportLinkKeyCommand,
    aps_counter: u8,
    aps_frame_counter: u32,
    current_tc_link_key: &[u8; 16],
) -> Result<Vec<u8>, ApsZclError> {
    let mut key_load_key = resolve_key_load_key(current_tc_link_key);
    let cipher = Aes128::new(&key_load_key);
    key_load_key.zeroize();
    build_transport_link_key_aps_with_cipher(cmd, aps_counter, aps_frame_counter, &cipher)
}

/// Decrypt and parse an APS-encrypted `Transport-Key` (`0x04` Trust Center Link Key) command frame
/// protected with `ZigbeeKeyType::KeyLoadKey` (`HMAC-AES-MMO(current_tc_link_key, 0x02)`).
pub fn parse_transport_link_key_aps(
    bytes: &[u8],
    current_tc_link_key: &[u8; 16],
    fallback_tc_ieee: Option<u64>,
) -> Result<(ApsHeader, u32, TransportLinkKeyCommand), ApsZclError> {
    let (aps_hdr, hdr_len) = ApsHeader::parse(bytes)?;
    if aps_hdr.frame_type != ApsFrameType::Command {
        return Err(ApsZclError::InvalidFrameType(aps_hdr.frame_type as u8));
    }
    if !aps_hdr.security {
        return Err(ApsZclError::SecurityNotEnabled);
    }
    let (aux, aux_len) = NwkAuxSecHeader::parse(&bytes[hdr_len..])?;
    if aux.key_type != ZigbeeKeyType::KeyLoadKey {
        return Err(ApsZclError::Nwk(NwkError::InvalidKeyType(
            aux.key_type as u8,
        )));
    }
    let body_start = hdr_len + aux_len;
    if bytes.len() < body_start + 4 {
        return Err(ApsZclError::TooShort);
    }
    let mic_start = bytes.len() - 4;
    let mut plaintext = bytes[body_start..mic_start].to_vec();
    let mic = &bytes[mic_start..];

    let src_ieee = aux
        .source_ieee
        .or(fallback_tc_ieee)
        .ok_or(ApsZclError::MissingSourceIeee)?;

    let mut aux_crypto_buf = [0u8; 14];
    let aux_crypto_len = aux.try_encode_into(aux.sec_ctrl_crypto(), &mut aux_crypto_buf)?;
    let aad_len = hdr_len + aux_crypto_len;
    let mut aad = [0u8; 23];
    aad[..hdr_len].copy_from_slice(&bytes[..hdr_len]);
    aad[hdr_len..aad_len].copy_from_slice(&aux_crypto_buf[..aux_crypto_len]);

    let mut key_load_key = resolve_key_load_key(current_tc_link_key);
    let nonce = build_zigbee_nonce(src_ieee, aux.frame_counter, aux.sec_ctrl_crypto());

    let dec_res = ccm_star_decrypt(
        &key_load_key,
        &nonce,
        &aad[..aad_len],
        &mut plaintext,
        mic,
        SecurityLevel::EncMic32,
    );
    key_load_key.zeroize();
    if let Err(err) = dec_res {
        plaintext.as_mut_slice().zeroize();
        return Err(err.into());
    }

    let parse_res = TransportLinkKeyCommand::parse(&plaintext);
    plaintext.as_mut_slice().zeroize();
    let cmd = parse_res?;
    Ok((aps_hdr, aux.frame_counter, cmd))
}

/// Decrypt an APS-encrypted command or data payload (when `aps_hdr.security == true`) into
/// `out_plaintext` using a pre-expanded [`Aes128`] cipher (zero heap allocations), returning
/// `(aps_frame_counter, plaintext_len)`.
pub fn decrypt_aps_command_payload_with_cipher_into(
    full_aps_frame: &[u8],
    aps_hdr_len: usize,
    cipher: &Aes128,
    fallback_src_ieee: Option<u64>,
    out_plaintext: &mut [u8],
) -> Result<(u32, usize), ApsZclError> {
    if aps_hdr_len > full_aps_frame.len() {
        return Err(ApsZclError::TooShort);
    }
    let (aux, aux_len) = NwkAuxSecHeader::parse(&full_aps_frame[aps_hdr_len..])?;
    if aux.key_type == ZigbeeKeyType::NetworkKey {
        return Err(ApsZclError::Nwk(NwkError::InvalidKeyType(
            ZigbeeKeyType::NetworkKey as u8,
        )));
    }
    let body_start = aps_hdr_len
        .checked_add(aux_len)
        .ok_or(ApsZclError::BufferTooSmall)?;
    if full_aps_frame.len() < body_start + 4 {
        return Err(ApsZclError::TooShort);
    }
    let mic_start = full_aps_frame.len() - 4;
    let ct_len = mic_start - body_start;
    if ct_len > out_plaintext.len() {
        return Err(ApsZclError::BufferTooSmall);
    }
    let mic = &full_aps_frame[mic_start..];

    if let (Some(aux_ieee), Some(fb_ieee)) = (aux.source_ieee, fallback_src_ieee) {
        if aux_ieee != fb_ieee {
            return Err(ApsZclError::Crypto(CcmError::AuthFailed));
        }
    }
    let src_ieee = aux
        .source_ieee
        .or(fallback_src_ieee)
        .ok_or(ApsZclError::MissingSourceIeee)?;

    let mut aad = [0u8; 23];
    if body_start > aad.len() {
        return Err(ApsZclError::BufferTooSmall);
    }
    aad[..body_start].copy_from_slice(&full_aps_frame[..body_start]);
    aad[aps_hdr_len] = aux.sec_ctrl_crypto();

    let nonce = build_zigbee_nonce(src_ieee, aux.frame_counter, aux.sec_ctrl_crypto());

    let plaintext = &mut out_plaintext[..ct_len];
    plaintext.copy_from_slice(&full_aps_frame[body_start..mic_start]);
    let dec_res = ccm_star_decrypt_with_cipher(
        cipher,
        &nonce,
        &aad[..body_start],
        plaintext,
        mic,
        SecurityLevel::EncMic32,
    );
    if let Err(err) = dec_res {
        plaintext.zeroize();
        return Err(err.into());
    }
    Ok((aux.frame_counter, ct_len))
}

/// Decrypt an APS-encrypted command or data payload (when `aps_hdr.security == true`) into
/// `out_plaintext` with zero heap allocations, returning `(aps_frame_counter, plaintext_len)`.
///
/// Key derivation from `tc_link_key`: `DataKey` uses `tc_link_key` directly,
/// `KeyTransportKey` uses `HMAC-AES-MMO(tc_link_key, 0x00)`, and
/// `KeyLoadKey` uses `HMAC-AES-MMO(tc_link_key, 0x02)`.
pub fn decrypt_aps_command_payload_into(
    full_aps_frame: &[u8],
    aps_hdr_len: usize,
    tc_link_key: &[u8; 16],
    fallback_src_ieee: Option<u64>,
    out_plaintext: &mut [u8],
) -> Result<(u32, usize), ApsZclError> {
    if aps_hdr_len > full_aps_frame.len() {
        return Err(ApsZclError::TooShort);
    }
    let (aux, _) = NwkAuxSecHeader::parse(&full_aps_frame[aps_hdr_len..])?;
    let mut key = match aux.key_type {
        ZigbeeKeyType::DataKey => *tc_link_key,
        ZigbeeKeyType::KeyTransportKey => resolve_key_transport_key(tc_link_key),
        ZigbeeKeyType::KeyLoadKey => resolve_key_load_key(tc_link_key),
        ZigbeeKeyType::NetworkKey => {
            return Err(ApsZclError::Nwk(NwkError::InvalidKeyType(
                ZigbeeKeyType::NetworkKey as u8,
            )));
        }
    };
    let cipher = Aes128::new(&key);
    key.zeroize();
    decrypt_aps_command_payload_with_cipher_into(
        full_aps_frame,
        aps_hdr_len,
        &cipher,
        fallback_src_ieee,
        out_plaintext,
    )
}

/// Decrypt an APS-encrypted command payload (when `aps_hdr.security == true`) using the
/// appropriate key derived from `tc_link_key` (DataKey uses `tc_link_key` directly;
/// KeyTransportKey uses `HMAC-AES-MMO(tc_link_key, 0x00)`;
/// KeyLoadKey uses `HMAC-AES-MMO(tc_link_key, 0x02)`).
pub fn decrypt_aps_command_payload(
    full_aps_frame: &[u8],
    aps_hdr_len: usize,
    tc_link_key: &[u8; 16],
    fallback_src_ieee: Option<u64>,
) -> Result<(u32, Vec<u8>), ApsZclError> {
    let mut out = vec![0u8; full_aps_frame.len()];
    match decrypt_aps_command_payload_into(
        full_aps_frame,
        aps_hdr_len,
        tc_link_key,
        fallback_src_ieee,
        &mut out,
    ) {
        Ok((fc, len)) => {
            out.truncate(len);
            Ok((fc, out))
        }
        Err(err) => {
            out.as_mut_slice().zeroize();
            Err(err)
        }
    }
}

/// Status byte of a Zigbee APS `Update-Device` (`0x06`) command (Zigbee PRO r22 §4.4.9.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum UpdateDeviceStatus {
    StandardSecuredRejoin = 0x00,
    StandardUnsecuredJoin = 0x01,
    DeviceLeft = 0x02,
    TrustCenterRejoin = 0x03,
}

impl UpdateDeviceStatus {
    pub const fn from_u8(v: u8) -> Result<Self, ApsZclError> {
        match v {
            0x00 => Ok(Self::StandardSecuredRejoin),
            0x01 => Ok(Self::StandardUnsecuredJoin),
            0x02 => Ok(Self::DeviceLeft),
            0x03 => Ok(Self::TrustCenterRejoin),
            other => Err(ApsZclError::InvalidStatus(other)),
        }
    }
}

/// Payload of a Zigbee APS `Update-Device` (`0x06`) command (router-mediated join notification).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UpdateDeviceCommand {
    pub device_ieee: u64,
    pub device_short: u16,
    pub status: UpdateDeviceStatus,
}

impl UpdateDeviceCommand {
    /// Encode the 12-byte `Update-Device` command payload.
    pub fn encode(&self) -> [u8; 12] {
        let mut out = [0u8; 12];
        out[0] = APS_CMD_UPDATE_DEVICE;
        out[1..9].copy_from_slice(&self.device_ieee.to_le_bytes());
        out[9..11].copy_from_slice(&self.device_short.to_le_bytes());
        out[11] = self.status as u8;
        out
    }

    /// Parse a 12-byte `Update-Device` command payload.
    pub fn parse(bytes: &[u8]) -> Result<Self, ApsZclError> {
        if bytes.len() < 12 {
            return Err(ApsZclError::TooShort);
        }
        if bytes[0] != APS_CMD_UPDATE_DEVICE {
            return Err(ApsZclError::InvalidCommand(bytes[0]));
        }
        let mut ieee = [0u8; 8];
        ieee.copy_from_slice(&bytes[1..9]);
        let device_short = u16::from_le_bytes([bytes[9], bytes[10]]);
        let status = UpdateDeviceStatus::from_u8(bytes[11])?;
        Ok(Self {
            device_ieee: u64::from_le_bytes(ieee),
            device_short,
            status,
        })
    }
}

/// Payload of a Zigbee APS `Request-Key` (`0x08`) command (Zigbee PRO r22 §4.4.9.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RequestKeyCommand {
    pub key_type: u8,
    pub partner_ieee: Option<u64>,
}

impl RequestKeyCommand {
    /// Construct a `Request-Key` command requesting a unique Trust Center Link Key (`0x04`).
    pub const fn trust_center_link_key() -> Self {
        Self {
            key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
            partner_ieee: None,
        }
    }

    /// Encode the `Request-Key` command payload (2 bytes for TCLK, 10 bytes for App Link Key).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(if self.partner_ieee.is_some() { 10 } else { 2 });
        out.push(APS_CMD_REQUEST_KEY);
        out.push(self.key_type);
        if let Some(partner) = self.partner_ieee {
            out.extend_from_slice(&partner.to_le_bytes());
        }
        out
    }

    /// Parse a `Request-Key` command payload.
    pub fn parse(bytes: &[u8]) -> Result<Self, ApsZclError> {
        if bytes.len() < 2 {
            return Err(ApsZclError::TooShort);
        }
        if bytes[0] != APS_CMD_REQUEST_KEY {
            return Err(ApsZclError::InvalidCommand(bytes[0]));
        }
        let key_type = bytes[1];
        let partner_ieee = if key_type == REQUEST_KEY_TYPE_APP_LINK_KEY {
            if bytes.len() < 10 {
                return Err(ApsZclError::TooShort);
            }
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&bytes[2..10]);
            Some(u64::from_le_bytes(raw))
        } else {
            None
        };
        Ok(Self {
            key_type,
            partner_ieee,
        })
    }
}

/// Payload of a Zigbee APS `Verify-Key` (`0x0F`) command (Zigbee PRO r22 §4.4.9.8).
#[derive(Clone, Copy, Debug, Eq)]
pub struct VerifyKeyCommand {
    pub key_type: u8,
    pub src_ieee: u64,
    pub initiator_hash: [u8; 16],
}

impl PartialEq for VerifyKeyCommand {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.initiator_hash.ct_eq(&other.initiator_hash))
            && self.key_type == other.key_type
            && self.src_ieee == other.src_ieee
    }
}

impl VerifyKeyCommand {
    /// Construct a `Verify-Key` command for a Trust Center Link Key (`0x04`) by computing
    /// `initiator_hash = HMAC-AES-MMO(tclk, 0x03)`.
    pub fn for_tclk(src_ieee: u64, tclk: &[u8; 16]) -> Self {
        Self {
            key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
            src_ieee,
            initiator_hash: derive_key_verify_hash(tclk),
        }
    }

    /// Encode the 26-byte `Verify-Key` command payload.
    pub fn encode(&self) -> [u8; 26] {
        let mut out = [0u8; 26];
        out[0] = APS_CMD_VERIFY_KEY;
        out[1] = self.key_type;
        out[2..10].copy_from_slice(&self.src_ieee.to_le_bytes());
        out[10..26].copy_from_slice(&self.initiator_hash);
        out
    }

    /// Parse a 26-byte `Verify-Key` command payload.
    pub fn parse(bytes: &[u8]) -> Result<Self, ApsZclError> {
        if bytes.len() < 26 {
            return Err(ApsZclError::TooShort);
        }
        if bytes[0] != APS_CMD_VERIFY_KEY {
            return Err(ApsZclError::InvalidCommand(bytes[0]));
        }
        let key_type = bytes[1];
        let mut src = [0u8; 8];
        src.copy_from_slice(&bytes[2..10]);
        let mut initiator_hash = [0u8; 16];
        initiator_hash.copy_from_slice(&bytes[10..26]);
        Ok(Self {
            key_type,
            src_ieee: u64::from_le_bytes(src),
            initiator_hash,
        })
    }
}

/// Payload of a Zigbee APS `Confirm-Key` (`0x10`) command (Zigbee PRO r22 §4.4.9.9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ConfirmKeyCommand {
    pub status: u8,
    pub key_type: u8,
    pub dst_ieee: u64,
}

impl ConfirmKeyCommand {
    /// Encode the 11-byte `Confirm-Key` command payload.
    pub fn encode(&self) -> [u8; 11] {
        let mut out = [0u8; 11];
        out[0] = APS_CMD_CONFIRM_KEY;
        out[1] = self.status;
        out[2] = self.key_type;
        out[3..11].copy_from_slice(&self.dst_ieee.to_le_bytes());
        out
    }

    /// Parse an 11-byte `Confirm-Key` command payload.
    pub fn parse(bytes: &[u8]) -> Result<Self, ApsZclError> {
        if bytes.len() < 11 {
            return Err(ApsZclError::TooShort);
        }
        if bytes[0] != APS_CMD_CONFIRM_KEY {
            return Err(ApsZclError::InvalidCommand(bytes[0]));
        }
        let status = bytes[1];
        let key_type = bytes[2];
        let mut dst = [0u8; 8];
        dst.copy_from_slice(&bytes[3..11]);
        Ok(Self {
            status,
            key_type,
            dst_ieee: u64::from_le_bytes(dst),
        })
    }
}

/// Build an APS-encrypted `Confirm-Key` (`0x10`) command frame using CCM* with the newly
/// verified Trust Center Link Key (`ZigbeeKeyType::DataKey = 0x00`, `extended_nonce = true`,
/// `source_ieee = Some(src_ieee)`, `micLen = 4`) per Zigbee PRO r23 (05-3474-23) §4.4.11.8.
pub fn build_confirm_key_aps(
    cmd: &ConfirmKeyCommand,
    aps_counter: u8,
    aps_frame_counter: u32,
    src_ieee: u64,
    tc_link_key: &[u8; 16],
) -> Result<Vec<u8>, ApsZclError> {
    let aps_hdr = ApsHeader::command(aps_counter, true, true);
    let mut aps_hdr_buf = [0u8; 9];
    let aps_hdr_len = aps_hdr.try_encode_into(&mut aps_hdr_buf)?;

    let aux = NwkAuxSecHeader {
        key_type: ZigbeeKeyType::DataKey,
        extended_nonce: true,
        sec_ctrl_upper: 0,
        frame_counter: aps_frame_counter,
        source_ieee: Some(src_ieee),
        key_seq_num: None,
    };
    let mut aux_crypto_buf = [0u8; 14];
    let aux_len = aux.try_encode_into(aux.sec_ctrl_crypto(), &mut aux_crypto_buf)?;

    let aad_len = aps_hdr_len + aux_len;
    let mut aad = [0u8; 23];
    aad[..aps_hdr_len].copy_from_slice(&aps_hdr_buf[..aps_hdr_len]);
    aad[aps_hdr_len..aad_len].copy_from_slice(&aux_crypto_buf[..aux_len]);

    let nonce = build_zigbee_nonce(src_ieee, aps_frame_counter, aux.sec_ctrl_crypto());

    let mut payload = cmd.encode();
    let mut mic = [0u8; 4];
    let cipher = Aes128::new(tc_link_key);
    let enc_res = ccm_star_encrypt_with_cipher(
        &cipher,
        &nonce,
        &aad[..aad_len],
        &mut payload,
        SecurityLevel::EncMic32,
        &mut mic,
    );
    if let Err(err) = enc_res {
        payload.zeroize();
        return Err(err.into());
    }

    let mut out = Vec::with_capacity(aad_len + payload.len() + 4);
    out.extend_from_slice(&aps_hdr_buf[..aps_hdr_len]);
    out.push(aux.sec_ctrl_wire());
    out.extend_from_slice(&aux_crypto_buf[1..aux_len]);
    out.extend_from_slice(&payload);
    out.extend_from_slice(&mic);
    payload.zeroize();
    Ok(out)
}

/// Payload of a Zigbee APS `Remove-Device` (`0x07`) command
/// (`05-3474-23` §4.4.11.3, Figure 4-14, pp. 465–466; R22 §4.4.9.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RemoveDeviceCommand {
    pub target_ieee: u64,
}

impl RemoveDeviceCommand {
    /// Encode the 9-byte `Remove-Device` command payload (`[0x07, target_ieee_le(8)]`).
    pub fn encode(&self) -> [u8; 9] {
        let mut out = [0u8; 9];
        out[0] = APS_CMD_REMOVE_DEVICE;
        out[1..9].copy_from_slice(&self.target_ieee.to_le_bytes());
        out
    }

    /// Parse a 9-byte `Remove-Device` command payload.
    pub fn parse(bytes: &[u8]) -> Result<Self, ApsZclError> {
        if bytes.len() < 9 {
            return Err(ApsZclError::TooShort);
        }
        if bytes[0] != APS_CMD_REMOVE_DEVICE {
            return Err(ApsZclError::InvalidCommand(bytes[0]));
        }
        let mut raw = [0u8; 8];
        raw.copy_from_slice(&bytes[1..9]);
        Ok(Self {
            target_ieee: u64::from_le_bytes(raw),
        })
    }
}

/// Build an APS-encrypted `Remove-Device` (`0x07`) command frame using CCM* with the parent
/// router's Trust Center Link Key (`ZigbeeKeyType::DataKey = 0x00`, `extended_nonce = true`,
/// `ack_request = true`) per `05-3474-23` §4.4.1.3 Table 4-7 (p. 429) & §4.4.11.3 (pp. 465–466).
pub fn build_remove_device_aps(
    cmd: &RemoveDeviceCommand,
    aps_counter: u8,
    aps_frame_counter: u32,
    src_ieee: u64,
    tc_link_key: &[u8; 16],
) -> Result<Vec<u8>, ApsZclError> {
    let aps_hdr = ApsHeader::command(aps_counter, true, true);
    let mut aps_hdr_buf = [0u8; 9];
    let aps_hdr_len = aps_hdr.try_encode_into(&mut aps_hdr_buf)?;

    let aux = NwkAuxSecHeader {
        key_type: ZigbeeKeyType::DataKey,
        extended_nonce: true,
        sec_ctrl_upper: 0,
        frame_counter: aps_frame_counter,
        source_ieee: Some(src_ieee),
        key_seq_num: None,
    };
    let mut aux_crypto_buf = [0u8; 14];
    let aux_len = aux.try_encode_into(aux.sec_ctrl_crypto(), &mut aux_crypto_buf)?;

    let aad_len = aps_hdr_len + aux_len;
    let mut aad = [0u8; 23];
    aad[..aps_hdr_len].copy_from_slice(&aps_hdr_buf[..aps_hdr_len]);
    aad[aps_hdr_len..aad_len].copy_from_slice(&aux_crypto_buf[..aux_len]);

    let nonce = build_zigbee_nonce(src_ieee, aps_frame_counter, aux.sec_ctrl_crypto());

    let mut payload = cmd.encode();
    let mut mic = [0u8; 4];
    let cipher = Aes128::new(tc_link_key);
    let enc_res = ccm_star_encrypt_with_cipher(
        &cipher,
        &nonce,
        &aad[..aad_len],
        &mut payload,
        SecurityLevel::EncMic32,
        &mut mic,
    );
    if let Err(err) = enc_res {
        payload.zeroize();
        return Err(err.into());
    }

    let mut out = Vec::with_capacity(aad_len + payload.len() + 4);
    out.extend_from_slice(&aps_hdr_buf[..aps_hdr_len]);
    out.push(aux.sec_ctrl_wire());
    out.extend_from_slice(&aux_crypto_buf[1..aux_len]);
    out.extend_from_slice(&payload);
    out.extend_from_slice(&mic);
    payload.zeroize();
    Ok(out)
}

/// Decrypt and parse an APS-encrypted `Remove-Device` (`0x07`) command frame.
pub fn parse_remove_device_aps(
    bytes: &[u8],
    tc_link_key: &[u8; 16],
    fallback_tc_ieee: Option<u64>,
) -> Result<(ApsHeader, u32, RemoveDeviceCommand), ApsZclError> {
    let (aps_hdr, hdr_len) = ApsHeader::parse(bytes)?;
    if aps_hdr.frame_type != ApsFrameType::Command {
        return Err(ApsZclError::InvalidFrameType(aps_hdr.frame_type as u8));
    }
    if !aps_hdr.security {
        return Err(ApsZclError::SecurityNotEnabled);
    }
    let (fc, plaintext) =
        decrypt_aps_command_payload(bytes, hdr_len, tc_link_key, fallback_tc_ieee)?;
    let cmd = RemoveDeviceCommand::parse(&plaintext)?;
    Ok((aps_hdr, fc, cmd))
}

/// Payload of a Zigbee APS `Switch-Key` (`0x09`) command
/// (`05-3474-23` §4.4.11.5, Figure 4-16, p. 467; R22 §4.4.9.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SwitchKeyCommand {
    pub key_seq_num: u8,
}

impl SwitchKeyCommand {
    /// Encode the 2-byte `Switch-Key` command payload (`[0x09, key_seq_num]`).
    pub const fn encode(&self) -> [u8; 2] {
        [APS_CMD_SWITCH_KEY, self.key_seq_num]
    }

    /// Parse a 2-byte `Switch-Key` command payload.
    pub fn parse(bytes: &[u8]) -> Result<Self, ApsZclError> {
        if bytes.len() < 2 {
            return Err(ApsZclError::TooShort);
        }
        if bytes[0] != APS_CMD_SWITCH_KEY {
            return Err(ApsZclError::InvalidCommand(bytes[0]));
        }
        Ok(Self {
            key_seq_num: bytes[1],
        })
    }
}

/// Build an APS `Switch-Key` (`0x09`) command frame (`security = false` per `05-3474-23`
/// §4.4.1.3 Table 4-7 p. 429; broadcast sets `delivery_mode = Broadcast, ack_request = false`).
pub fn build_switch_key_aps(cmd: &SwitchKeyCommand, aps_counter: u8, broadcast: bool) -> Vec<u8> {
    let mut hdr = ApsHeader::command(aps_counter, false, !broadcast);
    if broadcast {
        hdr.delivery_mode = ApsDeliveryMode::Broadcast;
    }
    let mut out = hdr.encode();
    out.extend_from_slice(&cmd.encode());
    out
}

/// Payload of a Zigbee APS `Tunnel-Data` (`0x0E`) command (Zigbee PRO r22 §4.4.9.6),
/// used by the Trust Center to tunnel APS-encrypted `Transport-Key` frames through a
/// parent router to a joining/rejoining device.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ApsTunnelData {
    pub dst_ieee: u64,
    pub inner_aps_frame: Vec<u8>,
}

impl ApsTunnelData {
    /// Encode the `Tunnel-Data` command payload: `[0x0E, dst_ieee_le(8), inner_aps_frame...]`.
    pub fn encode(&self) -> Vec<u8> {
        build_aps_tunnel_data(self.dst_ieee, &self.inner_aps_frame)
    }

    /// Parse a `Tunnel-Data` command payload.
    pub fn parse(bytes: &[u8]) -> Result<Self, ApsZclError> {
        parse_aps_tunnel_data(bytes)
    }
}

/// Build a Zigbee APS `Tunnel-Data` (`0x0E`) command payload:
/// `[0x0E, dst_ieee_le(8), inner_aps_frame...]`.
pub fn build_aps_tunnel_data(dst_ieee: u64, inner_aps_frame: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(9 + inner_aps_frame.len());
    out.push(APS_CMD_TUNNEL_DATA);
    out.extend_from_slice(&dst_ieee.to_le_bytes());
    out.extend_from_slice(inner_aps_frame);
    out
}

/// Parse a Zigbee APS `Tunnel-Data` (`0x0E`) command payload.
pub fn parse_aps_tunnel_data(bytes: &[u8]) -> Result<ApsTunnelData, ApsZclError> {
    if bytes.len() < 9 {
        return Err(ApsZclError::TooShort);
    }
    if bytes[0] != APS_CMD_TUNNEL_DATA {
        return Err(ApsZclError::InvalidCommand(bytes[0]));
    }
    let mut dst = [0u8; 8];
    dst.copy_from_slice(&bytes[1..9]);
    Ok(ApsTunnelData {
        dst_ieee: u64::from_le_bytes(dst),
        inner_aps_frame: bytes[9..].to_vec(),
    })
}

/// ZDO `Device_annce` (`0x0013`) payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeviceAnnce {
    pub tsn: u8,
    pub nwk_addr: u16,
    pub ieee_addr: u64,
    pub capability: u8,
}

impl DeviceAnnce {
    /// True if the device is a Full-Function Device (router-capable).
    pub const fn is_ffd(&self) -> bool {
        (self.capability & (1 << 1)) != 0
    }

    /// True if the device is mains-powered.
    pub const fn is_mains_powered(&self) -> bool {
        (self.capability & (1 << 2)) != 0
    }

    /// True if the device keeps its receiver on when idle (non-sleepy).
    pub const fn rx_on_when_idle(&self) -> bool {
        (self.capability & (1 << 3)) != 0
    }

    pub fn encode(&self) -> [u8; 12] {
        let mut out = [0u8; 12];
        out[0] = self.tsn;
        out[1..3].copy_from_slice(&self.nwk_addr.to_le_bytes());
        out[3..11].copy_from_slice(&self.ieee_addr.to_le_bytes());
        out[11] = self.capability;
        out
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, ApsZclError> {
        if bytes.len() < 12 {
            return Err(ApsZclError::TooShort);
        }
        let tsn = bytes[0];
        let nwk_addr = u16::from_le_bytes([bytes[1], bytes[2]]);
        let mut ieee = [0u8; 8];
        ieee.copy_from_slice(&bytes[3..11]);
        let capability = bytes[11];
        Ok(Self {
            tsn,
            nwk_addr,
            ieee_addr: u64::from_le_bytes(ieee),
            capability,
        })
    }
}

/// Build a ZDO `Node_Desc_req` (`0x0002`) payload.
pub fn build_node_desc_req(tsn: u8, nwk_addr_of_interest: u16) -> [u8; 3] {
    let addr = nwk_addr_of_interest.to_le_bytes();
    [tsn, addr[0], addr[1]]
}

/// Parse a ZDO `Node_Desc_req` (`0x0002`) payload -> `(tsn, nwk_addr_of_interest)`.
pub fn parse_node_desc_req(bytes: &[u8]) -> Result<(u8, u16), ApsZclError> {
    if bytes.len() < 3 {
        return Err(ApsZclError::TooShort);
    }
    Ok((bytes[0], u16::from_le_bytes([bytes[1], bytes[2]])))
}

/// Zigbee PRO Node Descriptor (13 bytes, Zigbee PRO r22 §2.3.2.3).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NodeDescriptor {
    /// Logical type (bits 0..3: 0 = Coordinator, 1 = Router, 2 = EndDevice) + descriptor flags.
    pub logical_type_and_flags: u8,
    /// APS flags (bits 0..3) | Frequency band (bits 3..8; `0x40` = 2.4 GHz).
    pub aps_flags_and_band: u8,
    /// IEEE 802.15.4 MAC capability flags.
    pub mac_capability_flags: u8,
    pub manufacturer_code: u16,
    pub max_buffer_size: u8,
    pub max_incoming_transfer_size: u16,
    /// Server mask (bit 0 = Primary Trust Center, bit 6 = Network Manager,
    /// bits 9..16 = Stack Compliance Revision, e.g. `22` for Zigbee 3.0).
    pub server_mask: u16,
    pub max_outgoing_transfer_size: u16,
    pub descriptor_capability_field: u8,
}

impl NodeDescriptor {
    /// Build a Zigbee 3.0 (Stack Compliance Revision 22) Coordinator Node Descriptor
    /// advertising 2.4 GHz, Primary Trust Center, Network Manager, and FFD/Mains/RxOnWhenIdle.
    pub const fn coordinator_z30(manufacturer_code: u16) -> Self {
        // Logical Type = 0 (Coordinator), Complex/User desc = 0
        // Band = 2400-2483.5 MHz (bit 3 of freq_band -> bit 6 of byte 1 = 0x40)
        // MAC caps = Alt PAN Coord (0x01) | FFD (0x02) | Mains (0x04) | RxOnWhenIdle (0x08) | AllocAddr (0x80) = 0x8F
        // Server mask = Primary TC (0x0001) | Network Manager (0x0040) | Stack Compliance Rev 22 (22 << 9)
        Self {
            logical_type_and_flags: 0x00,
            aps_flags_and_band: 0x40,
            mac_capability_flags: 0x8F,
            manufacturer_code,
            max_buffer_size: 82,
            max_incoming_transfer_size: 82,
            server_mask: 0x0001 | 0x0040 | (22u16 << 9),
            max_outgoing_transfer_size: 82,
            descriptor_capability_field: 0x00,
        }
    }

    /// Logical device type (`0` = Coordinator, `1` = Router, `2` = EndDevice).
    pub const fn logical_type(&self) -> u8 {
        self.logical_type_and_flags & 0x07
    }

    /// Stack Compliance Revision advertised in `server_mask` bits 9..16 (Zigbee 3.0 = `22`).
    pub const fn stack_compliance_revision(&self) -> u8 {
        ((self.server_mask >> 9) & 0x7F) as u8
    }

    pub fn encode(&self) -> [u8; 13] {
        let mut out = [0u8; 13];
        out[0] = self.logical_type_and_flags;
        out[1] = self.aps_flags_and_band;
        out[2] = self.mac_capability_flags;
        out[3..5].copy_from_slice(&self.manufacturer_code.to_le_bytes());
        out[5] = self.max_buffer_size;
        out[6..8].copy_from_slice(&self.max_incoming_transfer_size.to_le_bytes());
        out[8..10].copy_from_slice(&self.server_mask.to_le_bytes());
        out[10..12].copy_from_slice(&self.max_outgoing_transfer_size.to_le_bytes());
        out[12] = self.descriptor_capability_field;
        out
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, ApsZclError> {
        if bytes.len() < 13 {
            return Err(ApsZclError::TooShort);
        }
        Ok(Self {
            logical_type_and_flags: bytes[0],
            aps_flags_and_band: bytes[1],
            mac_capability_flags: bytes[2],
            manufacturer_code: u16::from_le_bytes([bytes[3], bytes[4]]),
            max_buffer_size: bytes[5],
            max_incoming_transfer_size: u16::from_le_bytes([bytes[6], bytes[7]]),
            server_mask: u16::from_le_bytes([bytes[8], bytes[9]]),
            max_outgoing_transfer_size: u16::from_le_bytes([bytes[10], bytes[11]]),
            descriptor_capability_field: bytes[12],
        })
    }
}

/// ZDO `Node_Desc_rsp` (`0x8002`) payload (17 bytes).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NodeDescRsp {
    pub tsn: u8,
    pub status: u8,
    pub nwk_addr_of_interest: u16,
    pub descriptor: NodeDescriptor,
}

impl NodeDescRsp {
    pub const fn coordinator_z30(tsn: u8, manufacturer_code: u16) -> Self {
        Self {
            tsn,
            status: ZDO_STATUS_SUCCESS,
            nwk_addr_of_interest: 0x0000,
            descriptor: NodeDescriptor::coordinator_z30(manufacturer_code),
        }
    }

    pub fn encode(&self) -> [u8; 17] {
        let mut out = [0u8; 17];
        out[0] = self.tsn;
        out[1] = self.status;
        out[2..4].copy_from_slice(&self.nwk_addr_of_interest.to_le_bytes());
        out[4..17].copy_from_slice(&self.descriptor.encode());
        out
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, ApsZclError> {
        if bytes.len() < 4 {
            return Err(ApsZclError::TooShort);
        }
        let tsn = bytes[0];
        let status = bytes[1];
        let nwk_addr_of_interest = u16::from_le_bytes([bytes[2], bytes[3]]);
        if status != ZDO_STATUS_SUCCESS && bytes.len() < 17 {
            return Ok(Self {
                tsn,
                status,
                nwk_addr_of_interest,
                descriptor: NodeDescriptor::default(),
            });
        }
        if bytes.len() < 17 {
            return Err(ApsZclError::TooShort);
        }
        Ok(Self {
            tsn,
            status,
            nwk_addr_of_interest,
            descriptor: NodeDescriptor::parse(&bytes[4..17])?,
        })
    }
}

/// ZDO `Active_EP_rsp` (`0x8005`) payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActiveEpRsp {
    pub tsn: u8,
    pub status: u8,
    pub nwk_addr_of_interest: u16,
    pub active_endpoints: Vec<u8>,
}

impl ActiveEpRsp {
    /// Zero-allocation encoder for `Active_EP_rsp` (`0x8005`) into `buf`, returning bytes written.
    pub fn encode_slice_into(
        tsn: u8,
        status: u8,
        nwk_addr_of_interest: u16,
        active_endpoints: &[u8],
        buf: &mut [u8],
    ) -> Result<usize, ApsZclError> {
        let count = active_endpoints.len().min(u8::MAX as usize);
        let total = 5 + count;
        if buf.len() < total {
            return Err(ApsZclError::BufferTooSmall);
        }
        buf[0] = tsn;
        buf[1] = status;
        buf[2..4].copy_from_slice(&nwk_addr_of_interest.to_le_bytes());
        buf[4] = count as u8;
        buf[5..total].copy_from_slice(&active_endpoints[..count]);
        Ok(total)
    }

    pub fn encode(&self) -> Vec<u8> {
        let count = self.active_endpoints.len().min(255);
        let mut out = Vec::with_capacity(5 + count);
        out.push(self.tsn);
        out.push(self.status);
        out.extend_from_slice(&self.nwk_addr_of_interest.to_le_bytes());
        out.push(count as u8);
        out.extend_from_slice(&self.active_endpoints[..count]);
        out
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, ApsZclError> {
        if bytes.len() < 5 {
            return Err(ApsZclError::TooShort);
        }
        let tsn = bytes[0];
        let status = bytes[1];
        let nwk_addr_of_interest = u16::from_le_bytes([bytes[2], bytes[3]]);
        let count = bytes[4] as usize;
        if bytes.len() < 5 + count {
            return Err(ApsZclError::TooShort);
        }
        Ok(Self {
            tsn,
            status,
            nwk_addr_of_interest,
            active_endpoints: bytes[5..5 + count].to_vec(),
        })
    }
}

/// ZDO `Match_Desc_req` (`0x0006`) payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatchDescReq {
    pub tsn: u8,
    pub nwk_addr_of_interest: u16,
    pub profile_id: u16,
    pub in_clusters: Vec<u16>,
    pub out_clusters: Vec<u16>,
}

impl MatchDescReq {
    pub fn encode(&self) -> Vec<u8> {
        let in_cnt = self.in_clusters.len().min(255);
        let out_cnt = self.out_clusters.len().min(255);
        let mut out = Vec::with_capacity(7 + (in_cnt + out_cnt) * 2);
        out.push(self.tsn);
        out.extend_from_slice(&self.nwk_addr_of_interest.to_le_bytes());
        out.extend_from_slice(&self.profile_id.to_le_bytes());
        out.push(in_cnt as u8);
        for &c in self.in_clusters.iter().take(in_cnt) {
            out.extend_from_slice(&c.to_le_bytes());
        }
        out.push(out_cnt as u8);
        for &c in self.out_clusters.iter().take(out_cnt) {
            out.extend_from_slice(&c.to_le_bytes());
        }
        out
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, ApsZclError> {
        if bytes.len() < 7 {
            return Err(ApsZclError::TooShort);
        }
        let tsn = bytes[0];
        let nwk_addr_of_interest = u16::from_le_bytes([bytes[1], bytes[2]]);
        let profile_id = u16::from_le_bytes([bytes[3], bytes[4]]);
        let in_cnt = bytes[5] as usize;
        let mut pos = 6;
        if bytes.len() < pos + in_cnt * 2 + 1 {
            return Err(ApsZclError::TooShort);
        }
        let mut in_clusters = Vec::with_capacity(in_cnt);
        for _ in 0..in_cnt {
            in_clusters.push(u16::from_le_bytes([bytes[pos], bytes[pos + 1]]));
            pos += 2;
        }
        let out_cnt = bytes[pos] as usize;
        pos += 1;
        if bytes.len() < pos + out_cnt * 2 {
            return Err(ApsZclError::TooShort);
        }
        let mut out_clusters = Vec::with_capacity(out_cnt);
        for _ in 0..out_cnt {
            out_clusters.push(u16::from_le_bytes([bytes[pos], bytes[pos + 1]]));
            pos += 2;
        }
        Ok(Self {
            tsn,
            nwk_addr_of_interest,
            profile_id,
            in_clusters,
            out_clusters,
        })
    }
}

/// Zero-allocation header parser for ZDO `Match_Desc_req` (`0x0006`), validating the full
/// cluster-list framing and returning
/// `(tsn, nwk_addr_of_interest, profile_id, in_cluster_bytes, out_cluster_bytes)`.
#[allow(clippy::type_complexity)]
pub fn parse_match_desc_req_header(
    bytes: &[u8],
) -> Result<(u8, u16, u16, &[u8], &[u8]), ApsZclError> {
    let (hdr, cur) = bytes
        .split_first_chunk::<6>()
        .ok_or(ApsZclError::TooShort)?;
    let tsn = hdr[0];
    let nwk_addr_of_interest = u16::from_le_bytes([hdr[1], hdr[2]]);
    let profile_id = u16::from_le_bytes([hdr[3], hdr[4]]);
    let in_cnt = usize::from(hdr[5]);
    let (in_cluster_bytes, rest) = cur
        .split_at_checked(in_cnt * 2)
        .ok_or(ApsZclError::TooShort)?;
    let (&out_cnt, rest) = rest.split_first().ok_or(ApsZclError::TooShort)?;
    let (out_cluster_bytes, _) = rest
        .split_at_checked(usize::from(out_cnt) * 2)
        .ok_or(ApsZclError::TooShort)?;
    Ok((
        tsn,
        nwk_addr_of_interest,
        profile_id,
        in_cluster_bytes,
        out_cluster_bytes,
    ))
}

/// ZDO `Match_Desc_rsp` (`0x8006`) payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MatchDescRsp {
    pub tsn: u8,
    pub status: u8,
    pub nwk_addr_of_interest: u16,
    pub match_list: Vec<u8>,
}

impl MatchDescRsp {
    pub fn encode(&self) -> Vec<u8> {
        let count = self.match_list.len().min(255);
        let mut out = Vec::with_capacity(5 + count);
        out.push(self.tsn);
        out.push(self.status);
        out.extend_from_slice(&self.nwk_addr_of_interest.to_le_bytes());
        out.push(count as u8);
        out.extend_from_slice(&self.match_list[..count]);
        out
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, ApsZclError> {
        if bytes.len() < 5 {
            return Err(ApsZclError::TooShort);
        }
        let tsn = bytes[0];
        let status = bytes[1];
        let nwk_addr_of_interest = u16::from_le_bytes([bytes[2], bytes[3]]);
        let count = bytes[4] as usize;
        if bytes.len() < 5 + count {
            return Err(ApsZclError::TooShort);
        }
        Ok(Self {
            tsn,
            status,
            nwk_addr_of_interest,
            match_list: bytes[5..5 + count].to_vec(),
        })
    }
}

/// Build a ZDO `Active_EP_req` (`0x0005`) payload.
pub fn build_active_ep_req(tsn: u8, nwk_addr_of_interest: u16) -> [u8; 3] {
    let addr = nwk_addr_of_interest.to_le_bytes();
    [tsn, addr[0], addr[1]]
}

/// Parse a ZDO `Active_EP_req` (`0x0005`) payload -> `(tsn, nwk_addr_of_interest)`.
pub fn parse_active_ep_req(bytes: &[u8]) -> Result<(u8, u16), ApsZclError> {
    if bytes.len() < 3 {
        return Err(ApsZclError::TooShort);
    }
    Ok((bytes[0], u16::from_le_bytes([bytes[1], bytes[2]])))
}

/// Build a ZDO `Simple_Desc_req` (`0x0004`) payload.
pub fn build_simple_desc_req(tsn: u8, nwk_addr_of_interest: u16, endpoint: u8) -> [u8; 4] {
    let addr = nwk_addr_of_interest.to_le_bytes();
    [tsn, addr[0], addr[1], endpoint]
}

/// Parse a ZDO `Simple_Desc_req` (`0x0004`) payload -> `(tsn, nwk_addr_of_interest, endpoint)`.
pub fn parse_simple_desc_req(bytes: &[u8]) -> Result<(u8, u16, u8), ApsZclError> {
    if bytes.len() < 4 {
        return Err(ApsZclError::TooShort);
    }
    Ok((bytes[0], u16::from_le_bytes([bytes[1], bytes[2]]), bytes[3]))
}

/// Build a ZDO `Mgmt_Permit_Joining_req` (`0x0036`) payload (Zigbee PRO r22 §2.4.3.3.7).
pub fn build_zdo_mgmt_permit_joining_req(
    tsn: u8,
    duration_secs: u8,
    tc_significance: bool,
) -> Vec<u8> {
    vec![tsn, duration_secs, u8::from(tc_significance)]
}

/// Parse a ZDO `Mgmt_Permit_Joining_req` (`0x0036`) payload -> `(tsn, duration_secs, tc_significance)`.
pub fn parse_zdo_mgmt_permit_joining_req(bytes: &[u8]) -> Result<(u8, u8, bool), ApsZclError> {
    if bytes.len() < 3 {
        return Err(ApsZclError::TooShort);
    }
    Ok((bytes[0], bytes[1], bytes[2] != 0))
}

/// ZDO `NWK_addr_req` (`0x0000`) payload (Zigbee PRO §2.4.3.1.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NwkAddrReq {
    pub tsn: u8,
    pub ieee_addr: u64,
    pub request_type: u8,
    pub start_index: u8,
}

impl NwkAddrReq {
    pub fn encode(&self) -> [u8; 11] {
        let mut out = [0u8; 11];
        out[0] = self.tsn;
        out[1..9].copy_from_slice(&self.ieee_addr.to_le_bytes());
        out[9] = self.request_type;
        out[10] = self.start_index;
        out
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, ApsZclError> {
        if bytes.len() < 11 {
            return Err(ApsZclError::TooShort);
        }
        let mut ieee = [0u8; 8];
        ieee.copy_from_slice(&bytes[1..9]);
        Ok(Self {
            tsn: bytes[0],
            ieee_addr: u64::from_le_bytes(ieee),
            request_type: bytes[9],
            start_index: bytes[10],
        })
    }
}

/// ZDO `IEEE_addr_req` (`0x0001`) payload (Zigbee PRO §2.4.3.1.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IeeeAddrReq {
    pub tsn: u8,
    pub nwk_addr_of_interest: u16,
    pub request_type: u8,
    pub start_index: u8,
}

impl IeeeAddrReq {
    pub fn encode(&self) -> [u8; 5] {
        let addr = self.nwk_addr_of_interest.to_le_bytes();
        [
            self.tsn,
            addr[0],
            addr[1],
            self.request_type,
            self.start_index,
        ]
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, ApsZclError> {
        if bytes.len() < 5 {
            return Err(ApsZclError::TooShort);
        }
        Ok(Self {
            tsn: bytes[0],
            nwk_addr_of_interest: u16::from_le_bytes([bytes[1], bytes[2]]),
            request_type: bytes[3],
            start_index: bytes[4],
        })
    }
}

/// ZDO `NWK_addr_rsp` (`0x8000`) / `IEEE_addr_rsp` (`0x8001`) payload (Zigbee PRO §2.4.4.1.1 / §2.4.4.1.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddrRsp {
    pub tsn: u8,
    pub status: u8,
    pub ieee_addr: u64,
    pub nwk_addr: u16,
    /// Optional extended response fields `(num_assoc_dev, start_index, assoc_dev_list)`.
    pub extended: Option<(u8, u8, Vec<u16>)>,
}

impl AddrRsp {
    /// Zero-allocation encoder for a basic (non-extended, 12-byte) `NWK_addr_rsp` (`0x8000`) /
    /// `IEEE_addr_rsp` (`0x8001`) into `buf`, returning bytes written (`12`).
    pub fn encode_basic_into(
        tsn: u8,
        status: u8,
        ieee_addr: u64,
        nwk_addr: u16,
        buf: &mut [u8],
    ) -> Result<usize, ApsZclError> {
        if buf.len() < 12 {
            return Err(ApsZclError::BufferTooSmall);
        }
        buf[0] = tsn;
        buf[1] = status;
        buf[2..10].copy_from_slice(&ieee_addr.to_le_bytes());
        buf[10..12].copy_from_slice(&nwk_addr.to_le_bytes());
        Ok(12)
    }

    /// Zero-allocation encoder for an extended `NWK_addr_rsp` (`0x8000`) / `IEEE_addr_rsp`
    /// (`0x8001`) with `NumAssocDev`, optional `StartIndex`, and `AssocDevList` into `buf`.
    /// Per Zigbee PRO Table 2-88/2-89, omits `StartIndex` (13 bytes total) when
    /// `num_assoc_dev == 0 && assoc_dev_list.is_empty()`.
    #[allow(clippy::too_many_arguments)]
    pub fn encode_extended_into(
        tsn: u8,
        status: u8,
        ieee_addr: u64,
        nwk_addr: u16,
        num_assoc_dev: u8,
        start_index: u8,
        assoc_dev_list: &[u16],
        buf: &mut [u8],
    ) -> Result<usize, ApsZclError> {
        let omit_start_index = num_assoc_dev == 0 && assoc_dev_list.is_empty();
        let total = if omit_start_index {
            13
        } else {
            14 + assoc_dev_list.len() * 2
        };
        if buf.len() < total {
            return Err(ApsZclError::BufferTooSmall);
        }
        buf[0] = tsn;
        buf[1] = status;
        buf[2..10].copy_from_slice(&ieee_addr.to_le_bytes());
        buf[10..12].copy_from_slice(&nwk_addr.to_le_bytes());
        buf[12] = num_assoc_dev;
        if omit_start_index {
            return Ok(13);
        }
        buf[13] = start_index;
        let mut pos = 14;
        for &short in assoc_dev_list {
            buf[pos..pos + 2].copy_from_slice(&short.to_le_bytes());
            pos += 2;
        }
        Ok(total)
    }

    pub fn encode(&self) -> Vec<u8> {
        let extra = self.extended.as_ref().map_or(0, |(num_assoc, _, list)| {
            if *num_assoc == 0 && list.is_empty() {
                1
            } else {
                2 + list.len() * 2
            }
        });
        let mut out = Vec::with_capacity(12 + extra);
        out.push(self.tsn);
        out.push(self.status);
        out.extend_from_slice(&self.ieee_addr.to_le_bytes());
        out.extend_from_slice(&self.nwk_addr.to_le_bytes());
        if let Some((num_assoc, start_idx, list)) = &self.extended {
            out.push(*num_assoc);
            if !(*num_assoc == 0 && list.is_empty()) {
                out.push(*start_idx);
                for &short in list {
                    out.extend_from_slice(&short.to_le_bytes());
                }
            }
        }
        out
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, ApsZclError> {
        if bytes.len() < 12 {
            return Err(ApsZclError::TooShort);
        }
        let tsn = bytes[0];
        let status = bytes[1];
        let mut ieee = [0u8; 8];
        ieee.copy_from_slice(&bytes[2..10]);
        let nwk_addr = u16::from_le_bytes([bytes[10], bytes[11]]);
        let extended = if bytes.len() == 13 {
            Some((bytes[12], 0, Vec::new()))
        } else if bytes.len() >= 14 {
            let num_assoc = bytes[12];
            let start_idx = bytes[13];
            let rem = &bytes[14..];
            let (pairs, _) = rem.as_chunks::<2>();
            let mut list = Vec::with_capacity(pairs.len());
            for &pair in pairs {
                list.push(u16::from_le_bytes(pair));
            }
            Some((num_assoc, start_idx, list))
        } else {
            None
        };
        Ok(Self {
            tsn,
            status,
            ieee_addr: u64::from_le_bytes(ieee),
            nwk_addr,
            extended,
        })
    }
}

/// Build a ZDO `Power_Desc_req` (`0x0003`) payload.
pub fn build_power_desc_req(tsn: u8, nwk_addr_of_interest: u16) -> [u8; 3] {
    let addr = nwk_addr_of_interest.to_le_bytes();
    [tsn, addr[0], addr[1]]
}

/// Parse a ZDO `Power_Desc_req` (`0x0003`) payload -> `(tsn, nwk_addr_of_interest)`.
pub fn parse_power_desc_req(bytes: &[u8]) -> Result<(u8, u16), ApsZclError> {
    if bytes.len() < 3 {
        return Err(ApsZclError::TooShort);
    }
    Ok((bytes[0], u16::from_le_bytes([bytes[1], bytes[2]])))
}

/// ZDO `Power_Desc_rsp` (`0x8003`) payload (6 bytes, Zigbee PRO §2.4.4.1.4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PowerDescRsp {
    pub tsn: u8,
    pub status: u8,
    pub nwk_addr_of_interest: u16,
    pub power_descriptor: u16,
}

impl PowerDescRsp {
    pub const fn coordinator(tsn: u8) -> Self {
        Self {
            tsn,
            status: ZDO_STATUS_SUCCESS,
            nwk_addr_of_interest: 0x0000,
            power_descriptor: COORDINATOR_POWER_DESC,
        }
    }

    pub fn encode(&self) -> [u8; 6] {
        let addr = self.nwk_addr_of_interest.to_le_bytes();
        let pd = self.power_descriptor.to_le_bytes();
        [self.tsn, self.status, addr[0], addr[1], pd[0], pd[1]]
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, ApsZclError> {
        if bytes.len() < 4 {
            return Err(ApsZclError::TooShort);
        }
        let tsn = bytes[0];
        let status = bytes[1];
        let nwk_addr_of_interest = u16::from_le_bytes([bytes[2], bytes[3]]);
        if status != ZDO_STATUS_SUCCESS && bytes.len() < 6 {
            return Ok(Self {
                tsn,
                status,
                nwk_addr_of_interest,
                power_descriptor: 0,
            });
        }
        if bytes.len() < 6 {
            return Err(ApsZclError::TooShort);
        }
        Ok(Self {
            tsn,
            status,
            nwk_addr_of_interest,
            power_descriptor: u16::from_le_bytes([bytes[4], bytes[5]]),
        })
    }
}

/// Zigbee PRO Simple Descriptor (Zigbee PRO §2.3.2.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimpleDescriptor {
    pub endpoint: u8,
    pub profile_id: u16,
    pub device_id: u16,
    pub device_version: u8,
    pub in_clusters: Vec<u16>,
    pub out_clusters: Vec<u16>,
}

impl SimpleDescriptor {
    /// Pre-encoded wire bytes of [`Self::coordinator_ep1`] (22 bytes, zero heap allocation).
    pub const COORDINATOR_EP1_BYTES: [u8; 22] = [
        0x01, // endpoint = 1
        0x04, 0x01, // profile_id = PROFILE_HA (0x0104)
        0x50, 0x00, // device_id = 0x0050 (Home Gateway)
        0x01, // device_version = 0x01
        0x04, // in_clusters.len() = 4
        0x00, 0x00, // Basic (0x0000)
        0x03, 0x00, // Identify (0x0003)
        0x0A, 0x00, // Time (0x000A)
        0x19, 0x00, // OTA Upgrade (0x0019)
        0x03, // out_clusters.len() = 3
        0x04, 0x00, // Groups (0x0004)
        0x06, 0x00, // OnOff (0x0006)
        0x08, 0x00, // LevelControl (0x0008)
    ];

    /// Default coordinator endpoint 1 Simple Descriptor (HA profile `0x0104`, Home Gateway `0x0050`).
    pub fn coordinator_ep1() -> Self {
        Self {
            endpoint: 1,
            profile_id: PROFILE_HA,
            device_id: 0x0050,
            device_version: 0x01,
            in_clusters: vec![0x0000, 0x0003, 0x000A, 0x0019],
            out_clusters: vec![CLUSTER_GROUPS, CLUSTER_ON_OFF, CLUSTER_LEVEL_CONTROL],
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let in_cnt = self.in_clusters.len().min(u8::MAX as usize);
        let out_cnt = self.out_clusters.len().min(u8::MAX as usize);
        let mut out = Vec::with_capacity(8 + (in_cnt + out_cnt) * 2);
        out.push(self.endpoint);
        out.extend_from_slice(&self.profile_id.to_le_bytes());
        out.extend_from_slice(&self.device_id.to_le_bytes());
        out.push(self.device_version & 0x0F);
        out.push(in_cnt as u8);
        for &c in self.in_clusters.iter().take(in_cnt) {
            out.extend_from_slice(&c.to_le_bytes());
        }
        out.push(out_cnt as u8);
        for &c in self.out_clusters.iter().take(out_cnt) {
            out.extend_from_slice(&c.to_le_bytes());
        }
        out
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, ApsZclError> {
        if bytes.len() < 8 {
            return Err(ApsZclError::TooShort);
        }
        let endpoint = bytes[0];
        let profile_id = u16::from_le_bytes([bytes[1], bytes[2]]);
        let device_id = u16::from_le_bytes([bytes[3], bytes[4]]);
        let device_version = bytes[5];
        let in_cnt = bytes[6] as usize;
        let mut pos = 7;
        if bytes.len() < pos + in_cnt * 2 + 1 {
            return Err(ApsZclError::TooShort);
        }
        let mut in_clusters = Vec::with_capacity(in_cnt);
        for _ in 0..in_cnt {
            in_clusters.push(u16::from_le_bytes([bytes[pos], bytes[pos + 1]]));
            pos += 2;
        }
        let out_cnt = bytes[pos] as usize;
        pos += 1;
        if bytes.len() < pos + out_cnt * 2 {
            return Err(ApsZclError::TooShort);
        }
        let mut out_clusters = Vec::with_capacity(out_cnt);
        for _ in 0..out_cnt {
            out_clusters.push(u16::from_le_bytes([bytes[pos], bytes[pos + 1]]));
            pos += 2;
        }
        Ok(Self {
            endpoint,
            profile_id,
            device_id,
            device_version,
            in_clusters,
            out_clusters,
        })
    }
}

/// ZDO `Simple_Desc_rsp` (`0x8004`) payload (Zigbee PRO §2.4.4.1.5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SimpleDescRsp {
    pub tsn: u8,
    pub status: u8,
    pub nwk_addr_of_interest: u16,
    pub descriptor: Option<SimpleDescriptor>,
}

impl SimpleDescRsp {
    /// Zero-allocation encoder for `Simple_Desc_rsp` (`0x8004`) from pre-encoded descriptor bytes
    /// (e.g. [`SimpleDescriptor::COORDINATOR_EP1_BYTES`], or `&[]` when `status != ZDO_STATUS_SUCCESS`).
    pub fn encode_into(
        tsn: u8,
        status: u8,
        nwk_addr_of_interest: u16,
        descriptor_bytes: &[u8],
        buf: &mut [u8],
    ) -> Result<usize, ApsZclError> {
        if descriptor_bytes.len() > u8::MAX as usize {
            return Err(ApsZclError::BufferTooSmall);
        }
        let desc_len = descriptor_bytes.len();
        let total = 5 + desc_len;
        if buf.len() < total {
            return Err(ApsZclError::BufferTooSmall);
        }
        buf[0] = tsn;
        buf[1] = status;
        buf[2..4].copy_from_slice(&nwk_addr_of_interest.to_le_bytes());
        buf[4] = desc_len as u8;
        buf[5..total].copy_from_slice(&descriptor_bytes[..desc_len]);
        Ok(total)
    }

    /// Zero-allocation encoder for `Simple_Desc_rsp` (`0x8004`) directly from borrowed descriptor
    /// fields and cluster slices without cloning cluster lists or allocating a temporary `Vec<u8>`.
    #[allow(clippy::too_many_arguments)]
    pub fn encode_descriptor_into(
        tsn: u8,
        status: u8,
        nwk_addr_of_interest: u16,
        endpoint: u8,
        profile_id: u16,
        device_id: u16,
        device_version: u8,
        in_clusters: &[u16],
        out_clusters: &[u16],
        buf: &mut [u8],
    ) -> Result<usize, ApsZclError> {
        let in_cnt = in_clusters.len().min(u8::MAX as usize);
        let out_cnt = out_clusters.len().min(u8::MAX as usize);
        let desc_len = 8 + (in_cnt + out_cnt) * 2;
        if desc_len > u8::MAX as usize {
            return Err(ApsZclError::BufferTooSmall);
        }
        let total = 5 + desc_len;
        if buf.len() < total {
            return Err(ApsZclError::BufferTooSmall);
        }
        buf[0] = tsn;
        buf[1] = status;
        buf[2..4].copy_from_slice(&nwk_addr_of_interest.to_le_bytes());
        buf[4] = desc_len as u8;
        buf[5] = endpoint;
        buf[6..8].copy_from_slice(&profile_id.to_le_bytes());
        buf[8..10].copy_from_slice(&device_id.to_le_bytes());
        buf[10] = device_version & 0x0F;
        buf[11] = in_cnt as u8;
        let mut pos = 12;
        for &c in &in_clusters[..in_cnt] {
            buf[pos..pos + 2].copy_from_slice(&c.to_le_bytes());
            pos += 2;
        }
        buf[pos] = out_cnt as u8;
        pos += 1;
        for &c in &out_clusters[..out_cnt] {
            buf[pos..pos + 2].copy_from_slice(&c.to_le_bytes());
            pos += 2;
        }
        Ok(pos)
    }

    pub fn encode(&self) -> Vec<u8> {
        let desc_bytes = self
            .descriptor
            .as_ref()
            .map(SimpleDescriptor::encode)
            .unwrap_or_default();
        let desc_len = desc_bytes.len().min(u8::MAX as usize);
        let mut out = Vec::with_capacity(5 + desc_len);
        out.push(self.tsn);
        out.push(self.status);
        out.extend_from_slice(&self.nwk_addr_of_interest.to_le_bytes());
        out.push(desc_len as u8);
        out.extend_from_slice(&desc_bytes[..desc_len]);
        out
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, ApsZclError> {
        if bytes.len() < 5 {
            return Err(ApsZclError::TooShort);
        }
        let tsn = bytes[0];
        let status = bytes[1];
        let nwk_addr_of_interest = u16::from_le_bytes([bytes[2], bytes[3]]);
        let desc_len = bytes[4] as usize;
        if bytes.len() < 5 + desc_len {
            return Err(ApsZclError::TooShort);
        }
        let descriptor = if desc_len > 0 {
            Some(SimpleDescriptor::parse(&bytes[5..5 + desc_len])?)
        } else {
            None
        };
        Ok(Self {
            tsn,
            status,
            nwk_addr_of_interest,
            descriptor,
        })
    }
}

/// Build a ZDO `Mgmt_Lqi_req` (`0x0031`) payload.
pub fn build_mgmt_lqi_req(tsn: u8, start_index: u8) -> [u8; 2] {
    [tsn, start_index]
}

/// Parse a ZDO `Mgmt_Lqi_req` (`0x0031`) payload -> `(tsn, start_index)`.
pub fn parse_mgmt_lqi_req(bytes: &[u8]) -> Result<(u8, u8), ApsZclError> {
    if bytes.len() < 2 {
        return Err(ApsZclError::TooShort);
    }
    Ok((bytes[0], bytes[1]))
}

/// Single 22-byte Neighbor Table entry inside ZDO `Mgmt_Lqi_rsp` (`0x8031`, PRO Table 2-128).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MgmtLqiNeighborEntry {
    pub extended_pan_id: u64,
    pub extended_addr: u64,
    pub network_addr: u16,
    /// Bits 0..2 = device_type, bits 2..4 = rx_on_when_idle, bits 4..7 = relationship.
    pub flags1: u8,
    /// Bits 0..2 = permit_joining.
    pub flags2: u8,
    pub depth: u8,
    pub lqi: u8,
}

impl MgmtLqiNeighborEntry {
    pub fn encode(&self) -> [u8; 22] {
        let mut out = [0u8; 22];
        out[0..8].copy_from_slice(&self.extended_pan_id.to_le_bytes());
        out[8..16].copy_from_slice(&self.extended_addr.to_le_bytes());
        out[16..18].copy_from_slice(&self.network_addr.to_le_bytes());
        out[18] = self.flags1;
        out[19] = self.flags2;
        out[20] = self.depth;
        out[21] = self.lqi;
        out
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, ApsZclError> {
        if bytes.len() < 22 {
            return Err(ApsZclError::TooShort);
        }
        let mut epan = [0u8; 8];
        epan.copy_from_slice(&bytes[0..8]);
        let mut ext = [0u8; 8];
        ext.copy_from_slice(&bytes[8..16]);
        Ok(Self {
            extended_pan_id: u64::from_le_bytes(epan),
            extended_addr: u64::from_le_bytes(ext),
            network_addr: u16::from_le_bytes([bytes[16], bytes[17]]),
            flags1: bytes[18],
            flags2: bytes[19],
            depth: bytes[20],
            lqi: bytes[21],
        })
    }
}

/// ZDO `Mgmt_Lqi_rsp` (`0x8031`) payload (Zigbee PRO §2.4.4.3.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MgmtLqiRsp {
    pub tsn: u8,
    pub status: u8,
    pub neighbor_table_entries: u8,
    pub start_index: u8,
    pub entries: Vec<MgmtLqiNeighborEntry>,
}

impl MgmtLqiRsp {
    /// Zero-allocation encoder for `Mgmt_Lqi_rsp` (`0x8031`) from a slice of entries into `buf`,
    /// returning bytes written.
    pub fn encode_entries_into(
        tsn: u8,
        status: u8,
        neighbor_table_entries: u8,
        start_index: u8,
        entries: &[MgmtLqiNeighborEntry],
        buf: &mut [u8],
    ) -> Result<usize, ApsZclError> {
        let count = entries.len().min(u8::MAX as usize);
        let total = 5 + count * 22;
        if buf.len() < total {
            return Err(ApsZclError::BufferTooSmall);
        }
        buf[0] = tsn;
        buf[1] = status;
        buf[2] = neighbor_table_entries;
        buf[3] = start_index;
        buf[4] = count as u8;
        let mut pos = 5;
        for entry in entries.iter().take(count) {
            buf[pos..pos + 22].copy_from_slice(&entry.encode());
            pos += 22;
        }
        Ok(pos)
    }

    pub fn encode(&self) -> Vec<u8> {
        let count = self.entries.len().min(u8::MAX as usize);
        let mut out = Vec::with_capacity(5 + count * 22);
        out.push(self.tsn);
        out.push(self.status);
        out.push(self.neighbor_table_entries);
        out.push(self.start_index);
        out.push(count as u8);
        for entry in self.entries.iter().take(count) {
            out.extend_from_slice(&entry.encode());
        }
        out
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, ApsZclError> {
        if bytes.len() < 2 {
            return Err(ApsZclError::TooShort);
        }
        let tsn = bytes[0];
        let status = bytes[1];
        if status != ZDO_STATUS_SUCCESS && bytes.len() < 5 {
            return Ok(Self {
                tsn,
                status,
                neighbor_table_entries: 0,
                start_index: 0,
                entries: Vec::new(),
            });
        }
        if bytes.len() < 5 {
            return Err(ApsZclError::TooShort);
        }
        let neighbor_table_entries = bytes[2];
        let start_index = bytes[3];
        let count = bytes[4] as usize;
        if bytes.len() < 5 + count * 22 {
            return Err(ApsZclError::TooShort);
        }
        let mut entries = Vec::with_capacity(count);
        for i in 0..count {
            let base = 5 + i * 22;
            entries.push(MgmtLqiNeighborEntry::parse(&bytes[base..base + 22])?);
        }
        Ok(Self {
            tsn,
            status,
            neighbor_table_entries,
            start_index,
            entries,
        })
    }
}

/// Build a ZDO `Mgmt_Rtg_req` (`0x0032`) payload.
pub fn build_mgmt_rtg_req(tsn: u8, start_index: u8) -> [u8; 2] {
    [tsn, start_index]
}

/// Parse a ZDO `Mgmt_Rtg_req` (`0x0032`) payload -> `(tsn, start_index)`.
pub fn parse_mgmt_rtg_req(bytes: &[u8]) -> Result<(u8, u8), ApsZclError> {
    if bytes.len() < 2 {
        return Err(ApsZclError::TooShort);
    }
    Ok((bytes[0], bytes[1]))
}

/// Single 5-byte Routing Table entry inside ZDO `Mgmt_Rtg_rsp` (`0x8032`, PRO Table 2-129).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MgmtRtgEntry {
    pub destination_addr: u16,
    /// Bits 0..3 = status (`0` = ACTIVE), bit 3 = memory_constrained, bit 4 = many_to_one,
    /// bit 5 = route_record_required.
    pub status_and_flags: u8,
    pub next_hop_addr: u16,
}

impl MgmtRtgEntry {
    pub fn encode(&self) -> [u8; 5] {
        let dst = self.destination_addr.to_le_bytes();
        let nh = self.next_hop_addr.to_le_bytes();
        [dst[0], dst[1], self.status_and_flags, nh[0], nh[1]]
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, ApsZclError> {
        if bytes.len() < 5 {
            return Err(ApsZclError::TooShort);
        }
        Ok(Self {
            destination_addr: u16::from_le_bytes([bytes[0], bytes[1]]),
            status_and_flags: bytes[2],
            next_hop_addr: u16::from_le_bytes([bytes[3], bytes[4]]),
        })
    }
}

/// ZDO `Mgmt_Rtg_rsp` (`0x8032`) payload (Zigbee PRO §2.4.4.3.3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MgmtRtgRsp {
    pub tsn: u8,
    pub status: u8,
    pub routing_table_entries: u8,
    pub start_index: u8,
    pub entries: Vec<MgmtRtgEntry>,
}

impl MgmtRtgRsp {
    /// Zero-allocation encoder for `Mgmt_Rtg_rsp` (`0x8032`) from a slice of entries into `buf`,
    /// returning bytes written.
    pub fn encode_entries_into(
        tsn: u8,
        status: u8,
        routing_table_entries: u8,
        start_index: u8,
        entries: &[MgmtRtgEntry],
        buf: &mut [u8],
    ) -> Result<usize, ApsZclError> {
        let count = entries.len().min(u8::MAX as usize);
        let total = 5 + count * 5;
        if buf.len() < total {
            return Err(ApsZclError::BufferTooSmall);
        }
        buf[0] = tsn;
        buf[1] = status;
        buf[2] = routing_table_entries;
        buf[3] = start_index;
        buf[4] = count as u8;
        let mut pos = 5;
        for entry in entries.iter().take(count) {
            buf[pos..pos + 5].copy_from_slice(&entry.encode());
            pos += 5;
        }
        Ok(pos)
    }

    pub fn encode(&self) -> Vec<u8> {
        let count = self.entries.len().min(u8::MAX as usize);
        let mut out = Vec::with_capacity(5 + count * 5);
        out.push(self.tsn);
        out.push(self.status);
        out.push(self.routing_table_entries);
        out.push(self.start_index);
        out.push(count as u8);
        for entry in self.entries.iter().take(count) {
            out.extend_from_slice(&entry.encode());
        }
        out
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, ApsZclError> {
        if bytes.len() < 2 {
            return Err(ApsZclError::TooShort);
        }
        let tsn = bytes[0];
        let status = bytes[1];
        if status != ZDO_STATUS_SUCCESS && bytes.len() < 5 {
            return Ok(Self {
                tsn,
                status,
                routing_table_entries: 0,
                start_index: 0,
                entries: Vec::new(),
            });
        }
        if bytes.len() < 5 {
            return Err(ApsZclError::TooShort);
        }
        let routing_table_entries = bytes[2];
        let start_index = bytes[3];
        let count = bytes[4] as usize;
        if bytes.len() < 5 + count * 5 {
            return Err(ApsZclError::TooShort);
        }
        let mut entries = Vec::with_capacity(count);
        for i in 0..count {
            let base = 5 + i * 5;
            entries.push(MgmtRtgEntry::parse(&bytes[base..base + 5])?);
        }
        Ok(Self {
            tsn,
            status,
            routing_table_entries,
            start_index,
            entries,
        })
    }
}

/// Zero-allocation header parser for ZDO `Parent_annce` (`0x001F`, Zigbee PRO §2.4.3.1.13).
/// Returns `(tsn, number_of_children, child_ieee_bytes)`.
pub fn parse_parent_annce_header(bytes: &[u8]) -> Result<(u8, u8, &[u8]), ApsZclError> {
    if bytes.len() < 2 {
        return Err(ApsZclError::TooShort);
    }
    let tsn = bytes[0];
    let count = bytes[1];
    let needed = usize::from(count) * 8;
    let (child_bytes, _) = bytes[2..]
        .split_at_checked(needed)
        .ok_or(ApsZclError::TooShort)?;
    Ok((tsn, count, child_bytes))
}

/// ZDO `Parent_annce` (`0x001F`) payload (Zigbee PRO §2.4.3.1.13).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParentAnnce {
    pub tsn: u8,
    pub children: Vec<u64>,
}

impl ParentAnnce {
    pub fn encode_slice_into(
        tsn: u8,
        children: &[u64],
        buf: &mut [u8],
    ) -> Result<usize, ApsZclError> {
        let count = children.len().min(u8::MAX as usize);
        let total = 2 + count * 8;
        if buf.len() < total {
            return Err(ApsZclError::BufferTooSmall);
        }
        buf[0] = tsn;
        buf[1] = count as u8;
        let mut pos = 2;
        for &ieee in &children[..count] {
            buf[pos..pos + 8].copy_from_slice(&ieee.to_le_bytes());
            pos += 8;
        }
        Ok(total)
    }

    pub fn encode(&self) -> Vec<u8> {
        let count = self.children.len().min(u8::MAX as usize);
        let mut out = Vec::with_capacity(2 + count * 8);
        out.push(self.tsn);
        out.push(count as u8);
        for &ieee in &self.children[..count] {
            out.extend_from_slice(&ieee.to_le_bytes());
        }
        out
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, ApsZclError> {
        let (tsn, count, child_bytes) = parse_parent_annce_header(bytes)?;
        let mut children = Vec::with_capacity(usize::from(count));
        for chunk in child_bytes.as_chunks::<8>().0 {
            children.push(u64::from_le_bytes(*chunk));
        }
        Ok(Self { tsn, children })
    }
}

/// ZDO `Parent_annce_rsp` (`0x801F`) payload (Zigbee PRO §2.4.4.1.10).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParentAnnceRsp {
    pub tsn: u8,
    pub status: u8,
    pub children: Vec<u64>,
}

impl ParentAnnceRsp {
    pub fn encode_slice_into(
        tsn: u8,
        status: u8,
        children: &[u64],
        buf: &mut [u8],
    ) -> Result<usize, ApsZclError> {
        let count = children.len().min(u8::MAX as usize);
        let total = 3 + count * 8;
        if buf.len() < total {
            return Err(ApsZclError::BufferTooSmall);
        }
        buf[0] = tsn;
        buf[1] = status;
        buf[2] = count as u8;
        let mut pos = 3;
        for &ieee in &children[..count] {
            buf[pos..pos + 8].copy_from_slice(&ieee.to_le_bytes());
            pos += 8;
        }
        Ok(total)
    }

    pub fn encode(&self) -> Vec<u8> {
        let count = self.children.len().min(u8::MAX as usize);
        let mut out = Vec::with_capacity(3 + count * 8);
        out.push(self.tsn);
        out.push(self.status);
        out.push(count as u8);
        for &ieee in &self.children[..count] {
            out.extend_from_slice(&ieee.to_le_bytes());
        }
        out
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, ApsZclError> {
        if bytes.len() < 2 {
            return Err(ApsZclError::TooShort);
        }
        let tsn = bytes[0];
        let status = bytes[1];
        if status != ZDO_STATUS_SUCCESS && bytes.len() < 3 {
            return Ok(Self {
                tsn,
                status,
                children: Vec::new(),
            });
        }
        if bytes.len() < 3 {
            return Err(ApsZclError::TooShort);
        }
        let count = usize::from(bytes[2]);
        let (child_bytes, _) = bytes[3..]
            .split_at_checked(count * 8)
            .ok_or(ApsZclError::TooShort)?;
        let mut children = Vec::with_capacity(count);
        for chunk in child_bytes.as_chunks::<8>().0 {
            children.push(u64::from_le_bytes(*chunk));
        }
        Ok(Self {
            tsn,
            status,
            children,
        })
    }
}

/// ZCL Frame Type (bits 0..2 of ZCL Frame Control).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ZclFrameType {
    Global = 0,
    ClusterSpecific = 1,
}

/// ZCL Direction (bit 3 of ZCL Frame Control).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ZclDirection {
    ClientToServer = 0,
    ServerToClient = 1,
}

/// Zigbee Cluster Library (ZCL) Frame Header.
///
/// Constructors set `disable_default_response: true` by default to eliminate unnecessary
/// Default Response frames and cut Zigbee airtime by ~40%.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZclHeader {
    pub frame_type: ZclFrameType,
    pub manufacturer_code: Option<u16>,
    pub direction: ZclDirection,
    pub disable_default_response: bool,
    pub tsn: u8,
    pub cmd_id: u8,
}

impl ZclHeader {
    /// Create a Cluster-Specific Client-to-Server ZCL header with `disable_default_response = true`.
    pub const fn cluster_cmd(tsn: u8, cmd_id: u8) -> Self {
        Self {
            frame_type: ZclFrameType::ClusterSpecific,
            manufacturer_code: None,
            direction: ZclDirection::ClientToServer,
            disable_default_response: true,
            tsn,
            cmd_id,
        }
    }

    /// Create a Global Client-to-Server ZCL header with `disable_default_response = true`.
    pub const fn global_cmd(tsn: u8, cmd_id: u8) -> Self {
        Self {
            frame_type: ZclFrameType::Global,
            manufacturer_code: None,
            direction: ZclDirection::ClientToServer,
            disable_default_response: true,
            tsn,
            cmd_id,
        }
    }

    /// Encode the 1-byte ZCL Frame Control field.
    pub const fn frame_control_byte(&self) -> u8 {
        (self.frame_type as u8)
            | ((self.manufacturer_code.is_some() as u8) << 2)
            | ((self.direction as u8) << 3)
            | ((self.disable_default_response as u8) << 4)
    }

    /// Return the exact encoded byte length of this ZCL header (`3` standard, `5` manufacturer-specific).
    pub const fn encoded_len(&self) -> usize {
        if self.manufacturer_code.is_some() {
            5
        } else {
            3
        }
    }

    /// Fallibly encode the ZCL header into `buf`, returning bytes written (`3` or `5`)
    /// or [`ApsZclError::BufferTooSmall`] if `buf.len() < self.encoded_len()`.
    pub fn try_encode_into(&self, buf: &mut [u8]) -> Result<usize, ApsZclError> {
        let needed = self.encoded_len();
        if buf.len() < needed {
            return Err(ApsZclError::BufferTooSmall);
        }
        buf[0] = self.frame_control_byte();
        let mut pos = 1;
        if let Some(mfr) = self.manufacturer_code {
            buf[pos..pos + 2].copy_from_slice(&mfr.to_le_bytes());
            pos += 2;
        }
        buf[pos] = self.tsn;
        buf[pos + 1] = self.cmd_id;
        Ok(pos + 2)
    }

    /// Encode the ZCL header into a 5-byte stack buffer, returning bytes written (`3` or `5`).
    pub fn encode_into(&self, buf: &mut [u8; 5]) -> usize {
        let Ok(n) = self.try_encode_into(buf) else {
            panic!("ZclHeader::encode_into: 5-byte buffer always sufficient");
        };
        n
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut buf = [0u8; 5];
        let len = self.encode_into(&mut buf);
        buf[..len].to_vec()
    }

    pub fn parse(bytes: &[u8]) -> Result<(Self, usize), ApsZclError> {
        if bytes.len() < 3 {
            return Err(ApsZclError::TooShort);
        }
        let (&fc, mut cur) = bytes.split_first().ok_or(ApsZclError::TooShort)?;
        let frame_type = match fc & 0x03 {
            0 => ZclFrameType::Global,
            1 => ZclFrameType::ClusterSpecific,
            other => return Err(ApsZclError::InvalidFrameType(other)),
        };
        let mfr_specific = (fc & (1 << 2)) != 0;
        let direction = if (fc & (1 << 3)) != 0 {
            ZclDirection::ServerToClient
        } else {
            ZclDirection::ClientToServer
        };
        let disable_default_response = (fc & (1 << 4)) != 0;

        let manufacturer_code = if mfr_specific {
            let (raw, rest) = cur.split_first_chunk::<2>().ok_or(ApsZclError::TooShort)?;
            cur = rest;
            Some(u16::from_le_bytes(*raw))
        } else {
            None
        };

        let (&[tsn, cmd_id], rest) = cur.split_first_chunk::<2>().ok_or(ApsZclError::TooShort)?;
        let consumed = bytes.len() - rest.len();

        Ok((
            Self {
                frame_type,
                manufacturer_code,
                direction,
                disable_default_response,
                tsn,
                cmd_id,
            },
            consumed,
        ))
    }
}

/// ZCL On/Off (`0x0006`) cluster commands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum OnOffCmd {
    Off = 0x00,
    On = 0x01,
    Toggle = 0x02,
}

impl OnOffCmd {
    pub const fn from_u8(v: u8) -> Result<Self, ApsZclError> {
        match v {
            0x00 => Ok(Self::Off),
            0x01 => Ok(Self::On),
            0x02 => Ok(Self::Toggle),
            other => Err(ApsZclError::InvalidCommand(other)),
        }
    }
}

/// Build a ZCL `OnOff` (`0x0006`) command frame (`disable_default_response = true`).
pub fn build_zcl_on_off(tsn: u8, cmd: OnOffCmd) -> Vec<u8> {
    let mut hdr = [0u8; 5];
    let len = ZclHeader::cluster_cmd(tsn, cmd as u8).encode_into(&mut hdr);
    hdr[..len].to_vec()
}

/// Parse a ZCL `OnOff` (`0x0006`) command frame.
pub fn parse_zcl_on_off(bytes: &[u8]) -> Result<(ZclHeader, OnOffCmd), ApsZclError> {
    let (hdr, _) = ZclHeader::parse(bytes)?;
    if hdr.frame_type != ZclFrameType::ClusterSpecific {
        return Err(ApsZclError::InvalidFrameControl);
    }
    let cmd = OnOffCmd::from_u8(hdr.cmd_id)?;
    Ok((hdr, cmd))
}

/// ZCL `LevelControl` (`0x0008`) `MoveToLevelWithOnOff` (`0x04`) command payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MoveToLevelWithOnOff {
    pub level: u8,
    /// Transition time in tenths of a second (deciseconds).
    pub transition_time_ds: u16,
}

/// Build a ZCL `LevelControl::MoveToLevelWithOnOff` (`0x04`) frame (`disable_default_response = true`).
pub fn build_zcl_move_to_level_with_on_off(tsn: u8, level: u8, transition_time_ds: u16) -> Vec<u8> {
    let mut hdr = [0u8; 5];
    let hdr_len = ZclHeader::cluster_cmd(tsn, 0x04).encode_into(&mut hdr);
    let mut out = Vec::with_capacity(hdr_len + 3);
    out.extend_from_slice(&hdr[..hdr_len]);
    out.push(level);
    out.extend_from_slice(&transition_time_ds.to_le_bytes());
    out
}

/// Parse a ZCL `LevelControl::MoveToLevelWithOnOff` (`0x04`) frame.
pub fn parse_zcl_move_to_level_with_on_off(
    bytes: &[u8],
) -> Result<(ZclHeader, MoveToLevelWithOnOff), ApsZclError> {
    let (hdr, pos) = ZclHeader::parse(bytes)?;
    if hdr.frame_type != ZclFrameType::ClusterSpecific {
        return Err(ApsZclError::InvalidFrameControl);
    }
    if hdr.cmd_id != 0x04 {
        return Err(ApsZclError::InvalidCommand(hdr.cmd_id));
    }
    if bytes.len() < pos + 3 {
        return Err(ApsZclError::TooShort);
    }
    Ok((
        hdr,
        MoveToLevelWithOnOff {
            level: bytes[pos],
            transition_time_ds: u16::from_le_bytes([bytes[pos + 1], bytes[pos + 2]]),
        },
    ))
}

/// ZCL `Groups` (`0x0004`) `AddGroup` (`0x00`) command payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddGroupCmd {
    pub group_id: u16,
    pub group_name: String,
}

/// Build a ZCL `Groups::AddGroup` (`0x00`) frame (`disable_default_response = true`).
pub fn build_zcl_add_group(tsn: u8, group_id: u16, group_name: &str) -> Vec<u8> {
    let name_bytes = group_name.as_bytes();
    let name_len = name_bytes.len().min(16);
    let mut hdr = [0u8; 5];
    let hdr_len = ZclHeader::cluster_cmd(tsn, 0x00).encode_into(&mut hdr);
    let mut out = Vec::with_capacity(hdr_len + 3 + name_len);
    out.extend_from_slice(&hdr[..hdr_len]);
    out.extend_from_slice(&group_id.to_le_bytes());
    out.push(name_len as u8);
    out.extend_from_slice(&name_bytes[..name_len]);
    out
}

/// Parse a ZCL `Groups::AddGroup` (`0x00`) frame.
pub fn parse_zcl_add_group(bytes: &[u8]) -> Result<(ZclHeader, AddGroupCmd), ApsZclError> {
    let (hdr, pos) = ZclHeader::parse(bytes)?;
    if hdr.frame_type != ZclFrameType::ClusterSpecific {
        return Err(ApsZclError::InvalidFrameControl);
    }
    if hdr.cmd_id != 0x00 {
        return Err(ApsZclError::InvalidCommand(hdr.cmd_id));
    }
    if bytes.len() < pos + 3 {
        return Err(ApsZclError::TooShort);
    }
    let group_id = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]);
    let name_len = bytes[pos + 2] as usize;
    if bytes.len() < pos + 3 + name_len {
        return Err(ApsZclError::TooShort);
    }
    let group_name = String::from_utf8_lossy(&bytes[pos + 3..pos + 3 + name_len]).into_owned();
    Ok((
        hdr,
        AddGroupCmd {
            group_id,
            group_name,
        },
    ))
}

/// Single attribute reporting record for ZCL `ConfigureReporting` (`0x06`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReportingConfig {
    pub attr_id: u16,
    pub data_type: u8,
    pub min_interval: u16,
    /// Set to [`REPORTING_DISABLED_INTERVAL`] (`0xFFFF`) to silence periodic reports.
    pub max_interval: u16,
    /// Raw little-endian reportable change bytes (only for analog types; empty for discrete types).
    pub reportable_change: Vec<u8>,
}

impl ReportingConfig {
    /// Helper to disable reporting for a chatty attribute (`max_interval = 0xFFFF`).
    pub fn disable(attr_id: u16, data_type: u8) -> Self {
        let reportable_change = if zcl_type_is_analog(data_type) {
            let width = zcl_type_width(data_type).unwrap_or(0);
            vec![0u8; width]
        } else {
            Vec::new()
        };
        Self {
            attr_id,
            data_type,
            min_interval: 0,
            max_interval: REPORTING_DISABLED_INTERVAL,
            reportable_change,
        }
    }
}

/// Build a ZCL Global `ReadAttributes` (`0x00`) frame (`disable_default_response = true`).
pub fn build_zcl_read_attributes(tsn: u8, attr_ids: &[u16]) -> Vec<u8> {
    let mut hdr = [0u8; 5];
    let hdr_len = ZclHeader::global_cmd(tsn, ZCL_CMD_READ_ATTRIBUTES).encode_into(&mut hdr);
    let mut out = Vec::with_capacity(hdr_len + attr_ids.len() * 2);
    out.extend_from_slice(&hdr[..hdr_len]);
    for &attr_id in attr_ids {
        out.extend_from_slice(&attr_id.to_le_bytes());
    }
    out
}

/// Parse a ZCL Global `ReadAttributes` (`0x00`) frame into `(ZclHeader, Vec<u16>)`.
pub fn parse_zcl_read_attributes(bytes: &[u8]) -> Result<(ZclHeader, Vec<u16>), ApsZclError> {
    let (hdr, mut pos) = ZclHeader::parse(bytes)?;
    if hdr.frame_type != ZclFrameType::Global {
        return Err(ApsZclError::InvalidFrameControl);
    }
    if hdr.cmd_id != ZCL_CMD_READ_ATTRIBUTES {
        return Err(ApsZclError::InvalidCommand(hdr.cmd_id));
    }
    if !(bytes.len() - pos).is_multiple_of(2) {
        return Err(ApsZclError::TooShort);
    }
    let mut attr_ids = Vec::with_capacity((bytes.len() - pos) / 2);
    while pos < bytes.len() {
        attr_ids.push(u16::from_le_bytes([bytes[pos], bytes[pos + 1]]));
        pos += 2;
    }
    Ok((hdr, attr_ids))
}

/// Build a ZCL Global `ConfigureReporting` (`0x06`) frame (`disable_default_response = true`).
pub fn build_zcl_configure_reporting(tsn: u8, configs: &[ReportingConfig]) -> Vec<u8> {
    let mut hdr = [0u8; 5];
    let hdr_len = ZclHeader::global_cmd(tsn, ZCL_CMD_CONFIGURE_REPORTING).encode_into(&mut hdr);
    let payload_len: usize = configs.iter().map(|c| 8 + c.reportable_change.len()).sum();
    let mut out = Vec::with_capacity(hdr_len + payload_len);
    out.extend_from_slice(&hdr[..hdr_len]);
    for cfg in configs {
        out.push(0x00); // direction = 0 (reported attribute)
        out.extend_from_slice(&cfg.attr_id.to_le_bytes());
        out.push(cfg.data_type);
        out.extend_from_slice(&cfg.min_interval.to_le_bytes());
        out.extend_from_slice(&cfg.max_interval.to_le_bytes());
        out.extend_from_slice(&cfg.reportable_change);
    }
    out
}

/// Returns the fixed byte width of common ZCL data types, if fixed-width.
pub const fn zcl_type_width(data_type: u8) -> Option<usize> {
    match data_type {
        ZCL_TYPE_DATA8 | ZCL_TYPE_BOOL | ZCL_TYPE_BITMAP8 | ZCL_TYPE_UINT8 | ZCL_TYPE_INT8
        | ZCL_TYPE_ENUM8 => Some(1),
        ZCL_TYPE_DATA16 | ZCL_TYPE_BITMAP16 | ZCL_TYPE_UINT16 | ZCL_TYPE_INT16
        | ZCL_TYPE_ENUM16 => Some(2),
        ZCL_TYPE_UINT24 | ZCL_TYPE_INT24 => Some(3),
        ZCL_TYPE_DATA32
        | ZCL_TYPE_BITMAP32
        | ZCL_TYPE_UINT32
        | ZCL_TYPE_INT32
        | ZCL_TYPE_SINGLE_FLOAT => Some(4),
        ZCL_TYPE_UINT40 => Some(5),
        ZCL_TYPE_UINT48 => Some(6),
        ZCL_TYPE_UINT56 => Some(7),
        ZCL_TYPE_UINT64 | ZCL_TYPE_INT64 | ZCL_TYPE_IEEE_ADDR => Some(8),
        _ => None,
    }
}

/// Returns `true` if a ZCL data type is analog (carries a reportable change field in `ConfigureReporting`).
pub const fn zcl_type_is_analog(data_type: u8) -> bool {
    matches!(
        data_type,
        ZCL_TYPE_UINT8
            | ZCL_TYPE_UINT16
            | ZCL_TYPE_UINT24
            | ZCL_TYPE_UINT32
            | ZCL_TYPE_UINT40
            | ZCL_TYPE_UINT48
            | ZCL_TYPE_UINT56
            | ZCL_TYPE_UINT64
            | ZCL_TYPE_INT8
            | ZCL_TYPE_INT16
            | ZCL_TYPE_INT24
            | ZCL_TYPE_INT32
            | ZCL_TYPE_INT64
            | ZCL_TYPE_SINGLE_FLOAT
    )
}

/// Parse a ZCL Global `ConfigureReporting` (`0x06`) frame.
pub fn parse_zcl_configure_reporting(
    bytes: &[u8],
) -> Result<(ZclHeader, Vec<ReportingConfig>), ApsZclError> {
    let (hdr, mut pos) = ZclHeader::parse(bytes)?;
    if hdr.frame_type != ZclFrameType::Global {
        return Err(ApsZclError::InvalidFrameControl);
    }
    if hdr.cmd_id != ZCL_CMD_CONFIGURE_REPORTING {
        return Err(ApsZclError::InvalidCommand(hdr.cmd_id));
    }
    let mut configs = Vec::new();
    while pos < bytes.len() {
        let dir = bytes[pos];
        if dir != 0x00 {
            return Err(ApsZclError::InvalidFrameControl);
        }
        if bytes.len() < pos + 8 {
            return Err(ApsZclError::TooShort);
        }
        let attr_id = u16::from_le_bytes([bytes[pos + 1], bytes[pos + 2]]);
        let data_type = bytes[pos + 3];
        let min_interval = u16::from_le_bytes([bytes[pos + 4], bytes[pos + 5]]);
        let max_interval = u16::from_le_bytes([bytes[pos + 6], bytes[pos + 7]]);
        pos += 8;

        let reportable_change = if zcl_type_is_analog(data_type) {
            let w = zcl_type_width(data_type).ok_or(ApsZclError::UnsupportedDataType(data_type))?;
            if bytes.len() < pos + w {
                return Err(ApsZclError::TooShort);
            }
            let rc = bytes[pos..pos + w].to_vec();
            pos += w;
            rc
        } else if zcl_type_width(data_type).is_some()
            || matches!(data_type, ZCL_TYPE_OCTET_STRING | ZCL_TYPE_CHAR_STRING)
        {
            Vec::new()
        } else {
            return Err(ApsZclError::UnsupportedDataType(data_type));
        };

        configs.push(ReportingConfig {
            attr_id,
            data_type,
            min_interval,
            max_interval,
            reportable_change,
        });
    }
    Ok((hdr, configs))
}

/// Decoded ZCL Attribute Value from `ReportAttributes` (`0x0A`).
#[derive(Clone, Debug)]
pub enum ZclValue {
    Data8(u8),
    Data16(u16),
    Data32(u32),
    Bool(bool),
    Bitmap8(u8),
    Bitmap16(u16),
    Bitmap32(u32),
    Uint8(u8),
    Uint16(u16),
    Uint24(u32),
    Uint32(u32),
    Uint40(u64),
    Uint48(u64),
    Uint56(u64),
    Uint64(u64),
    Int8(i8),
    Int16(i16),
    Int24(i32),
    Int32(i32),
    Int64(i64),
    Enum8(u8),
    Enum16(u16),
    SingleFloat(f32),
    OctetString(Vec<u8>),
    CharString(Vec<u8>),
    IeeeAddr(u64),
}

impl PartialEq for ZclValue {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Data8(a), Self::Data8(b)) => a == b,
            (Self::Data16(a), Self::Data16(b)) => a == b,
            (Self::Data32(a), Self::Data32(b)) => a == b,
            (Self::Bool(a), Self::Bool(b)) => a == b,
            (Self::Bitmap8(a), Self::Bitmap8(b)) => a == b,
            (Self::Bitmap16(a), Self::Bitmap16(b)) => a == b,
            (Self::Bitmap32(a), Self::Bitmap32(b)) => a == b,
            (Self::Uint8(a), Self::Uint8(b)) => a == b,
            (Self::Uint16(a), Self::Uint16(b)) => a == b,
            (Self::Uint24(a), Self::Uint24(b)) => a == b,
            (Self::Uint32(a), Self::Uint32(b)) => a == b,
            (Self::Uint40(a), Self::Uint40(b)) => a == b,
            (Self::Uint48(a), Self::Uint48(b)) => a == b,
            (Self::Uint56(a), Self::Uint56(b)) => a == b,
            (Self::Uint64(a), Self::Uint64(b)) => a == b,
            (Self::Int8(a), Self::Int8(b)) => a == b,
            (Self::Int16(a), Self::Int16(b)) => a == b,
            (Self::Int24(a), Self::Int24(b)) => a == b,
            (Self::Int32(a), Self::Int32(b)) => a == b,
            (Self::Int64(a), Self::Int64(b)) => a == b,
            (Self::Enum8(a), Self::Enum8(b)) => a == b,
            (Self::Enum16(a), Self::Enum16(b)) => a == b,
            (Self::SingleFloat(a), Self::SingleFloat(b)) => a.to_bits() == b.to_bits(),
            (Self::OctetString(a), Self::OctetString(b)) => a == b,
            (Self::CharString(a), Self::CharString(b)) => a == b,
            (Self::IeeeAddr(a), Self::IeeeAddr(b)) => a == b,
            _ => false,
        }
    }
}

impl Eq for ZclValue {}

impl ZclValue {
    pub const fn data_type(&self) -> u8 {
        match self {
            Self::Data8(_) => ZCL_TYPE_DATA8,
            Self::Data16(_) => ZCL_TYPE_DATA16,
            Self::Data32(_) => ZCL_TYPE_DATA32,
            Self::Bool(_) => ZCL_TYPE_BOOL,
            Self::Bitmap8(_) => ZCL_TYPE_BITMAP8,
            Self::Bitmap16(_) => ZCL_TYPE_BITMAP16,
            Self::Bitmap32(_) => ZCL_TYPE_BITMAP32,
            Self::Uint8(_) => ZCL_TYPE_UINT8,
            Self::Uint16(_) => ZCL_TYPE_UINT16,
            Self::Uint24(_) => ZCL_TYPE_UINT24,
            Self::Uint32(_) => ZCL_TYPE_UINT32,
            Self::Uint40(_) => ZCL_TYPE_UINT40,
            Self::Uint48(_) => ZCL_TYPE_UINT48,
            Self::Uint56(_) => ZCL_TYPE_UINT56,
            Self::Uint64(_) => ZCL_TYPE_UINT64,
            Self::Int8(_) => ZCL_TYPE_INT8,
            Self::Int16(_) => ZCL_TYPE_INT16,
            Self::Int24(_) => ZCL_TYPE_INT24,
            Self::Int32(_) => ZCL_TYPE_INT32,
            Self::Int64(_) => ZCL_TYPE_INT64,
            Self::Enum8(_) => ZCL_TYPE_ENUM8,
            Self::Enum16(_) => ZCL_TYPE_ENUM16,
            Self::SingleFloat(_) => ZCL_TYPE_SINGLE_FLOAT,
            Self::OctetString(_) => ZCL_TYPE_OCTET_STRING,
            Self::CharString(_) => ZCL_TYPE_CHAR_STRING,
            Self::IeeeAddr(_) => ZCL_TYPE_IEEE_ADDR,
        }
    }

    pub fn encoded_len(&self) -> usize {
        match self {
            Self::OctetString(v) | Self::CharString(v) => 1 + v.len().min(254),
            _ => zcl_type_width(self.data_type()).unwrap_or(0),
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Self::Data8(v) | Self::Bitmap8(v) | Self::Uint8(v) | Self::Enum8(v) => out.push(*v),
            Self::Data16(v) | Self::Bitmap16(v) | Self::Uint16(v) | Self::Enum16(v) => {
                out.extend_from_slice(&v.to_le_bytes());
            }
            Self::Data32(v) | Self::Bitmap32(v) | Self::Uint32(v) => {
                out.extend_from_slice(&v.to_le_bytes());
            }
            Self::Bool(b) => out.push(u8::from(*b)),
            Self::Uint24(v) => out.extend_from_slice(&v.to_le_bytes()[..3]),
            Self::Uint40(v) => out.extend_from_slice(&v.to_le_bytes()[..5]),
            Self::Uint48(v) => out.extend_from_slice(&v.to_le_bytes()[..6]),
            Self::Uint56(v) => out.extend_from_slice(&v.to_le_bytes()[..7]),
            Self::Uint64(v) | Self::IeeeAddr(v) => out.extend_from_slice(&v.to_le_bytes()),
            Self::Int8(v) => out.push(*v as u8),
            Self::Int16(v) => out.extend_from_slice(&v.to_le_bytes()),
            Self::Int24(v) => out.extend_from_slice(&v.to_le_bytes()[..3]),
            Self::Int32(v) => out.extend_from_slice(&v.to_le_bytes()),
            Self::Int64(v) => out.extend_from_slice(&v.to_le_bytes()),
            Self::SingleFloat(v) => out.extend_from_slice(&v.to_le_bytes()),
            Self::OctetString(v) | Self::CharString(v) => {
                let len = v.len().min(254);
                out.push(len as u8);
                out.extend_from_slice(&v[..len]);
            }
        }
    }
}

/// Single attribute record in a ZCL `ReportAttributes` (`0x0A`) frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttributeReport {
    pub attr_id: u16,
    pub value: ZclValue,
}

/// Build a ZCL `ReportAttributes` (`0x0A`) frame (Server-to-Client, `disable_default_response = true`).
pub fn build_zcl_report_attributes(tsn: u8, reports: &[AttributeReport]) -> Vec<u8> {
    let hdr = ZclHeader {
        frame_type: ZclFrameType::Global,
        manufacturer_code: None,
        direction: ZclDirection::ServerToClient,
        disable_default_response: true,
        tsn,
        cmd_id: ZCL_CMD_REPORT_ATTRIBUTES,
    };
    let mut hdr_buf = [0u8; 5];
    let hdr_len = hdr.encode_into(&mut hdr_buf);
    let payload_len: usize = reports.iter().map(|r| 3 + r.value.encoded_len()).sum();
    let mut out = Vec::with_capacity(hdr_len + payload_len);
    out.extend_from_slice(&hdr_buf[..hdr_len]);
    for r in reports {
        out.extend_from_slice(&r.attr_id.to_le_bytes());
        out.push(r.value.data_type());
        r.value.encode(&mut out);
    }
    out
}

/// Single attribute status record in a ZCL `ReadAttributesResponse` (`0x01`) frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReadAttributeStatusRecord {
    pub attr_id: u16,
    pub status: u8,
    /// Present when `status == ZCL_STATUS_SUCCESS` (`0x00`).
    pub value: Option<ZclValue>,
}

/// Build a ZCL `ReadAttributesResponse` (`0x01`) frame (Server-to-Client, `disable_default_response = true`).
pub fn build_zcl_read_attributes_response(
    tsn: u8,
    records: &[ReadAttributeStatusRecord],
) -> Vec<u8> {
    let hdr = ZclHeader {
        frame_type: ZclFrameType::Global,
        manufacturer_code: None,
        direction: ZclDirection::ServerToClient,
        disable_default_response: true,
        tsn,
        cmd_id: ZCL_CMD_READ_ATTRIBUTES_RESPONSE,
    };
    let mut hdr_buf = [0u8; 5];
    let hdr_len = hdr.encode_into(&mut hdr_buf);
    let payload_len: usize = records
        .iter()
        .map(|r| {
            3 + if r.status == ZCL_STATUS_SUCCESS {
                r.value.as_ref().map_or(0, |v| 1 + v.encoded_len())
            } else {
                0
            }
        })
        .sum();
    let mut out = Vec::with_capacity(hdr_len + payload_len);
    out.extend_from_slice(&hdr_buf[..hdr_len]);
    for r in records {
        out.extend_from_slice(&r.attr_id.to_le_bytes());
        out.push(r.status);
        if r.status == ZCL_STATUS_SUCCESS {
            if let Some(ref val) = r.value {
                out.push(val.data_type());
                val.encode(&mut out);
            }
        }
    }
    out
}

/// Parse a ZCL `ReadAttributesResponse` (`0x01`) frame into `(ZclHeader, Vec<ReadAttributeStatusRecord>)`.
pub fn parse_zcl_read_attributes_response(
    bytes: &[u8],
) -> Result<(ZclHeader, Vec<ReadAttributeStatusRecord>), ApsZclError> {
    let (hdr, mut pos) = ZclHeader::parse(bytes)?;
    if hdr.frame_type != ZclFrameType::Global {
        return Err(ApsZclError::InvalidFrameControl);
    }
    if hdr.cmd_id != ZCL_CMD_READ_ATTRIBUTES_RESPONSE {
        return Err(ApsZclError::InvalidCommand(hdr.cmd_id));
    }
    let mut records = Vec::new();
    while pos < bytes.len() {
        if bytes.len() < pos + 3 {
            return Err(ApsZclError::TooShort);
        }
        let attr_id = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]);
        let status = bytes[pos + 2];
        pos += 3;
        let value = if status == ZCL_STATUS_SUCCESS {
            if bytes.len() < pos + 1 {
                return Err(ApsZclError::TooShort);
            }
            let data_type = bytes[pos];
            pos += 1;
            Some(parse_zcl_value(data_type, bytes, &mut pos)?)
        } else {
            None
        };
        records.push(ReadAttributeStatusRecord {
            attr_id,
            status,
            value,
        });
    }
    Ok((hdr, records))
}

fn parse_zcl_value(data_type: u8, bytes: &[u8], pos: &mut usize) -> Result<ZclValue, ApsZclError> {
    let value = match data_type {
        ZCL_TYPE_DATA8 | ZCL_TYPE_BITMAP8 | ZCL_TYPE_UINT8 | ZCL_TYPE_ENUM8 => {
            if bytes.len() < *pos + 1 {
                return Err(ApsZclError::TooShort);
            }
            let v = bytes[*pos];
            *pos += 1;
            match data_type {
                ZCL_TYPE_DATA8 => ZclValue::Data8(v),
                ZCL_TYPE_BITMAP8 => ZclValue::Bitmap8(v),
                ZCL_TYPE_ENUM8 => ZclValue::Enum8(v),
                _ => ZclValue::Uint8(v),
            }
        }
        ZCL_TYPE_DATA16 | ZCL_TYPE_BITMAP16 | ZCL_TYPE_UINT16 | ZCL_TYPE_ENUM16 => {
            if bytes.len() < *pos + 2 {
                return Err(ApsZclError::TooShort);
            }
            let v = u16::from_le_bytes([bytes[*pos], bytes[*pos + 1]]);
            *pos += 2;
            match data_type {
                ZCL_TYPE_DATA16 => ZclValue::Data16(v),
                ZCL_TYPE_BITMAP16 => ZclValue::Bitmap16(v),
                ZCL_TYPE_ENUM16 => ZclValue::Enum16(v),
                _ => ZclValue::Uint16(v),
            }
        }
        ZCL_TYPE_DATA32 | ZCL_TYPE_BITMAP32 | ZCL_TYPE_UINT32 => {
            if bytes.len() < *pos + 4 {
                return Err(ApsZclError::TooShort);
            }
            let v = u32::from_le_bytes([
                bytes[*pos],
                bytes[*pos + 1],
                bytes[*pos + 2],
                bytes[*pos + 3],
            ]);
            *pos += 4;
            match data_type {
                ZCL_TYPE_DATA32 => ZclValue::Data32(v),
                ZCL_TYPE_BITMAP32 => ZclValue::Bitmap32(v),
                _ => ZclValue::Uint32(v),
            }
        }
        ZCL_TYPE_BOOL => {
            if bytes.len() < *pos + 1 {
                return Err(ApsZclError::TooShort);
            }
            let v = bytes[*pos] != 0;
            *pos += 1;
            ZclValue::Bool(v)
        }
        ZCL_TYPE_UINT24 => {
            if bytes.len() < *pos + 3 {
                return Err(ApsZclError::TooShort);
            }
            let v = u32::from_le_bytes([bytes[*pos], bytes[*pos + 1], bytes[*pos + 2], 0]);
            *pos += 3;
            ZclValue::Uint24(v)
        }
        ZCL_TYPE_UINT40 => {
            if bytes.len() < *pos + 5 {
                return Err(ApsZclError::TooShort);
            }
            let mut raw = [0u8; 8];
            raw[..5].copy_from_slice(&bytes[*pos..*pos + 5]);
            *pos += 5;
            ZclValue::Uint40(u64::from_le_bytes(raw))
        }
        ZCL_TYPE_UINT48 => {
            if bytes.len() < *pos + 6 {
                return Err(ApsZclError::TooShort);
            }
            let mut raw = [0u8; 8];
            raw[..6].copy_from_slice(&bytes[*pos..*pos + 6]);
            *pos += 6;
            ZclValue::Uint48(u64::from_le_bytes(raw))
        }
        ZCL_TYPE_UINT56 => {
            if bytes.len() < *pos + 7 {
                return Err(ApsZclError::TooShort);
            }
            let mut raw = [0u8; 8];
            raw[..7].copy_from_slice(&bytes[*pos..*pos + 7]);
            *pos += 7;
            ZclValue::Uint56(u64::from_le_bytes(raw))
        }
        ZCL_TYPE_UINT64 | ZCL_TYPE_IEEE_ADDR => {
            if bytes.len() < *pos + 8 {
                return Err(ApsZclError::TooShort);
            }
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&bytes[*pos..*pos + 8]);
            *pos += 8;
            let v = u64::from_le_bytes(raw);
            if data_type == ZCL_TYPE_IEEE_ADDR {
                ZclValue::IeeeAddr(v)
            } else {
                ZclValue::Uint64(v)
            }
        }
        ZCL_TYPE_INT8 => {
            if bytes.len() < *pos + 1 {
                return Err(ApsZclError::TooShort);
            }
            let v = bytes[*pos] as i8;
            *pos += 1;
            ZclValue::Int8(v)
        }
        ZCL_TYPE_INT16 => {
            if bytes.len() < *pos + 2 {
                return Err(ApsZclError::TooShort);
            }
            let v = i16::from_le_bytes([bytes[*pos], bytes[*pos + 1]]);
            *pos += 2;
            ZclValue::Int16(v)
        }
        ZCL_TYPE_INT24 => {
            if bytes.len() < *pos + 3 {
                return Err(ApsZclError::TooShort);
            }
            let sign = if (bytes[*pos + 2] & 0x80) != 0 {
                0xFF
            } else {
                0x00
            };
            let v = i32::from_le_bytes([bytes[*pos], bytes[*pos + 1], bytes[*pos + 2], sign]);
            *pos += 3;
            ZclValue::Int24(v)
        }
        ZCL_TYPE_INT32 => {
            if bytes.len() < *pos + 4 {
                return Err(ApsZclError::TooShort);
            }
            let v = i32::from_le_bytes([
                bytes[*pos],
                bytes[*pos + 1],
                bytes[*pos + 2],
                bytes[*pos + 3],
            ]);
            *pos += 4;
            ZclValue::Int32(v)
        }
        ZCL_TYPE_INT64 => {
            if bytes.len() < *pos + 8 {
                return Err(ApsZclError::TooShort);
            }
            let mut raw = [0u8; 8];
            raw.copy_from_slice(&bytes[*pos..*pos + 8]);
            *pos += 8;
            ZclValue::Int64(i64::from_le_bytes(raw))
        }
        ZCL_TYPE_SINGLE_FLOAT => {
            if bytes.len() < *pos + 4 {
                return Err(ApsZclError::TooShort);
            }
            let v = f32::from_le_bytes([
                bytes[*pos],
                bytes[*pos + 1],
                bytes[*pos + 2],
                bytes[*pos + 3],
            ]);
            *pos += 4;
            ZclValue::SingleFloat(v)
        }
        ZCL_TYPE_OCTET_STRING | ZCL_TYPE_CHAR_STRING => {
            if bytes.len() < *pos + 1 {
                return Err(ApsZclError::TooShort);
            }
            let len_byte = bytes[*pos];
            *pos += 1;
            let data = if len_byte == 0xFF {
                Vec::new()
            } else {
                let len = len_byte as usize;
                if bytes.len() < *pos + len {
                    return Err(ApsZclError::TooShort);
                }
                let slice = bytes[*pos..*pos + len].to_vec();
                *pos += len;
                slice
            };
            if data_type == ZCL_TYPE_OCTET_STRING {
                ZclValue::OctetString(data)
            } else {
                ZclValue::CharString(data)
            }
        }
        other => return Err(ApsZclError::UnsupportedDataType(other)),
    };
    Ok(value)
}

/// Parse a ZCL `ReportAttributes` (`0x0A`) frame into `(ZclHeader, Vec<AttributeReport>)`.
pub fn parse_zcl_report_attributes(
    bytes: &[u8],
) -> Result<(ZclHeader, Vec<AttributeReport>), ApsZclError> {
    let (hdr, mut pos) = ZclHeader::parse(bytes)?;
    if hdr.frame_type != ZclFrameType::Global {
        return Err(ApsZclError::InvalidFrameControl);
    }
    if hdr.cmd_id != ZCL_CMD_REPORT_ATTRIBUTES {
        return Err(ApsZclError::InvalidCommand(hdr.cmd_id));
    }
    let mut reports = Vec::new();
    while pos < bytes.len() {
        if bytes.len() < pos + 3 {
            return Err(ApsZclError::TooShort);
        }
        let attr_id = u16::from_le_bytes([bytes[pos], bytes[pos + 1]]);
        let data_type = bytes[pos + 2];
        pos += 3;
        let value = parse_zcl_value(data_type, bytes, &mut pos)?;
        reports.push(AttributeReport { attr_id, value });
    }
    Ok((hdr, reports))
}

#[inline]
fn skip_zcl_value(data_type: u8, cur: &[u8]) -> Option<&[u8]> {
    skip_zcl_value_depth(data_type, cur, 0)
}

/// Skip a ZCL attribute value of `data_type` per ZCL r8 Table 2-10, bounding nested
/// container recursion (`Array`/`Set`/`Bag`/`Struct`) to `MAX_DEPTH = 4`.
fn skip_zcl_value_depth(data_type: u8, cur: &[u8], depth: u8) -> Option<&[u8]> {
    const MAX_DEPTH: u8 = 4;
    if depth > MAX_DEPTH {
        return None;
    }
    match data_type {
        // NoData / Unknown (0 bytes)
        0x00 | 0xFF => Some(cur),
        // General Data (data8..data64: 1..=8 bytes)
        0x08..=0x0F => cur.get(usize::from(data_type - 0x08) + 1..),
        // Boolean (0x10), Enum8 (0x30) (1 byte)
        0x10 | 0x30 => cur.get(1..),
        // Bitmap (map8..map64: 1..=8 bytes)
        0x18..=0x1F => cur.get(usize::from(data_type - 0x18) + 1..),
        // Unsigned integer (uint8..uint64: 1..=8 bytes)
        0x20..=0x27 => cur.get(usize::from(data_type - 0x20) + 1..),
        // Signed integer (int8..int64: 1..=8 bytes)
        0x28..=0x2F => cur.get(usize::from(data_type - 0x28) + 1..),
        // Enum16 (0x31), Semi-float (0x38), ClusterId (0xE8), AttrId (0xE9) (2 bytes)
        0x31 | 0x38 | 0xE8 | 0xE9 => cur.get(2..),
        // Single-float (0x39), ToD (0xE0), Date (0xE1), UTCTime (0xE2), BACnet OID (0xEA) (4 bytes)
        0x39 | 0xE0..=0xE2 | 0xEA => cur.get(4..),
        // Double-float (0x3A), IEEE address (0xF0) (8 bytes)
        0x3A | 0xF0 => cur.get(8..),
        // 128-bit security key (0xF1) (16 bytes)
        0xF1 => cur.get(16..),
        // OctetString (0x41) / CharString (0x42): 1-byte length (0xFF => invalid/0 bytes)
        0x41 | 0x42 => {
            let (&len_byte, rest) = cur.split_first()?;
            if len_byte == 0xFF {
                Some(rest)
            } else {
                rest.get(usize::from(len_byte)..)
            }
        }
        // LongOctetString (0x43) / LongCharString (0x44): 2-byte LE length (0xFFFF => invalid/0 bytes)
        0x43 | 0x44 => {
            let (&[lo, hi], rest) = cur.split_first_chunk::<2>()?;
            let len = u16::from_le_bytes([lo, hi]);
            if len == 0xFFFF {
                Some(rest)
            } else {
                rest.get(usize::from(len)..)
            }
        }
        // Array (0x48) / Set (0x50) / Bag (0x51): 1-byte elem_type + 2-byte LE count (0xFFFF => 0 elems)
        0x48 | 0x50 | 0x51 => {
            let (&[elem_type, cnt_lo, cnt_hi], mut rest) = cur.split_first_chunk::<3>()?;
            let count = u16::from_le_bytes([cnt_lo, cnt_hi]);
            if count == 0xFFFF {
                return Some(rest);
            }
            if matches!(elem_type, 0x00 | 0xFF) {
                return if depth < MAX_DEPTH { Some(rest) } else { None };
            }
            for _ in 0..count {
                rest = skip_zcl_value_depth(elem_type, rest, depth + 1)?;
            }
            Some(rest)
        }
        // Struct (0x4C): 2-byte LE count (0xFFFF => 0 elems), each element is elem_type + value
        0x4C => {
            let (&[cnt_lo, cnt_hi], mut rest) = cur.split_first_chunk::<2>()?;
            let count = u16::from_le_bytes([cnt_lo, cnt_hi]);
            if count == 0xFFFF {
                return Some(rest);
            }
            for _ in 0..count {
                let (&elem_type, after_type) = rest.split_first()?;
                rest = skip_zcl_value_depth(elem_type, after_type, depth + 1)?;
            }
            Some(rest)
        }
        _ => None,
    }
}

/// Zero-allocation scanner for ZCL `ReportAttributes` (`0x0A`) frames that invokes
/// `on_bool` for every `OnOff` (`attr_id = 0x0000`, `data_type = ZCL_TYPE_BOOL`) record.
pub fn scan_zcl_report_on_off(bytes: &[u8], mut on_bool: impl FnMut(bool)) {
    let Ok((hdr, hdr_len)) = ZclHeader::parse(bytes) else {
        return;
    };
    if hdr.frame_type != ZclFrameType::Global
        || hdr.manufacturer_code.is_some()
        || hdr.cmd_id != ZCL_CMD_REPORT_ATTRIBUTES
    {
        return;
    }
    let mut cur = &bytes[hdr_len..];
    while !cur.is_empty() {
        let Some((&[id_lo, id_hi, data_type], rest)) = cur.split_first_chunk::<3>() else {
            break;
        };
        let attr_id = u16::from_le_bytes([id_lo, id_hi]);
        if attr_id == ZCL_ATTR_ON_OFF && data_type == ZCL_TYPE_BOOL {
            let Some((&val, next)) = rest.split_first() else {
                break;
            };
            match val {
                0x00 => on_bool(false),
                0x01 => on_bool(true),
                _ => {}
            }
            cur = next;
        } else {
            let Some(next) = skip_zcl_value(data_type, rest) else {
                break;
            };
            cur = next;
        }
    }
}

/// Zero-allocation scanner for ZCL `ReadAttributesResponse` (`0x01`) frames that invokes
/// `on_bool` for every successful `OnOff` (`attr_id = 0x0000`, `status = 0x00`,
/// `data_type = ZCL_TYPE_BOOL`) record.
pub fn scan_zcl_read_attr_rsp_on_off(bytes: &[u8], mut on_bool: impl FnMut(bool)) {
    let Ok((hdr, hdr_len)) = ZclHeader::parse(bytes) else {
        return;
    };
    if hdr.frame_type != ZclFrameType::Global
        || hdr.manufacturer_code.is_some()
        || hdr.cmd_id != ZCL_CMD_READ_ATTRIBUTES_RESPONSE
    {
        return;
    }
    let mut cur = &bytes[hdr_len..];
    while !cur.is_empty() {
        let Some((&[id_lo, id_hi, status], rest)) = cur.split_first_chunk::<3>() else {
            break;
        };
        if status != ZCL_STATUS_SUCCESS {
            cur = rest;
            continue;
        }
        let Some((&data_type, after_type)) = rest.split_first() else {
            break;
        };
        let attr_id = u16::from_le_bytes([id_lo, id_hi]);
        if attr_id == ZCL_ATTR_ON_OFF && data_type == ZCL_TYPE_BOOL {
            let Some((&val, next)) = after_type.split_first() else {
                break;
            };
            match val {
                0x00 => on_bool(false),
                0x01 => on_bool(true),
                _ => {}
            }
            cur = next;
        } else {
            let Some(next) = skip_zcl_value(data_type, after_type) else {
                break;
            };
            cur = next;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::nwk::{is_green_power_nwk_fcf, is_interpan_nwk_fcf, NWK_INTERPAN_FCF};

    #[test]
    fn interpan_aps_unicast_broadcast_groupcast_roundtrip() {
        // 1. Unicast Inter-PAN (Touchlink Scan Response): fc = 0x03, len = 5, no aps_counter
        let uni = ApsHeader::interpan(
            ApsDeliveryMode::Unicast,
            None,
            CLUSTER_TOUCHLINK,
            PROFILE_ZLL,
        );
        assert_eq!(uni.encoded_len(), 5);
        assert_eq!(uni.frame_control_byte(), 0x03);
        let mut buf = [0u8; 9];
        let n = uni.try_encode_into(&mut buf).unwrap();
        assert_eq!(n, 5);
        assert_eq!(&buf[..n], &[0x03, 0x00, 0x10, 0x5E, 0xC0]);
        let (parsed, consumed) = ApsHeader::parse(&buf[..n]).unwrap();
        assert_eq!(consumed, 5);
        assert_eq!(parsed, uni);

        // 2. Broadcast Inter-PAN (Touchlink Scan Request): fc = 0x0B, len = 5, payload immediately follows
        let bcast = ApsHeader::interpan(
            ApsDeliveryMode::Broadcast,
            None,
            CLUSTER_TOUCHLINK,
            PROFILE_ZLL,
        );
        assert_eq!(bcast.encoded_len(), 5);
        assert_eq!(bcast.frame_control_byte(), 0x0B);
        let mut frame = [0u8; 8];
        let n = bcast.try_encode_into(&mut frame).unwrap();
        frame[n..n + 3].copy_from_slice(&[0x11, 0x01, 0x00]); // trailing ZCL bytes
        let (parsed, consumed) = ApsHeader::parse(&frame).unwrap();
        assert_eq!(consumed, 5);
        assert_eq!(parsed, bcast);
        assert_eq!(&frame[consumed..], &[0x11, 0x01, 0x00]);

        // 3. Groupcast Inter-PAN: fc = 0x0F, len = 7, group_id LE before cluster_id/profile_id
        let grp = ApsHeader::interpan(
            ApsDeliveryMode::Group,
            Some(0x1234),
            CLUSTER_TOUCHLINK,
            PROFILE_ZLL,
        );
        assert_eq!(grp.encoded_len(), 7);
        assert_eq!(grp.frame_control_byte(), 0x0F);
        let enc = grp.encode();
        assert_eq!(enc.as_slice(), &[0x0F, 0x34, 0x12, 0x00, 0x10, 0x5E, 0xC0]);
        let (parsed, consumed) = ApsHeader::parse(&enc).unwrap();
        assert_eq!(consumed, 7);
        assert_eq!(parsed, grp);

        // 4. Truncated Inter-PAN headers rejected
        assert_eq!(
            ApsHeader::parse(&[0x03, 0x00, 0x10, 0x5E]),
            Err(ApsZclError::TooShort)
        );
        assert_eq!(
            ApsHeader::parse(&[0x0F, 0x34, 0x12, 0x00, 0x10, 0x5E]),
            Err(ApsZclError::TooShort)
        );
    }

    #[test]
    fn nwk_interpan_and_green_power_fcf_helpers() {
        assert_eq!(NWK_INTERPAN_FCF, [0x0B, 0x00]);
        assert!(is_interpan_nwk_fcf(&NWK_INTERPAN_FCF));
        assert!(!is_interpan_nwk_fcf(&[0x0B]));
        assert!(!is_interpan_nwk_fcf(&[0x1B, 0x00]));
        assert!(!is_interpan_nwk_fcf(&[0x0C, 0x00]));
        assert!(!is_interpan_nwk_fcf(&[0x0F, 0x00]));
        assert!(is_green_power_nwk_fcf(&[0x0C]));
        assert!(is_green_power_nwk_fcf(&[0x8C, 0x10]));
        assert!(is_green_power_nwk_fcf(&[0x0D, 0xE3, 0x0F]));
        assert!(is_green_power_nwk_fcf(&[0x8D, 0x00]));
        assert!(!is_green_power_nwk_fcf(&[0x0E]));
        assert!(!is_green_power_nwk_fcf(&[0x0F]));
        assert!(!is_green_power_nwk_fcf(&[0x8F, 0x10]));
        assert!(!is_green_power_nwk_fcf(&[0x1C]));
        assert!(!is_green_power_nwk_fcf(&[]));
        assert!(!is_green_power_nwk_fcf(&NWK_INTERPAN_FCF));
    }
}
