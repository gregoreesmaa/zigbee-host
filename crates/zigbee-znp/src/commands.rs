//! Clean-room typed codecs and builders for Z-Stack 3.x.0 MT / ZNP commands.
//!
//! All multi-byte integers on the wire are little-endian.

use alloc::vec;
use alloc::vec::Vec;

use crate::frame::{FrameError, MtFrame, MtSubsys, MAX_PAYLOAD_LEN};

/// Command payload decode error.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodecError {
    /// Payload ended before all expected fields were read.
    Truncated,
    /// A length-prefixed field exceeded the remaining payload bytes.
    InvalidLength,
    /// A field contained an out-of-range enum/flag value.
    InvalidValue,
}

// ---------------------------------------------------------------------------
// Common ZNP status codes
// ---------------------------------------------------------------------------

/// Standard ZNP / Z-Stack status codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ZnpStatus {
    Success = 0x00,
    Failure = 0x01,
    InvalidParam = 0x02,
    NvItemUninit = 0x09,
    NvOperFailed = 0x0A,
    NvBadItemLen = 0x0C,
    MemError = 0x10,
    BufferFull = 0x11,
    UnsupportedMode = 0x12,
    ApsNoAck = 0xB7,
    DuplicateEntry = 0xB8,
    NwkNoRoute = 0xCD,
    MacNoAck = 0xE9,
    MacTransactionExpired = 0xF0,
}

impl ZnpStatus {
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// RPC error codes returned on subsystem `0x00` (`MtSubsys::RpcError`).
pub mod rpc_err {
    pub const SUBSYSTEM_NOT_SUPPORTED: u8 = 0x01;
    pub const COMMAND_ID_NOT_SUPPORTED: u8 = 0x02;
    pub const INVALID_PARAMETER: u8 = 0x03;
    pub const INVALID_LENGTH: u8 = 0x04;
}

/// Build an RPC error `SRSP` frame for an unsupported or malformed `SREQ`.
pub fn build_rpc_error(err_code: u8, req_cmd0: u8, req_cmd1: u8) -> MtFrame {
    MtFrame::srsp(MtSubsys::RpcError, 0x00, vec![err_code, req_cmd0, req_cmd1])
}

// ---------------------------------------------------------------------------
// Command ID constants
// ---------------------------------------------------------------------------

/// `SYS` (`0x01`) command IDs.
pub mod sys_cmd {
    pub const RESET_REQ: u8 = 0x00;
    pub const PING: u8 = 0x01;
    pub const VERSION: u8 = 0x02;
    pub const SET_EXTADDR: u8 = 0x03;
    pub const GET_EXTADDR: u8 = 0x04;
    pub const OSAL_NV_ITEM_INIT: u8 = 0x07;
    pub const OSAL_NV_READ: u8 = 0x08;
    pub const OSAL_NV_WRITE: u8 = 0x09;
    pub const STACK_TUNE: u8 = 0x0F;
    pub const OSAL_NV_DELETE: u8 = 0x12;
    pub const OSAL_NV_LENGTH: u8 = 0x13;
    pub const SET_TX_POWER: u8 = 0x14;
    pub const OSAL_NV_READ_EXT: u8 = 0x1C;
    pub const OSAL_NV_WRITE_EXT: u8 = 0x1D;
    pub const NV_CREATE: u8 = 0x30;
    pub const NV_DELETE: u8 = 0x31;
    pub const NV_LENGTH: u8 = 0x32;
    pub const NV_READ: u8 = 0x33;
    pub const NV_WRITE: u8 = 0x34;
    pub const NV_UPDATE: u8 = 0x35;
    pub const RESET_IND: u8 = 0x80;
}

/// `SYS_PING` capability bitmask flags.
pub mod mt_cap {
    pub const SYS: u16 = 0x0001;
    pub const MAC: u16 = 0x0002;
    pub const NWK: u16 = 0x0004;
    pub const AF: u16 = 0x0008;
    pub const ZDO: u16 = 0x0010;
    pub const SAPI: u16 = 0x0020;
    pub const UTIL: u16 = 0x0040;
    pub const DEBUG: u16 = 0x0080;
    pub const APP: u16 = 0x0100;
    pub const GP: u16 = 0x0200;
    pub const APP_CNF: u16 = 0x0400;

    /// Default capability bitmask advertised by this ZNP server.
    pub const DEFAULT: u16 = SYS | AF | ZDO | SAPI | UTIL | GP | APP_CNF;
}

/// `AF` (`0x04`) command IDs.
pub mod af_cmd {
    pub const REGISTER: u8 = 0x00;
    pub const DATA_REQUEST: u8 = 0x01;
    pub const DATA_REQUEST_EXT: u8 = 0x02;
    pub const DATA_REQUEST_SRC_RTG: u8 = 0x03;
    pub const DELETE: u8 = 0x04;
    pub const INTER_PAN_CTL: u8 = 0x10;
    pub const DATA_CONFIRM: u8 = 0x80;
    pub const INCOMING_MSG: u8 = 0x81;
    pub const INCOMING_MSG_EXT: u8 = 0x82;
}

/// `ZDO` (`0x05`) command IDs.
pub mod zdo_cmd {
    pub const NWK_ADDR_REQ: u8 = 0x00;
    pub const IEEE_ADDR_REQ: u8 = 0x01;
    pub const NODE_DESC_REQ: u8 = 0x02;
    pub const POWER_DESC_REQ: u8 = 0x03;
    pub const SIMPLE_DESC_REQ: u8 = 0x04;
    pub const ACTIVE_EP_REQ: u8 = 0x05;
    pub const MATCH_DESC_REQ: u8 = 0x06;
    pub const BIND_REQ: u8 = 0x21;
    pub const UNBIND_REQ: u8 = 0x22;
    pub const MGMT_LQI_REQ: u8 = 0x31;
    pub const MGMT_RTG_REQ: u8 = 0x32;
    pub const MGMT_BIND_REQ: u8 = 0x33;
    pub const MGMT_LEAVE_REQ: u8 = 0x34;
    pub const MGMT_PERMIT_JOIN_REQ: u8 = 0x36;
    pub const MGMT_NWK_UPDATE_REQ: u8 = 0x37;
    pub const MSG_CB_REGISTER: u8 = 0x3E;
    pub const MSG_CB_REMOVE: u8 = 0x3F;
    pub const STARTUP_FROM_APP: u8 = 0x40;
    pub const EXT_ROUTE_DISC: u8 = 0x45;
    pub const EXT_ROUTE_CHECK: u8 = 0x46;
    pub const EXT_FIND_GROUP: u8 = 0x4A;
    pub const EXT_ADD_GROUP: u8 = 0x4B;
    pub const EXT_REMOVE_GROUP: u8 = 0x47;
    pub const EXT_NWK_INFO: u8 = 0x50;
    pub const NWK_ADDR_RSP: u8 = 0x80;
    pub const IEEE_ADDR_RSP: u8 = 0x81;
    pub const NODE_DESC_RSP: u8 = 0x82;
    pub const POWER_DESC_RSP: u8 = 0x83;
    pub const SIMPLE_DESC_RSP: u8 = 0x84;
    pub const ACTIVE_EP_RSP: u8 = 0x85;
    pub const MATCH_DESC_RSP: u8 = 0x86;
    pub const COMPLEX_DESC_RSP: u8 = 0x87;
    pub const USER_DESC_RSP: u8 = 0x88;
    pub const USER_DESC_CONF: u8 = 0x89;
    pub const SERVER_DISC_RSP: u8 = 0x8A;
    pub const END_DEVICE_BIND_RSP: u8 = 0xA0;
    pub const BIND_RSP: u8 = 0xA1;
    pub const UNBIND_RSP: u8 = 0xA2;
    pub const MGMT_NWK_DISC_RSP: u8 = 0xB0;
    pub const MGMT_LQI_RSP: u8 = 0xB1;
    pub const MGMT_RTG_RSP: u8 = 0xB2;
    pub const MGMT_BIND_RSP: u8 = 0xB3;
    pub const MGMT_LEAVE_RSP: u8 = 0xB4;
    pub const MGMT_DIRECT_JOIN_RSP: u8 = 0xB5;
    pub const MGMT_PERMIT_JOIN_RSP: u8 = 0xB6;
    pub const MGMT_NWK_UPDATE_NOTIFY: u8 = 0xB8;
    pub const STATE_CHANGE_IND: u8 = 0xC0;
    pub const END_DEVICE_ANNCE_IND: u8 = 0xC1;
    pub const SRC_RTG_IND: u8 = 0xC4;
    pub const LEAVE_IND: u8 = 0xC9;
    pub const TC_DEV_IND: u8 = 0xCA;
    pub const PERMIT_JOIN_IND: u8 = 0xCB;
    pub const MSG_CB_INCOMING: u8 = 0xFF;
}

/// `SAPI` (`0x06`) command IDs.
pub mod sapi_cmd {
    pub const READ_CONFIGURATION: u8 = 0x04;
    pub const WRITE_CONFIGURATION: u8 = 0x05;
}

/// `UTIL` (`0x07`) command IDs.
pub mod util_cmd {
    pub const GET_DEVICE_INFO: u8 = 0x00;
    pub const GET_NV_INFO: u8 = 0x01;
    pub const LED_CONTROL: u8 = 0x0A;
    pub const ADDRMGR_EXT_ADDR_LOOKUP: u8 = 0x40;
    pub const ASSOC_FIND_DEVICE: u8 = 0x49;
    pub const ASSOC_GET_WITH_ADDRESS: u8 = 0x4A;
}

/// `APP_CNF` (`0x0F`) command IDs.
pub mod app_cnf_cmd {
    pub const BDB_ADD_INSTALLCODE: u8 = 0x04;
    pub const BDB_START_COMMISSIONING: u8 = 0x05;
    pub const BDB_SET_JOIN_USES_INSTALL_CODE_KEY: u8 = 0x06;
    pub const BDB_SET_CHANNEL: u8 = 0x08;
    pub const BDB_SET_TC_REQUIRE_KEY_EXCHANGE: u8 = 0x09;
    pub const BDB_COMMISSIONING_NOTIFICATION: u8 = 0x80;
}

/// `GP` (`0x15`) Green Power command IDs.
pub mod gp_cmd {
    // SREQ
    pub const DATA_REQ: u8 = 0x01;
    pub const SEC_RSP: u8 = 0x02;
    // AREQ
    pub const SEC_REQ: u8 = 0x03;
    pub const DATA_IND: u8 = 0x04;
    pub const DATA_CNF: u8 = 0x05;
}

/// BDB commissioning mode bitmask (`APP_CNF_BDB_START_COMMISSIONING`).
pub mod bdb_mode {
    pub const INITIALIZATION: u8 = 0x00;
    pub const TOUCHLINK: u8 = 0x01;
    pub const NETWORK_STEERING: u8 = 0x02;
    pub const NETWORK_FORMATION: u8 = 0x04;
    pub const FINDING_AND_BINDING: u8 = 0x08;
}

/// BDB commissioning mode enum values in `APP_CNF_BDB_COMMISSIONING_NOTIFICATION` (`SWRA198` §3.13.2.1).
pub mod bdb_notif_mode {
    pub const INITIALIZATION: u8 = 0x00;
    pub const NWK_STEERING: u8 = 0x01;
    pub const FORMATION: u8 = 0x02;
    pub const FINDING_BINDING: u8 = 0x03;
    pub const TOUCHLINK: u8 = 0x04;
    pub const PARENT_LOST: u8 = 0x05;
}

/// ZDO device states reported in `ZDO_STATE_CHANGE_IND` / `UTIL_GET_DEVICE_INFO`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum ZdoDeviceState {
    Hold = 0x00,
    Init = 0x01,
    NwkDisc = 0x02,
    NwkJoining = 0x03,
    NwkRejoin = 0x04,
    EndDeviceUnauth = 0x05,
    EndDevice = 0x06,
    Router = 0x07,
    CoordStarting = 0x08,
    ZbCoord = 0x09,
    NwkOrphan = 0x0A,
}

impl ZdoDeviceState {
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x00 => Some(Self::Hold),
            0x01 => Some(Self::Init),
            0x02 => Some(Self::NwkDisc),
            0x03 => Some(Self::NwkJoining),
            0x04 => Some(Self::NwkRejoin),
            0x05 => Some(Self::EndDeviceUnauth),
            0x06 => Some(Self::EndDevice),
            0x07 => Some(Self::Router),
            0x08 => Some(Self::CoordStarting),
            0x09 => Some(Self::ZbCoord),
            0x0A => Some(Self::NwkOrphan),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Internal little-endian reader helper
// ---------------------------------------------------------------------------

struct Reader<'a> {
    rem: &'a [u8],
}

impl<'a> Reader<'a> {
    #[inline]
    const fn new(buf: &'a [u8]) -> Self {
        Self { rem: buf }
    }

    #[inline]
    const fn remaining(&self) -> usize {
        self.rem.len()
    }

    #[inline]
    fn read_u8(&mut self) -> Result<u8, CodecError> {
        let (&b, rest) = self.rem.split_first().ok_or(CodecError::Truncated)?;
        self.rem = rest;
        Ok(b)
    }

    #[inline]
    fn read_i8(&mut self) -> Result<i8, CodecError> {
        Ok(self.read_u8()? as i8)
    }

    #[inline]
    fn read_u16(&mut self) -> Result<u16, CodecError> {
        Ok(u16::from_le_bytes(self.read_array::<2>()?))
    }

    #[inline]
    fn read_u32(&mut self) -> Result<u32, CodecError> {
        Ok(u32::from_le_bytes(self.read_array::<4>()?))
    }

    #[inline]
    fn read_array<const N: usize>(&mut self) -> Result<[u8; N], CodecError> {
        let (&arr, rest) = self
            .rem
            .split_first_chunk::<N>()
            .ok_or(CodecError::Truncated)?;
        self.rem = rest;
        Ok(arr)
    }

    #[inline]
    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], CodecError> {
        let (head, rest) = self
            .rem
            .split_at_checked(len)
            .ok_or(CodecError::Truncated)?;
        self.rem = rest;
        Ok(head)
    }

    #[inline]
    fn read_rest(&mut self) -> &'a [u8] {
        let slice = self.rem;
        self.rem = &[];
        slice
    }
}

// ---------------------------------------------------------------------------
// SYS commands
// ---------------------------------------------------------------------------

/// `SYS_RESET_REQ` (AREQ `0x41 0x00`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysResetReq {
    /// `0x00` = hard reset, `0x01` = soft/serial reset.
    pub reset_type: u8,
}

impl SysResetReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            reset_type: r.read_u8()?,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        MtFrame::areq(MtSubsys::Sys, sys_cmd::RESET_REQ, vec![self.reset_type])
    }
}

/// `SYS_RESET_IND` (AREQ `0x41 0x80`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysResetInd {
    pub reason: u8,
    pub transportrev: u8,
    pub product: u8,
    pub majorrel: u8,
    pub minorrel: u8,
    pub hwrev: u8,
}

impl SysResetInd {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            reason: r.read_u8()?,
            transportrev: r.read_u8()?,
            product: r.read_u8()?,
            majorrel: r.read_u8()?,
            minorrel: r.read_u8()?,
            hwrev: r.read_u8()?,
        })
    }

    /// Encode payload into a fixed 6-byte stack buffer.
    #[inline]
    pub const fn to_payload(&self) -> [u8; 6] {
        [
            self.reason,
            self.transportrev,
            self.product,
            self.majorrel,
            self.minorrel,
            self.hwrev,
        ]
    }

    pub fn to_frame(&self) -> MtFrame {
        MtFrame::areq(
            MtSubsys::Sys,
            sys_cmd::RESET_IND,
            self.to_payload().to_vec(),
        )
    }
}

/// `SYS_PING` response (`SRSP 0x61 0x01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysPingRsp {
    pub capabilities: u16,
}

impl SysPingRsp {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            capabilities: r.read_u16()?,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        MtFrame::srsp(
            MtSubsys::Sys,
            sys_cmd::PING,
            self.capabilities.to_le_bytes().to_vec(),
        )
    }
}

/// `SYS_VERSION` response (`SRSP 0x61 0x02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysVersionRsp {
    pub transportrev: u8,
    pub product: u8,
    pub majorrel: u8,
    pub minorrel: u8,
    pub maintrel: u8,
    /// Optional 32-bit firmware build revision (e.g. `20261206`).
    pub revision: Option<u32>,
}

impl SysVersionRsp {
    /// Standard Z-Stack 3.x.0 version profile recognized by Z2M and zigpy-znp.
    pub const fn zstack_3x0_default() -> Self {
        Self {
            transportrev: 2,
            product: 1,
            majorrel: 2,
            minorrel: 7,
            maintrel: 1,
            revision: Some(2026_1206),
        }
    }

    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        let transportrev = r.read_u8()?;
        let product = r.read_u8()?;
        let majorrel = r.read_u8()?;
        let minorrel = r.read_u8()?;
        let maintrel = r.read_u8()?;
        let revision = if r.remaining() >= 4 {
            Some(r.read_u32()?)
        } else {
            None
        };
        Ok(Self {
            transportrev,
            product,
            majorrel,
            minorrel,
            maintrel,
            revision,
        })
    }

    /// Encode payload into a 9-byte stack buffer, returning the number of bytes written (5 or 9).
    #[inline]
    pub fn encode_payload_into(&self, out: &mut [u8; 9]) -> usize {
        out[0] = self.transportrev;
        out[1] = self.product;
        out[2] = self.majorrel;
        out[3] = self.minorrel;
        out[4] = self.maintrel;
        if let Some(rev) = self.revision {
            out[5..9].copy_from_slice(&rev.to_le_bytes());
            9
        } else {
            5
        }
    }

    pub fn to_frame(&self) -> MtFrame {
        let mut buf = [0u8; 9];
        let len = self.encode_payload_into(&mut buf);
        MtFrame::srsp(MtSubsys::Sys, sys_cmd::VERSION, buf[..len].to_vec())
    }
}

/// `SYS_SET_EXTADDR` request (`SREQ 0x21 0x03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysSetExtAddrReq {
    pub ext_addr: [u8; 8],
}

impl SysSetExtAddrReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            ext_addr: r.read_array::<8>()?,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        MtFrame::sreq(MtSubsys::Sys, sys_cmd::SET_EXTADDR, self.ext_addr.to_vec())
    }
}

/// `SYS_GET_EXTADDR` response (`SRSP 0x61 0x04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysGetExtAddrRsp {
    pub ext_addr: [u8; 8],
}

impl SysGetExtAddrRsp {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            ext_addr: r.read_array::<8>()?,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        MtFrame::srsp(MtSubsys::Sys, sys_cmd::GET_EXTADDR, self.ext_addr.to_vec())
    }
}

/// `SYS_OSAL_NV_ITEM_INIT` request (`SREQ 0x21 0x07`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SysOsalNvItemInitReq {
    pub id: u16,
    pub item_len: u16,
    pub init_data: Vec<u8>,
}

impl SysOsalNvItemInitReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        let id = r.read_u16()?;
        let item_len = r.read_u16()?;
        let init_len = usize::from(r.read_u8()?);
        let init_data = r.read_bytes(init_len)?.to_vec();
        Ok(Self {
            id,
            item_len,
            init_data,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        let len = self.init_data.len().min(255);
        let mut out = Vec::with_capacity(5 + len);
        out.extend_from_slice(&self.id.to_le_bytes());
        out.extend_from_slice(&self.item_len.to_le_bytes());
        out.push(len as u8);
        out.extend_from_slice(&self.init_data[..len]);
        MtFrame::sreq(MtSubsys::Sys, sys_cmd::OSAL_NV_ITEM_INIT, out)
    }
}

/// `SYS_OSAL_NV_READ` request (`SREQ 0x21 0x08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysOsalNvReadReq {
    pub id: u16,
    pub offset: u8,
}

impl SysOsalNvReadReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            id: r.read_u16()?,
            offset: r.read_u8()?,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        let mut out = Vec::with_capacity(3);
        out.extend_from_slice(&self.id.to_le_bytes());
        out.push(self.offset);
        MtFrame::sreq(MtSubsys::Sys, sys_cmd::OSAL_NV_READ, out)
    }
}

/// `SYS_OSAL_NV_READ` / `SYS_OSAL_NV_READ_EXT` / `SYS_NV_READ` response payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SysNvReadRsp {
    pub status: u8,
    pub value: Vec<u8>,
}

impl SysNvReadRsp {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        let status = r.read_u8()?;
        let len = usize::from(r.read_u8()?);
        let value = r.read_bytes(len)?.to_vec();
        Ok(Self { status, value })
    }

    pub fn to_frame(&self, cmd1: u8) -> MtFrame {
        let len = self.value.len().min(255);
        let mut out = Vec::with_capacity(2 + len);
        out.push(self.status);
        out.push(len as u8);
        out.extend_from_slice(&self.value[..len]);
        MtFrame::srsp(MtSubsys::Sys, cmd1, out)
    }
}

/// `SYS_OSAL_NV_WRITE` request (`SREQ 0x21 0x09`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SysOsalNvWriteReq {
    pub id: u16,
    pub offset: u8,
    pub value: Vec<u8>,
}

impl SysOsalNvWriteReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        let id = r.read_u16()?;
        let offset = r.read_u8()?;
        let len = usize::from(r.read_u8()?);
        let value = r.read_bytes(len)?.to_vec();
        Ok(Self { id, offset, value })
    }

    pub fn to_frame(&self) -> MtFrame {
        let len = self.value.len().min(255);
        let mut out = Vec::with_capacity(4 + len);
        out.extend_from_slice(&self.id.to_le_bytes());
        out.push(self.offset);
        out.push(len as u8);
        out.extend_from_slice(&self.value[..len]);
        MtFrame::sreq(MtSubsys::Sys, sys_cmd::OSAL_NV_WRITE, out)
    }
}

/// `SYS_OSAL_NV_DELETE` request (`SREQ 0x21 0x12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysOsalNvDeleteReq {
    pub id: u16,
    pub item_len: u16,
}

impl SysOsalNvDeleteReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            id: r.read_u16()?,
            item_len: r.read_u16()?,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        let mut out = Vec::with_capacity(4);
        out.extend_from_slice(&self.id.to_le_bytes());
        out.extend_from_slice(&self.item_len.to_le_bytes());
        MtFrame::sreq(MtSubsys::Sys, sys_cmd::OSAL_NV_DELETE, out)
    }
}

/// `SYS_OSAL_NV_LENGTH` request (`SREQ 0x21 0x13`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysOsalNvLengthReq {
    pub id: u16,
}

impl SysOsalNvLengthReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self { id: r.read_u16()? })
    }

    pub fn to_frame(&self) -> MtFrame {
        MtFrame::sreq(
            MtSubsys::Sys,
            sys_cmd::OSAL_NV_LENGTH,
            self.id.to_le_bytes().to_vec(),
        )
    }
}

/// `SYS_OSAL_NV_READ_EXT` request (`SREQ 0x21 0x1C`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysOsalNvReadExtReq {
    pub id: u16,
    pub offset: u16,
}

impl SysOsalNvReadExtReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            id: r.read_u16()?,
            offset: r.read_u16()?,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        let mut out = Vec::with_capacity(4);
        out.extend_from_slice(&self.id.to_le_bytes());
        out.extend_from_slice(&self.offset.to_le_bytes());
        MtFrame::sreq(MtSubsys::Sys, sys_cmd::OSAL_NV_READ_EXT, out)
    }
}

/// `SYS_OSAL_NV_WRITE_EXT` request (`SREQ 0x21 0x1D`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SysOsalNvWriteExtReq {
    pub id: u16,
    pub offset: u16,
    pub value: Vec<u8>,
}

impl SysOsalNvWriteExtReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        let id = r.read_u16()?;
        let offset = r.read_u16()?;
        let len = usize::from(r.read_u8()?);
        let value = r.read_bytes(len)?.to_vec();
        Ok(Self { id, offset, value })
    }

    pub fn to_frame(&self) -> MtFrame {
        let len = self.value.len().min(255);
        let mut out = Vec::with_capacity(5 + len);
        out.extend_from_slice(&self.id.to_le_bytes());
        out.extend_from_slice(&self.offset.to_le_bytes());
        out.push(len as u8);
        out.extend_from_slice(&self.value[..len]);
        MtFrame::sreq(MtSubsys::Sys, sys_cmd::OSAL_NV_WRITE_EXT, out)
    }
}

/// `SYS_STACK_TUNE` request (`SREQ 0x21 0x0F`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysStackTuneReq {
    /// Operation (`0x00` = `STK_TX_PWR`).
    pub operation: u8,
    /// Value (signed dBm for `STK_TX_PWR`).
    pub value: i8,
}

impl SysStackTuneReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            operation: r.read_u8()?,
            value: r.read_i8()?,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        MtFrame::sreq(
            MtSubsys::Sys,
            sys_cmd::STACK_TUNE,
            vec![self.operation, self.value as u8],
        )
    }
}

/// `SYS_SET_TX_POWER` request (`SREQ 0x21 0x14`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysSetTxPowerReq {
    pub tx_power: i8,
}

impl SysSetTxPowerReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            tx_power: r.read_i8()?,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        MtFrame::sreq(
            MtSubsys::Sys,
            sys_cmd::SET_TX_POWER,
            vec![self.tx_power as u8],
        )
    }
}

/// `SYS_NV_CREATE` request (`SREQ 0x21 0x30`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysNvCreateReq {
    pub sys_id: u8,
    pub item_id: u16,
    pub sub_id: u16,
    pub length: u32,
}

impl SysNvCreateReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            sys_id: r.read_u8()?,
            item_id: r.read_u16()?,
            sub_id: r.read_u16()?,
            length: r.read_u32()?,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        let mut out = Vec::with_capacity(9);
        out.push(self.sys_id);
        out.extend_from_slice(&self.item_id.to_le_bytes());
        out.extend_from_slice(&self.sub_id.to_le_bytes());
        out.extend_from_slice(&self.length.to_le_bytes());
        MtFrame::sreq(MtSubsys::Sys, sys_cmd::NV_CREATE, out)
    }
}

/// `SYS_NV_DELETE` / `SYS_NV_LENGTH` key request (`SREQ 0x21 0x31` / `0x32`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysNvKeyReq {
    pub sys_id: u8,
    pub item_id: u16,
    pub sub_id: u16,
}

impl SysNvKeyReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            sys_id: r.read_u8()?,
            item_id: r.read_u16()?,
            sub_id: r.read_u16()?,
        })
    }

    pub fn to_frame(&self, cmd1: u8) -> MtFrame {
        let mut out = Vec::with_capacity(5);
        out.push(self.sys_id);
        out.extend_from_slice(&self.item_id.to_le_bytes());
        out.extend_from_slice(&self.sub_id.to_le_bytes());
        MtFrame::sreq(MtSubsys::Sys, cmd1, out)
    }
}

/// `SYS_NV_READ` request (`SREQ 0x21 0x33`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SysNvReadReq {
    pub sys_id: u8,
    pub item_id: u16,
    pub sub_id: u16,
    pub offset: u16,
    pub len: u8,
}

impl SysNvReadReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            sys_id: r.read_u8()?,
            item_id: r.read_u16()?,
            sub_id: r.read_u16()?,
            offset: r.read_u16()?,
            len: r.read_u8()?,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        let mut out = Vec::with_capacity(8);
        out.push(self.sys_id);
        out.extend_from_slice(&self.item_id.to_le_bytes());
        out.extend_from_slice(&self.sub_id.to_le_bytes());
        out.extend_from_slice(&self.offset.to_le_bytes());
        out.push(self.len);
        MtFrame::sreq(MtSubsys::Sys, sys_cmd::NV_READ, out)
    }
}

/// `SYS_NV_WRITE` request (`SREQ 0x21 0x34`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SysNvWriteReq {
    pub sys_id: u8,
    pub item_id: u16,
    pub sub_id: u16,
    pub offset: u16,
    pub value: Vec<u8>,
}

impl SysNvWriteReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        let sys_id = r.read_u8()?;
        let item_id = r.read_u16()?;
        let sub_id = r.read_u16()?;
        let offset = r.read_u16()?;
        let len = usize::from(r.read_u8()?);
        let value = r.read_bytes(len)?.to_vec();
        Ok(Self {
            sys_id,
            item_id,
            sub_id,
            offset,
            value,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        let len = self.value.len().min(255);
        let mut out = Vec::with_capacity(8 + len);
        out.push(self.sys_id);
        out.extend_from_slice(&self.item_id.to_le_bytes());
        out.extend_from_slice(&self.sub_id.to_le_bytes());
        out.extend_from_slice(&self.offset.to_le_bytes());
        out.push(len as u8);
        out.extend_from_slice(&self.value[..len]);
        MtFrame::sreq(MtSubsys::Sys, sys_cmd::NV_WRITE, out)
    }
}

/// `SYS_NV_UPDATE` request (`SREQ 0x21 0x35`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SysNvUpdateReq {
    pub sys_id: u8,
    pub item_id: u16,
    pub sub_id: u16,
    pub value: Vec<u8>,
}

impl SysNvUpdateReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        let sys_id = r.read_u8()?;
        let item_id = r.read_u16()?;
        let sub_id = r.read_u16()?;
        let len = usize::from(r.read_u8()?);
        let value = r.read_bytes(len)?.to_vec();
        Ok(Self {
            sys_id,
            item_id,
            sub_id,
            value,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        let len = self.value.len().min(255);
        let mut out = Vec::with_capacity(6 + len);
        out.push(self.sys_id);
        out.extend_from_slice(&self.item_id.to_le_bytes());
        out.extend_from_slice(&self.sub_id.to_le_bytes());
        out.push(len as u8);
        out.extend_from_slice(&self.value[..len]);
        MtFrame::sreq(MtSubsys::Sys, sys_cmd::NV_UPDATE, out)
    }
}

// ---------------------------------------------------------------------------
// AF commands
// ---------------------------------------------------------------------------

/// `AF_REGISTER` request (`SREQ 0x24 0x00`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AfRegisterReq {
    pub endpoint: u8,
    pub app_prof_id: u16,
    pub app_device_id: u16,
    pub app_dev_ver: u8,
    pub latency_req: u8,
    pub in_clusters: Vec<u16>,
    pub out_clusters: Vec<u16>,
}

impl AfRegisterReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        let endpoint = r.read_u8()?;
        let app_prof_id = r.read_u16()?;
        let app_device_id = r.read_u16()?;
        let app_dev_ver = r.read_u8()?;
        let latency_req = r.read_u8()?;
        let in_count = usize::from(r.read_u8()?);
        if r.remaining() < in_count * 2 {
            return Err(CodecError::Truncated);
        }
        let mut in_clusters = Vec::with_capacity(in_count);
        for _ in 0..in_count {
            in_clusters.push(r.read_u16()?);
        }
        let out_count = usize::from(r.read_u8()?);
        if r.remaining() < out_count * 2 {
            return Err(CodecError::Truncated);
        }
        let mut out_clusters = Vec::with_capacity(out_count);
        for _ in 0..out_count {
            out_clusters.push(r.read_u16()?);
        }
        Ok(Self {
            endpoint,
            app_prof_id,
            app_device_id,
            app_dev_ver,
            latency_req,
            in_clusters,
            out_clusters,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        let in_len = self.in_clusters.len().min(255);
        let out_len = self.out_clusters.len().min(255);
        let mut out = Vec::with_capacity(9 + (in_len + out_len) * 2);
        out.push(self.endpoint);
        out.extend_from_slice(&self.app_prof_id.to_le_bytes());
        out.extend_from_slice(&self.app_device_id.to_le_bytes());
        out.push(self.app_dev_ver);
        out.push(self.latency_req);
        out.push(in_len as u8);
        for c in &self.in_clusters[..in_len] {
            out.extend_from_slice(&c.to_le_bytes());
        }
        out.push(out_len as u8);
        for c in &self.out_clusters[..out_len] {
            out.extend_from_slice(&c.to_le_bytes());
        }
        MtFrame::sreq(MtSubsys::Af, af_cmd::REGISTER, out)
    }
}

/// `AF_DELETE` request (`SREQ 0x24 0x04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AfDeleteReq {
    pub endpoint: u8,
}

impl AfDeleteReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            endpoint: r.read_u8()?,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        MtFrame::sreq(MtSubsys::Af, af_cmd::DELETE, vec![self.endpoint])
    }
}

/// Sub-commands for `AF_INTER_PAN_CTL` (`SREQ 0x24 0x10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum InterPanCtlCmd {
    /// Clear Inter-PAN channel (`data = []`).
    Clr = 0,
    /// Set Inter-PAN channel (`data = [channel: u8]`).
    Set = 1,
    /// Register Inter-PAN endpoint (`data = [endpoint: u8]`).
    Reg = 2,
    /// Check Inter-PAN PAN ID and endpoint (`data = [pan_id_lo, pan_id_hi, endpoint]`).
    Chk = 3,
}

impl InterPanCtlCmd {
    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Clr),
            1 => Some(Self::Set),
            2 => Some(Self::Reg),
            3 => Some(Self::Chk),
            _ => None,
        }
    }
}

/// `AF_INTER_PAN_CTL` request (`SREQ 0x24 0x10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AfInterPanCtlReq {
    pub cmd: u8,
    pub data: [u8; 4],
    pub data_len: u8,
}

impl AfInterPanCtlReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        let cmd = r.read_u8()?;
        let rest = r.read_rest();
        if rest.len() > 4 {
            return Err(CodecError::InvalidLength);
        }
        let mut data = [0u8; 4];
        data[..rest.len()].copy_from_slice(rest);
        Ok(Self {
            cmd,
            data,
            data_len: rest.len() as u8,
        })
    }

    /// Borrow the active parameter bytes (`0..=4`).
    #[inline]
    pub fn data_slice(&self) -> &[u8] {
        &self.data[..usize::from(self.data_len).min(4)]
    }

    pub fn to_frame(&self) -> MtFrame {
        let slice = self.data_slice();
        let mut out = Vec::with_capacity(1 + slice.len());
        out.push(self.cmd);
        out.extend_from_slice(slice);
        MtFrame::sreq(MtSubsys::Af, af_cmd::INTER_PAN_CTL, out)
    }
}

/// Borrowed decode view of `AF_DATA_REQUEST` (`SREQ 0x24 0x01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AfDataRequestRef<'a> {
    pub dst_addr: u16,
    pub dst_endpoint: u8,
    pub src_endpoint: u8,
    pub cluster_id: u16,
    pub trans_id: u8,
    pub options: u8,
    pub radius: u8,
    pub data: &'a [u8],
}

impl<'a> AfDataRequestRef<'a> {
    pub fn decode(payload: &'a [u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        let dst_addr = r.read_u16()?;
        let dst_endpoint = r.read_u8()?;
        let src_endpoint = r.read_u8()?;
        let cluster_id = r.read_u16()?;
        let trans_id = r.read_u8()?;
        let options = r.read_u8()?;
        let radius = r.read_u8()?;
        let len = usize::from(r.read_u8()?);
        let data = r.read_bytes(len)?;
        Ok(Self {
            dst_addr,
            dst_endpoint,
            src_endpoint,
            cluster_id,
            trans_id,
            options,
            radius,
            data,
        })
    }

    pub fn to_owned(&self) -> AfDataRequest {
        AfDataRequest {
            dst_addr: self.dst_addr,
            dst_endpoint: self.dst_endpoint,
            src_endpoint: self.src_endpoint,
            cluster_id: self.cluster_id,
            trans_id: self.trans_id,
            options: self.options,
            radius: self.radius,
            data: self.data.to_vec(),
        }
    }
}

/// `AF_DATA_REQUEST` (`SREQ 0x24 0x01`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AfDataRequest {
    pub dst_addr: u16,
    pub dst_endpoint: u8,
    pub src_endpoint: u8,
    pub cluster_id: u16,
    pub trans_id: u8,
    pub options: u8,
    pub radius: u8,
    pub data: Vec<u8>,
}

impl AfDataRequest {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        AfDataRequestRef::decode(payload).map(|r| r.to_owned())
    }

    pub fn to_frame(&self) -> MtFrame {
        let len = self.data.len().min(255);
        let mut out = Vec::with_capacity(10 + len);
        out.extend_from_slice(&self.dst_addr.to_le_bytes());
        out.push(self.dst_endpoint);
        out.push(self.src_endpoint);
        out.extend_from_slice(&self.cluster_id.to_le_bytes());
        out.push(self.trans_id);
        out.push(self.options);
        out.push(self.radius);
        out.push(len as u8);
        out.extend_from_slice(&self.data[..len]);
        MtFrame::sreq(MtSubsys::Af, af_cmd::DATA_REQUEST, out)
    }
}

/// Borrowed decode view of `AF_DATA_REQUEST_EXT` (`SREQ 0x24 0x02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AfDataRequestExtRef<'a> {
    pub dst_addr_mode: u8,
    pub dst_addr: [u8; 8],
    pub dst_endpoint: u8,
    pub dst_pan_id: u16,
    pub src_endpoint: u8,
    pub cluster_id: u16,
    pub trans_id: u8,
    pub options: u8,
    pub radius: u8,
    pub data: &'a [u8],
}

impl<'a> AfDataRequestExtRef<'a> {
    pub fn decode(payload: &'a [u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        let dst_addr_mode = r.read_u8()?;
        let dst_addr = r.read_array::<8>()?;
        let dst_endpoint = r.read_u8()?;
        let dst_pan_id = r.read_u16()?;
        let src_endpoint = r.read_u8()?;
        let cluster_id = r.read_u16()?;
        let trans_id = r.read_u8()?;
        let options = r.read_u8()?;
        let radius = r.read_u8()?;
        let len = usize::from(r.read_u16()?);
        let data = r.read_bytes(len)?;
        Ok(Self {
            dst_addr_mode,
            dst_addr,
            dst_endpoint,
            dst_pan_id,
            src_endpoint,
            cluster_id,
            trans_id,
            options,
            radius,
            data,
        })
    }

    pub fn to_owned(&self) -> AfDataRequestExt {
        AfDataRequestExt {
            dst_addr_mode: self.dst_addr_mode,
            dst_addr: self.dst_addr,
            dst_endpoint: self.dst_endpoint,
            dst_pan_id: self.dst_pan_id,
            src_endpoint: self.src_endpoint,
            cluster_id: self.cluster_id,
            trans_id: self.trans_id,
            options: self.options,
            radius: self.radius,
            data: self.data.to_vec(),
        }
    }
}

/// `AF_DATA_REQUEST_EXT` (`SREQ 0x24 0x02`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AfDataRequestExt {
    pub dst_addr_mode: u8,
    pub dst_addr: [u8; 8],
    pub dst_endpoint: u8,
    pub dst_pan_id: u16,
    pub src_endpoint: u8,
    pub cluster_id: u16,
    pub trans_id: u8,
    pub options: u8,
    pub radius: u8,
    pub data: Vec<u8>,
}

impl AfDataRequestExt {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        AfDataRequestExtRef::decode(payload).map(|r| r.to_owned())
    }

    pub fn to_frame(&self) -> MtFrame {
        let len = self.data.len().min(u16::MAX as usize);
        let mut out = Vec::with_capacity(20 + len);
        out.push(self.dst_addr_mode);
        out.extend_from_slice(&self.dst_addr);
        out.push(self.dst_endpoint);
        out.extend_from_slice(&self.dst_pan_id.to_le_bytes());
        out.push(self.src_endpoint);
        out.extend_from_slice(&self.cluster_id.to_le_bytes());
        out.push(self.trans_id);
        out.push(self.options);
        out.push(self.radius);
        out.extend_from_slice(&(len as u16).to_le_bytes());
        out.extend_from_slice(&self.data[..len]);
        MtFrame::sreq(MtSubsys::Af, af_cmd::DATA_REQUEST_EXT, out)
    }
}

/// Borrowed decode view of `AF_DATA_REQUEST_SRC_RTG` (`SREQ 0x24 0x03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AfDataRequestSrcRtgRef<'a> {
    pub dst_addr: u16,
    pub dst_endpoint: u8,
    pub src_endpoint: u8,
    pub cluster_id: u16,
    pub trans_id: u8,
    pub options: u8,
    pub radius: u8,
    pub relay_list: [u16; 32],
    pub relay_count: u8,
    pub data: &'a [u8],
}

impl<'a> AfDataRequestSrcRtgRef<'a> {
    /// Maximum number of source-route relays supported without allocation.
    pub const MAX_RELAYS: usize = 32;

    pub fn decode(payload: &'a [u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        let dst_addr = r.read_u16()?;
        let dst_endpoint = r.read_u8()?;
        let src_endpoint = r.read_u8()?;
        let cluster_id = r.read_u16()?;
        let trans_id = r.read_u8()?;
        let options = r.read_u8()?;
        let radius = r.read_u8()?;
        let relay_count = r.read_u8()?;
        if usize::from(relay_count) > Self::MAX_RELAYS {
            return Err(CodecError::InvalidLength);
        }
        let mut relay_list = [0u16; Self::MAX_RELAYS];
        for slot in relay_list.iter_mut().take(usize::from(relay_count)) {
            *slot = r.read_u16()?;
        }
        let len = usize::from(r.read_u8()?);
        let data = r.read_bytes(len)?;
        Ok(Self {
            dst_addr,
            dst_endpoint,
            src_endpoint,
            cluster_id,
            trans_id,
            options,
            radius,
            relay_list,
            relay_count,
            data,
        })
    }

    /// Borrow the active source-route relay slice.
    #[inline]
    pub fn relays(&self) -> &[u16] {
        &self.relay_list[..usize::from(self.relay_count).min(Self::MAX_RELAYS)]
    }

    pub fn to_owned(&self) -> AfDataRequestSrcRtg {
        AfDataRequestSrcRtg {
            dst_addr: self.dst_addr,
            dst_endpoint: self.dst_endpoint,
            src_endpoint: self.src_endpoint,
            cluster_id: self.cluster_id,
            trans_id: self.trans_id,
            options: self.options,
            radius: self.radius,
            relay_list: self.relays().to_vec(),
            data: self.data.to_vec(),
        }
    }
}

/// `AF_DATA_REQUEST_SRC_RTG` (`SREQ 0x24 0x03`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AfDataRequestSrcRtg {
    pub dst_addr: u16,
    pub dst_endpoint: u8,
    pub src_endpoint: u8,
    pub cluster_id: u16,
    pub trans_id: u8,
    pub options: u8,
    pub radius: u8,
    pub relay_list: Vec<u16>,
    pub data: Vec<u8>,
}

impl AfDataRequestSrcRtg {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        let dst_addr = r.read_u16()?;
        let dst_endpoint = r.read_u8()?;
        let src_endpoint = r.read_u8()?;
        let cluster_id = r.read_u16()?;
        let trans_id = r.read_u8()?;
        let options = r.read_u8()?;
        let radius = r.read_u8()?;
        let relay_count = usize::from(r.read_u8()?);
        if r.remaining() < relay_count * 2 {
            return Err(CodecError::Truncated);
        }
        let mut relay_list = Vec::with_capacity(relay_count);
        for _ in 0..relay_count {
            relay_list.push(r.read_u16()?);
        }
        let len = usize::from(r.read_u8()?);
        let data = r.read_bytes(len)?.to_vec();
        Ok(Self {
            dst_addr,
            dst_endpoint,
            src_endpoint,
            cluster_id,
            trans_id,
            options,
            radius,
            relay_list,
            data,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        let relay_len = self.relay_list.len().min(255);
        let data_len = self.data.len().min(255);
        let mut out = Vec::with_capacity(11 + relay_len * 2 + data_len);
        out.extend_from_slice(&self.dst_addr.to_le_bytes());
        out.push(self.dst_endpoint);
        out.push(self.src_endpoint);
        out.extend_from_slice(&self.cluster_id.to_le_bytes());
        out.push(self.trans_id);
        out.push(self.options);
        out.push(self.radius);
        out.push(relay_len as u8);
        for hop in &self.relay_list[..relay_len] {
            out.extend_from_slice(&hop.to_le_bytes());
        }
        out.push(data_len as u8);
        out.extend_from_slice(&self.data[..data_len]);
        MtFrame::sreq(MtSubsys::Af, af_cmd::DATA_REQUEST_SRC_RTG, out)
    }
}

/// `AF_DATA_CONFIRM` indication (`AREQ 0x44 0x80`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AfDataConfirm {
    pub status: u8,
    pub endpoint: u8,
    pub trans_id: u8,
}

impl AfDataConfirm {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            status: r.read_u8()?,
            endpoint: r.read_u8()?,
            trans_id: r.read_u8()?,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        MtFrame::areq(
            MtSubsys::Af,
            af_cmd::DATA_CONFIRM,
            vec![self.status, self.endpoint, self.trans_id],
        )
    }
}

/// Borrowed encode/decode view of `AF_INCOMING_MSG` indication (`AREQ 0x44 0x81`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AfIncomingMsgRef<'a> {
    pub group_id: u16,
    pub cluster_id: u16,
    pub src_addr: u16,
    pub src_endpoint: u8,
    pub dst_endpoint: u8,
    pub was_broadcast: u8,
    pub link_quality: u8,
    pub security_use: u8,
    pub timestamp: u32,
    pub trans_seq_num: u8,
    pub data: &'a [u8],
    pub mac_src_addr: Option<u16>,
    pub msg_result_radius: Option<u8>,
}

impl<'a> AfIncomingMsgRef<'a> {
    /// Wire payload length in bytes.
    #[inline]
    pub const fn payload_len(&self) -> usize {
        let trailer = if self.mac_src_addr.is_some() && self.msg_result_radius.is_some() {
            3
        } else {
            0
        };
        17 + self.data.len() + trailer
    }

    pub fn decode(payload: &'a [u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        let group_id = r.read_u16()?;
        let cluster_id = r.read_u16()?;
        let src_addr = r.read_u16()?;
        let src_endpoint = r.read_u8()?;
        let dst_endpoint = r.read_u8()?;
        let was_broadcast = r.read_u8()?;
        let link_quality = r.read_u8()?;
        let security_use = r.read_u8()?;
        let timestamp = r.read_u32()?;
        let trans_seq_num = r.read_u8()?;
        let len = usize::from(r.read_u8()?);
        let data = r.read_bytes(len)?;
        let (mac_src_addr, msg_result_radius) = if r.remaining() >= 3 {
            (Some(r.read_u16()?), Some(r.read_u8()?))
        } else {
            (None, None)
        };
        Ok(Self {
            group_id,
            cluster_id,
            src_addr,
            src_endpoint,
            dst_endpoint,
            was_broadcast,
            link_quality,
            security_use,
            timestamp,
            trans_seq_num,
            data,
            mac_src_addr,
            msg_result_radius,
        })
    }

    /// Encode the `AF_INCOMING_MSG` payload directly into `out`, returning bytes written.
    pub fn encode_payload_into(&self, out: &mut [u8]) -> Result<usize, FrameError> {
        let total = self.payload_len();
        if total > MAX_PAYLOAD_LEN {
            return Err(FrameError::PayloadTooLong(total));
        }
        if out.len() < total {
            return Err(FrameError::BufferTooSmall {
                required: total,
                available: out.len(),
            });
        }
        out[0..2].copy_from_slice(&self.group_id.to_le_bytes());
        out[2..4].copy_from_slice(&self.cluster_id.to_le_bytes());
        out[4..6].copy_from_slice(&self.src_addr.to_le_bytes());
        out[6] = self.src_endpoint;
        out[7] = self.dst_endpoint;
        out[8] = self.was_broadcast;
        out[9] = self.link_quality;
        out[10] = self.security_use;
        out[11..15].copy_from_slice(&self.timestamp.to_le_bytes());
        out[15] = self.trans_seq_num;
        out[16] = self.data.len() as u8;
        let data_end = 17 + self.data.len();
        out[17..data_end].copy_from_slice(self.data);
        if let (Some(mac_src), Some(radius)) = (self.mac_src_addr, self.msg_result_radius) {
            out[data_end..data_end + 2].copy_from_slice(&mac_src.to_le_bytes());
            out[data_end + 2] = radius;
        }
        Ok(total)
    }

    pub fn to_owned(&self) -> AfIncomingMsg {
        AfIncomingMsg {
            group_id: self.group_id,
            cluster_id: self.cluster_id,
            src_addr: self.src_addr,
            src_endpoint: self.src_endpoint,
            dst_endpoint: self.dst_endpoint,
            was_broadcast: self.was_broadcast,
            link_quality: self.link_quality,
            security_use: self.security_use,
            timestamp: self.timestamp,
            trans_seq_num: self.trans_seq_num,
            data: self.data.to_vec(),
            mac_src_addr: self.mac_src_addr,
            msg_result_radius: self.msg_result_radius,
        }
    }
}

/// `AF_INCOMING_MSG` indication (`AREQ 0x44 0x81`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AfIncomingMsg {
    pub group_id: u16,
    pub cluster_id: u16,
    pub src_addr: u16,
    pub src_endpoint: u8,
    pub dst_endpoint: u8,
    pub was_broadcast: u8,
    pub link_quality: u8,
    pub security_use: u8,
    pub timestamp: u32,
    pub trans_seq_num: u8,
    pub data: Vec<u8>,
    pub mac_src_addr: Option<u16>,
    pub msg_result_radius: Option<u8>,
}

impl AfIncomingMsg {
    /// Borrow this message as an [`AfIncomingMsgRef`].
    #[inline]
    pub fn as_ref(&self) -> AfIncomingMsgRef<'_> {
        AfIncomingMsgRef {
            group_id: self.group_id,
            cluster_id: self.cluster_id,
            src_addr: self.src_addr,
            src_endpoint: self.src_endpoint,
            dst_endpoint: self.dst_endpoint,
            was_broadcast: self.was_broadcast,
            link_quality: self.link_quality,
            security_use: self.security_use,
            timestamp: self.timestamp,
            trans_seq_num: self.trans_seq_num,
            data: &self.data,
            mac_src_addr: self.mac_src_addr,
            msg_result_radius: self.msg_result_radius,
        }
    }

    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        AfIncomingMsgRef::decode(payload).map(|r| r.to_owned())
    }

    pub fn to_frame(&self) -> MtFrame {
        let view = self.as_ref();
        let total = view.payload_len();
        if total <= MAX_PAYLOAD_LEN {
            let mut out = vec![0u8; total];
            if let Ok(n) = view.encode_payload_into(&mut out) {
                out.truncate(n);
                return MtFrame::areq(MtSubsys::Af, af_cmd::INCOMING_MSG, out);
            }
        }
        let data_len = self.data.len().min(255);
        let mut out = Vec::with_capacity(17 + data_len + 3);
        out.extend_from_slice(&self.group_id.to_le_bytes());
        out.extend_from_slice(&self.cluster_id.to_le_bytes());
        out.extend_from_slice(&self.src_addr.to_le_bytes());
        out.push(self.src_endpoint);
        out.push(self.dst_endpoint);
        out.push(self.was_broadcast);
        out.push(self.link_quality);
        out.push(self.security_use);
        out.extend_from_slice(&self.timestamp.to_le_bytes());
        out.push(self.trans_seq_num);
        out.push(data_len as u8);
        out.extend_from_slice(&self.data[..data_len]);
        if let (Some(mac_src), Some(radius)) = (self.mac_src_addr, self.msg_result_radius) {
            out.extend_from_slice(&mac_src.to_le_bytes());
            out.push(radius);
        }
        MtFrame::areq(MtSubsys::Af, af_cmd::INCOMING_MSG, out)
    }
}

/// Borrowed encode/decode view of `AF_INCOMING_MSG_EXT` indication (`AREQ 0x44 0x82`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AfIncomingMsgExtRef<'a> {
    pub group_id: u16,
    pub cluster_id: u16,
    pub src_addr_mode: u8,
    pub src_addr: [u8; 8],
    pub src_endpoint: u8,
    pub src_pan_id: u16,
    pub dst_endpoint: u8,
    pub was_broadcast: u8,
    pub link_quality: u8,
    pub security_use: u8,
    pub timestamp: u32,
    pub trans_seq_num: u8,
    pub data: &'a [u8],
}

impl<'a> AfIncomingMsgExtRef<'a> {
    /// Fixed header length before `data` bytes (27 bytes).
    pub const HEADER_LEN: usize = 27;

    /// Wire payload length in bytes.
    #[inline]
    pub const fn payload_len(&self) -> usize {
        Self::HEADER_LEN + self.data.len()
    }

    pub fn decode(payload: &'a [u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        let group_id = r.read_u16()?;
        let cluster_id = r.read_u16()?;
        let src_addr_mode = r.read_u8()?;
        let src_addr = r.read_array::<8>()?;
        let src_endpoint = r.read_u8()?;
        let src_pan_id = r.read_u16()?;
        let dst_endpoint = r.read_u8()?;
        let was_broadcast = r.read_u8()?;
        let link_quality = r.read_u8()?;
        let security_use = r.read_u8()?;
        let timestamp = r.read_u32()?;
        let trans_seq_num = r.read_u8()?;
        let len = usize::from(r.read_u16()?);
        let data = r.read_bytes(len)?;
        Ok(Self {
            group_id,
            cluster_id,
            src_addr_mode,
            src_addr,
            src_endpoint,
            src_pan_id,
            dst_endpoint,
            was_broadcast,
            link_quality,
            security_use,
            timestamp,
            trans_seq_num,
            data,
        })
    }

    /// Encode the `AF_INCOMING_MSG_EXT` payload directly into `out`, returning bytes written.
    ///
    /// Enforces `27 + self.data.len() <= MAX_PAYLOAD_LEN` (250 bytes) to prevent silent
    /// truncation or `AF_DATA_RETRIEVE` desync on the host.
    pub fn encode_payload_into(&self, out: &mut [u8]) -> Result<usize, FrameError> {
        let total = self.payload_len();
        if total > MAX_PAYLOAD_LEN {
            return Err(FrameError::PayloadTooLong(total));
        }
        if out.len() < total {
            return Err(FrameError::BufferTooSmall {
                required: total,
                available: out.len(),
            });
        }
        out[0..2].copy_from_slice(&self.group_id.to_le_bytes());
        out[2..4].copy_from_slice(&self.cluster_id.to_le_bytes());
        out[4] = self.src_addr_mode;
        out[5..13].copy_from_slice(&self.src_addr);
        out[13] = self.src_endpoint;
        out[14..16].copy_from_slice(&self.src_pan_id.to_le_bytes());
        out[16] = self.dst_endpoint;
        out[17] = self.was_broadcast;
        out[18] = self.link_quality;
        out[19] = self.security_use;
        out[20..24].copy_from_slice(&self.timestamp.to_le_bytes());
        out[24] = self.trans_seq_num;
        out[25..27].copy_from_slice(&(self.data.len() as u16).to_le_bytes());
        out[27..total].copy_from_slice(self.data);
        Ok(total)
    }

    pub fn to_owned(&self) -> AfIncomingMsgExt {
        AfIncomingMsgExt {
            group_id: self.group_id,
            cluster_id: self.cluster_id,
            src_addr_mode: self.src_addr_mode,
            src_addr: self.src_addr,
            src_endpoint: self.src_endpoint,
            src_pan_id: self.src_pan_id,
            dst_endpoint: self.dst_endpoint,
            was_broadcast: self.was_broadcast,
            link_quality: self.link_quality,
            security_use: self.security_use,
            timestamp: self.timestamp,
            trans_seq_num: self.trans_seq_num,
            data: self.data.to_vec(),
        }
    }
}

/// `AF_INCOMING_MSG_EXT` indication (`AREQ 0x44 0x82`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AfIncomingMsgExt {
    pub group_id: u16,
    pub cluster_id: u16,
    pub src_addr_mode: u8,
    pub src_addr: [u8; 8],
    pub src_endpoint: u8,
    pub src_pan_id: u16,
    pub dst_endpoint: u8,
    pub was_broadcast: u8,
    pub link_quality: u8,
    pub security_use: u8,
    pub timestamp: u32,
    pub trans_seq_num: u8,
    pub data: Vec<u8>,
}

impl AfIncomingMsgExt {
    /// Borrow this message as an [`AfIncomingMsgExtRef`].
    #[inline]
    pub fn as_ref(&self) -> AfIncomingMsgExtRef<'_> {
        AfIncomingMsgExtRef {
            group_id: self.group_id,
            cluster_id: self.cluster_id,
            src_addr_mode: self.src_addr_mode,
            src_addr: self.src_addr,
            src_endpoint: self.src_endpoint,
            src_pan_id: self.src_pan_id,
            dst_endpoint: self.dst_endpoint,
            was_broadcast: self.was_broadcast,
            link_quality: self.link_quality,
            security_use: self.security_use,
            timestamp: self.timestamp,
            trans_seq_num: self.trans_seq_num,
            data: &self.data,
        }
    }

    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        AfIncomingMsgExtRef::decode(payload).map(|r| r.to_owned())
    }

    pub fn to_frame(&self) -> MtFrame {
        let view = self.as_ref();
        let total = view.payload_len();
        if total <= MAX_PAYLOAD_LEN {
            let mut out = vec![0u8; total];
            if let Ok(n) = view.encode_payload_into(&mut out) {
                out.truncate(n);
                return MtFrame::areq(MtSubsys::Af, af_cmd::INCOMING_MSG_EXT, out);
            }
        }
        let data_len = self.data.len().min(u16::MAX as usize);
        let mut out = Vec::with_capacity(27 + data_len);
        out.extend_from_slice(&self.group_id.to_le_bytes());
        out.extend_from_slice(&self.cluster_id.to_le_bytes());
        out.push(self.src_addr_mode);
        out.extend_from_slice(&self.src_addr);
        out.push(self.src_endpoint);
        out.extend_from_slice(&self.src_pan_id.to_le_bytes());
        out.push(self.dst_endpoint);
        out.push(self.was_broadcast);
        out.push(self.link_quality);
        out.push(self.security_use);
        out.extend_from_slice(&self.timestamp.to_le_bytes());
        out.push(self.trans_seq_num);
        out.extend_from_slice(&(data_len as u16).to_le_bytes());
        out.extend_from_slice(&self.data[..data_len]);
        MtFrame::areq(MtSubsys::Af, af_cmd::INCOMING_MSG_EXT, out)
    }
}

// ---------------------------------------------------------------------------
// ZDO commands
// ---------------------------------------------------------------------------

/// `ZDO_STARTUP_FROM_APP` request (`SREQ 0x25 0x40`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZdoStartupFromAppReq {
    pub start_delay: u16,
}

impl ZdoStartupFromAppReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            start_delay: r.read_u16()?,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::STARTUP_FROM_APP,
            self.start_delay.to_le_bytes().to_vec(),
        )
    }
}

/// `ZDO_STATE_CHANGE_IND` (`AREQ 0x45 0xC0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZdoStateChangeInd {
    pub state: u8,
}

impl ZdoStateChangeInd {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            state: r.read_u8()?,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        MtFrame::areq(MtSubsys::Zdo, zdo_cmd::STATE_CHANGE_IND, vec![self.state])
    }
}

/// `ZDO_EXT_NWK_INFO` response (`SRSP 0x65 0x50`, 24 bytes).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZdoExtNwkInfoRsp {
    pub short_addr: u16,
    pub dev_state: u8,
    pub pan_id: u16,
    pub parent_addr: u16,
    pub extended_pan_id: [u8; 8],
    pub extended_parent_addr: [u8; 8],
    pub channel: u8,
}

impl ZdoExtNwkInfoRsp {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            short_addr: r.read_u16()?,
            dev_state: r.read_u8()?,
            pan_id: r.read_u16()?,
            parent_addr: r.read_u16()?,
            extended_pan_id: r.read_array::<8>()?,
            extended_parent_addr: r.read_array::<8>()?,
            channel: r.read_u8()?,
        })
    }

    /// Encode payload into a fixed 24-byte stack buffer.
    #[inline]
    pub fn to_payload(&self) -> [u8; 24] {
        let mut out = [0u8; 24];
        out[0..2].copy_from_slice(&self.short_addr.to_le_bytes());
        out[2] = self.dev_state;
        out[3..5].copy_from_slice(&self.pan_id.to_le_bytes());
        out[5..7].copy_from_slice(&self.parent_addr.to_le_bytes());
        out[7..15].copy_from_slice(&self.extended_pan_id);
        out[15..23].copy_from_slice(&self.extended_parent_addr);
        out[23] = self.channel;
        out
    }

    pub fn to_frame(&self) -> MtFrame {
        MtFrame::srsp(
            MtSubsys::Zdo,
            zdo_cmd::EXT_NWK_INFO,
            self.to_payload().to_vec(),
        )
    }
}

/// `ZDO_EXT_FIND_GROUP` request (`SREQ 0x25 0x4A`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZdoExtFindGroupReq {
    pub endpoint: u8,
    pub group_id: u16,
}

impl ZdoExtFindGroupReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            endpoint: r.read_u8()?,
            group_id: r.read_u16()?,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        let mut out = Vec::with_capacity(3);
        out.push(self.endpoint);
        out.extend_from_slice(&self.group_id.to_le_bytes());
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_FIND_GROUP, out)
    }
}

/// `ZDO_EXT_FIND_GROUP` response (`SRSP 0x65 0x4A`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZdoExtFindGroupRsp {
    pub status: u8,
    pub group_id: u16,
    pub group_name: Vec<u8>,
}

impl ZdoExtFindGroupRsp {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        let status = r.read_u8()?;
        let group_id = r.read_u16()?;
        let name_len = usize::from(r.read_u8()?);
        let group_name = r.read_bytes(name_len)?.to_vec();
        Ok(Self {
            status,
            group_id,
            group_name,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        let len = self.group_name.len().min(255);
        let mut out = Vec::with_capacity(4 + len);
        out.push(self.status);
        out.extend_from_slice(&self.group_id.to_le_bytes());
        out.push(len as u8);
        out.extend_from_slice(&self.group_name[..len]);
        MtFrame::srsp(MtSubsys::Zdo, zdo_cmd::EXT_FIND_GROUP, out)
    }
}

/// `ZDO_EXT_ADD_GROUP` request (`SREQ 0x25 0x4B`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZdoExtAddGroupReq {
    pub endpoint: u8,
    pub group_id: u16,
    pub group_name: Vec<u8>,
}

impl ZdoExtAddGroupReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        let endpoint = r.read_u8()?;
        let group_id = r.read_u16()?;
        let name_len = usize::from(r.read_u8()?);
        let group_name = r.read_bytes(name_len)?.to_vec();
        Ok(Self {
            endpoint,
            group_id,
            group_name,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        let len = self.group_name.len().min(255);
        let mut out = Vec::with_capacity(4 + len);
        out.push(self.endpoint);
        out.extend_from_slice(&self.group_id.to_le_bytes());
        out.push(len as u8);
        out.extend_from_slice(&self.group_name[..len]);
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_ADD_GROUP, out)
    }
}

/// `ZDO_EXT_REMOVE_GROUP` request (`SREQ 0x25 0x47`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZdoExtRemoveGroupReq {
    pub endpoint: u8,
    pub group_id: u16,
}

impl ZdoExtRemoveGroupReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            endpoint: r.read_u8()?,
            group_id: r.read_u16()?,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        let mut out = Vec::with_capacity(3);
        out.push(self.endpoint);
        out.extend_from_slice(&self.group_id.to_le_bytes());
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_REMOVE_GROUP, out)
    }
}

/// `ZDO_MSG_CB_REGISTER` request (`SREQ 0x25 0x3E`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZdoMsgCbRegisterReq {
    pub cluster_id: u16,
}

impl ZdoMsgCbRegisterReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            cluster_id: r.read_u16()?,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::MSG_CB_REGISTER,
            self.cluster_id.to_le_bytes().to_vec(),
        )
    }
}

/// Borrowed encode/decode view of `ZDO_MSG_CB_INCOMING` (`AREQ 0x45 0xFF`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZdoMsgCbIncomingRef<'a> {
    pub src_addr: u16,
    pub was_broadcast: u8,
    pub cluster_id: u16,
    pub security_use: u8,
    pub seq_num: u8,
    pub mac_dst_addr: u16,
    pub data: &'a [u8],
}

impl<'a> ZdoMsgCbIncomingRef<'a> {
    /// Wire payload length in bytes.
    #[inline]
    pub const fn payload_len(&self) -> usize {
        9 + self.data.len()
    }

    pub fn decode(payload: &'a [u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            src_addr: r.read_u16()?,
            was_broadcast: r.read_u8()?,
            cluster_id: r.read_u16()?,
            security_use: r.read_u8()?,
            seq_num: r.read_u8()?,
            mac_dst_addr: r.read_u16()?,
            data: r.read_rest(),
        })
    }

    /// Encode the `ZDO_MSG_CB_INCOMING` payload directly into `out`, returning bytes written.
    pub fn encode_payload_into(&self, out: &mut [u8]) -> Result<usize, FrameError> {
        let total = self.payload_len();
        if total > MAX_PAYLOAD_LEN {
            return Err(FrameError::PayloadTooLong(total));
        }
        if out.len() < total {
            return Err(FrameError::BufferTooSmall {
                required: total,
                available: out.len(),
            });
        }
        out[0..2].copy_from_slice(&self.src_addr.to_le_bytes());
        out[2] = self.was_broadcast;
        out[3..5].copy_from_slice(&self.cluster_id.to_le_bytes());
        out[5] = self.security_use;
        out[6] = self.seq_num;
        out[7..9].copy_from_slice(&self.mac_dst_addr.to_le_bytes());
        out[9..total].copy_from_slice(self.data);
        Ok(total)
    }

    pub fn to_owned(&self) -> ZdoMsgCbIncoming {
        ZdoMsgCbIncoming {
            src_addr: self.src_addr,
            was_broadcast: self.was_broadcast,
            cluster_id: self.cluster_id,
            security_use: self.security_use,
            seq_num: self.seq_num,
            mac_dst_addr: self.mac_dst_addr,
            data: self.data.to_vec(),
        }
    }
}

/// `ZDO_MSG_CB_INCOMING` (`AREQ 0x45 0xFF`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZdoMsgCbIncoming {
    pub src_addr: u16,
    pub was_broadcast: u8,
    pub cluster_id: u16,
    pub security_use: u8,
    pub seq_num: u8,
    pub mac_dst_addr: u16,
    pub data: Vec<u8>,
}

impl ZdoMsgCbIncoming {
    /// Borrow this message as a [`ZdoMsgCbIncomingRef`].
    #[inline]
    pub fn as_ref(&self) -> ZdoMsgCbIncomingRef<'_> {
        ZdoMsgCbIncomingRef {
            src_addr: self.src_addr,
            was_broadcast: self.was_broadcast,
            cluster_id: self.cluster_id,
            security_use: self.security_use,
            seq_num: self.seq_num,
            mac_dst_addr: self.mac_dst_addr,
            data: &self.data,
        }
    }

    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        ZdoMsgCbIncomingRef::decode(payload).map(|r| r.to_owned())
    }

    pub fn to_frame(&self) -> MtFrame {
        let view = self.as_ref();
        let total = view.payload_len();
        if total <= MAX_PAYLOAD_LEN {
            let mut out = vec![0u8; total];
            if let Ok(n) = view.encode_payload_into(&mut out) {
                out.truncate(n);
                return MtFrame::areq(MtSubsys::Zdo, zdo_cmd::MSG_CB_INCOMING, out);
            }
        }
        let mut out = Vec::with_capacity(total);
        out.extend_from_slice(&self.src_addr.to_le_bytes());
        out.push(self.was_broadcast);
        out.extend_from_slice(&self.cluster_id.to_le_bytes());
        out.push(self.security_use);
        out.push(self.seq_num);
        out.extend_from_slice(&self.mac_dst_addr.to_le_bytes());
        out.extend_from_slice(&self.data);
        MtFrame::areq(MtSubsys::Zdo, zdo_cmd::MSG_CB_INCOMING, out)
    }
}

/// `ZDO_MGMT_PERMIT_JOIN_REQ` (`SREQ 0x25 0x36`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZdoMgmtPermitJoinReq {
    pub addr_mode: u8,
    pub dst_addr: u16,
    pub duration: u8,
    pub tc_significance: u8,
}

impl ZdoMgmtPermitJoinReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            addr_mode: r.read_u8()?,
            dst_addr: r.read_u16()?,
            duration: r.read_u8()?,
            tc_significance: r.read_u8()?,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        let mut out = Vec::with_capacity(5);
        out.push(self.addr_mode);
        out.extend_from_slice(&self.dst_addr.to_le_bytes());
        out.push(self.duration);
        out.push(self.tc_significance);
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_PERMIT_JOIN_REQ, out)
    }
}

/// `ZDO_MGMT_PERMIT_JOIN_RSP` (`AREQ 0x45 0xB6`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZdoMgmtPermitJoinRsp {
    pub src_addr: u16,
    pub status: u8,
}

impl ZdoMgmtPermitJoinRsp {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            src_addr: r.read_u16()?,
            status: r.read_u8()?,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        let mut out = Vec::with_capacity(3);
        out.extend_from_slice(&self.src_addr.to_le_bytes());
        out.push(self.status);
        MtFrame::areq(MtSubsys::Zdo, zdo_cmd::MGMT_PERMIT_JOIN_RSP, out)
    }
}

/// `ZDO_END_DEVICE_ANNCE_IND` (`AREQ 0x45 0xC1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZdoEndDeviceAnnceInd {
    pub src_addr: u16,
    pub nwk_addr: u16,
    pub ieee_addr: [u8; 8],
    pub capabilities: u8,
}

impl ZdoEndDeviceAnnceInd {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            src_addr: r.read_u16()?,
            nwk_addr: r.read_u16()?,
            ieee_addr: r.read_array::<8>()?,
            capabilities: r.read_u8()?,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        let mut out = Vec::with_capacity(13);
        out.extend_from_slice(&self.src_addr.to_le_bytes());
        out.extend_from_slice(&self.nwk_addr.to_le_bytes());
        out.extend_from_slice(&self.ieee_addr);
        out.push(self.capabilities);
        MtFrame::areq(MtSubsys::Zdo, zdo_cmd::END_DEVICE_ANNCE_IND, out)
    }
}

/// `ZDO_SRC_RTG_IND` (`AREQ 0x45 0xC4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZdoSrcRtgInd {
    pub dst_addr: u16,
    pub relay_list: Vec<u16>,
}

impl ZdoSrcRtgInd {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        let dst_addr = r.read_u16()?;
        let count = usize::from(r.read_u8()?);
        if r.remaining() < count * 2 {
            return Err(CodecError::Truncated);
        }
        let mut relay_list = Vec::with_capacity(count);
        for _ in 0..count {
            relay_list.push(r.read_u16()?);
        }
        Ok(Self {
            dst_addr,
            relay_list,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        let relay_len = self.relay_list.len().min(255);
        let mut out = Vec::with_capacity(3 + relay_len * 2);
        out.extend_from_slice(&self.dst_addr.to_le_bytes());
        out.push(relay_len as u8);
        for hop in &self.relay_list[..relay_len] {
            out.extend_from_slice(&hop.to_le_bytes());
        }
        MtFrame::areq(MtSubsys::Zdo, zdo_cmd::SRC_RTG_IND, out)
    }
}

/// `ZDO_LEAVE_IND` (`AREQ 0x45 0xC9`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZdoLeaveInd {
    pub src_addr: u16,
    pub ext_addr: [u8; 8],
    pub request: u8,
    pub remove: u8,
    pub rejoin: u8,
}

impl ZdoLeaveInd {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            src_addr: r.read_u16()?,
            ext_addr: r.read_array::<8>()?,
            request: r.read_u8()?,
            remove: r.read_u8()?,
            rejoin: r.read_u8()?,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        let mut out = Vec::with_capacity(13);
        out.extend_from_slice(&self.src_addr.to_le_bytes());
        out.extend_from_slice(&self.ext_addr);
        out.push(self.request);
        out.push(self.remove);
        out.push(self.rejoin);
        MtFrame::areq(MtSubsys::Zdo, zdo_cmd::LEAVE_IND, out)
    }
}

/// `ZDO_TC_DEV_IND` (`AREQ 0x45 0xCA`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZdoTcDevInd {
    pub src_nwk_addr: u16,
    pub ext_addr: [u8; 8],
    pub parent_addr: u16,
}

impl ZdoTcDevInd {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            src_nwk_addr: r.read_u16()?,
            ext_addr: r.read_array::<8>()?,
            parent_addr: r.read_u16()?,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        let mut out = Vec::with_capacity(12);
        out.extend_from_slice(&self.src_nwk_addr.to_le_bytes());
        out.extend_from_slice(&self.ext_addr);
        out.extend_from_slice(&self.parent_addr.to_le_bytes());
        MtFrame::areq(MtSubsys::Zdo, zdo_cmd::TC_DEV_IND, out)
    }
}

/// `ZDO_PERMIT_JOIN_IND` (`AREQ 0x45 0xCB`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ZdoPermitJoinInd {
    pub duration: u8,
}

impl ZdoPermitJoinInd {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            duration: r.read_u8()?,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        MtFrame::areq(MtSubsys::Zdo, zdo_cmd::PERMIT_JOIN_IND, vec![self.duration])
    }
}

// ---------------------------------------------------------------------------
// UTIL commands
// ---------------------------------------------------------------------------

/// `UTIL_GET_DEVICE_INFO` response (`SRSP 0x67 0x00`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UtilGetDeviceInfoRsp {
    pub status: u8,
    pub ieee_addr: [u8; 8],
    pub short_addr: u16,
    pub device_type: u8,
    pub device_state: u8,
    pub assoc_devices: Vec<u16>,
}

impl UtilGetDeviceInfoRsp {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        let status = r.read_u8()?;
        let ieee_addr = r.read_array::<8>()?;
        let short_addr = r.read_u16()?;
        let device_type = r.read_u8()?;
        let device_state = r.read_u8()?;
        let num_assoc = usize::from(r.read_u8()?);
        if r.remaining() < num_assoc * 2 {
            return Err(CodecError::Truncated);
        }
        let mut assoc_devices = Vec::with_capacity(num_assoc);
        for _ in 0..num_assoc {
            assoc_devices.push(r.read_u16()?);
        }
        Ok(Self {
            status,
            ieee_addr,
            short_addr,
            device_type,
            device_state,
            assoc_devices,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        let dev_len = self.assoc_devices.len().min(255);
        let mut out = Vec::with_capacity(14 + dev_len * 2);
        out.push(self.status);
        out.extend_from_slice(&self.ieee_addr);
        out.extend_from_slice(&self.short_addr.to_le_bytes());
        out.push(self.device_type);
        out.push(self.device_state);
        out.push(dev_len as u8);
        for dev in &self.assoc_devices[..dev_len] {
            out.extend_from_slice(&dev.to_le_bytes());
        }
        MtFrame::srsp(MtSubsys::Util, util_cmd::GET_DEVICE_INFO, out)
    }
}

/// `UTIL_GET_NV_INFO` response (`SRSP 0x67 0x01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UtilGetNvInfoRsp {
    pub status: u8,
    pub ieee_addr: [u8; 8],
    pub scan_channels: u32,
    pub pan_id: u16,
    pub security_level: u8,
    pub preconfig_key: [u8; 16],
}

impl UtilGetNvInfoRsp {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            status: r.read_u8()?,
            ieee_addr: r.read_array::<8>()?,
            scan_channels: r.read_u32()?,
            pan_id: r.read_u16()?,
            security_level: r.read_u8()?,
            preconfig_key: r.read_array::<16>()?,
        })
    }

    /// Encode payload into a fixed 32-byte stack buffer.
    #[inline]
    pub fn to_payload(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out[0] = self.status;
        out[1..9].copy_from_slice(&self.ieee_addr);
        out[9..13].copy_from_slice(&self.scan_channels.to_le_bytes());
        out[13..15].copy_from_slice(&self.pan_id.to_le_bytes());
        out[15] = self.security_level;
        out[16..32].copy_from_slice(&self.preconfig_key);
        out
    }

    pub fn to_frame(&self) -> MtFrame {
        MtFrame::srsp(
            MtSubsys::Util,
            util_cmd::GET_NV_INFO,
            self.to_payload().to_vec(),
        )
    }
}

/// `UTIL_ADDRMGR_EXT_ADDR_LOOKUP` request (`SREQ 0x27 0x40`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UtilAddrMgrExtAddrLookupReq {
    pub ext_addr: [u8; 8],
}

impl UtilAddrMgrExtAddrLookupReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            ext_addr: r.read_array::<8>()?,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        MtFrame::sreq(
            MtSubsys::Util,
            util_cmd::ADDRMGR_EXT_ADDR_LOOKUP,
            self.ext_addr.to_vec(),
        )
    }
}

/// `UTIL_LED_CONTROL` request (`SREQ 0x27 0x0A`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UtilLedControlReq {
    pub led_id: u8,
    pub mode: u8,
}

impl UtilLedControlReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            led_id: r.read_u8()?,
            mode: r.read_u8()?,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        MtFrame::sreq(
            MtSubsys::Util,
            util_cmd::LED_CONTROL,
            vec![self.led_id, self.mode],
        )
    }
}

/// `UTIL_ASSOC_FIND_DEVICE` request (`SREQ 0x27 0x49`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UtilAssocFindDeviceReq {
    pub number: u8,
}

impl UtilAssocFindDeviceReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            number: r.read_u8()?,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        MtFrame::sreq(
            MtSubsys::Util,
            util_cmd::ASSOC_FIND_DEVICE,
            vec![self.number],
        )
    }
}

/// `UTIL_ASSOC_FIND_DEVICE` response (`SRSP 0x67 0x49`, 28-byte unaligned `associated_devices_t`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UtilAssocFindDeviceRsp {
    pub short_addr: u16,
    pub addr_idx: u16,
    pub node_relation: u8,
    pub dev_status: u8,
    pub assoc_cnt: u8,
    pub age: u8,
    pub tx_counter: u8,
    pub tx_cost: u8,
    pub rx_lqi: u8,
    pub in_key_seq_num: u8,
    pub in_frm_cntr: u32,
    pub tx_failure: u16,
    pub end_dev_cfg: u8,
    pub device_timeout: u32,
    pub timeout_counter: u32,
    pub keepalive_rcv: u8,
}

impl UtilAssocFindDeviceRsp {
    /// Wire size of unaligned `associated_devices_t` (28 bytes).
    pub const WIRE_LEN: usize = 28;

    /// Empty/not-found sentinel (`short_addr = 0xFFFF`, `addr_idx = 0xFFFF`, `node_relation = 0xFF`).
    pub const fn not_found() -> Self {
        Self {
            short_addr: 0xFFFF,
            addr_idx: 0xFFFF,
            node_relation: 0xFF,
            dev_status: 0,
            assoc_cnt: 0,
            age: 0,
            tx_counter: 0,
            tx_cost: 0,
            rx_lqi: 0,
            in_key_seq_num: 0,
            in_frm_cntr: 0,
            tx_failure: 0,
            end_dev_cfg: 0,
            device_timeout: 0,
            timeout_counter: 0,
            keepalive_rcv: 0,
        }
    }

    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            short_addr: r.read_u16()?,
            addr_idx: r.read_u16()?,
            node_relation: r.read_u8()?,
            dev_status: r.read_u8()?,
            assoc_cnt: r.read_u8()?,
            age: r.read_u8()?,
            tx_counter: r.read_u8()?,
            tx_cost: r.read_u8()?,
            rx_lqi: r.read_u8()?,
            in_key_seq_num: r.read_u8()?,
            in_frm_cntr: r.read_u32()?,
            tx_failure: r.read_u16()?,
            end_dev_cfg: r.read_u8()?,
            device_timeout: r.read_u32()?,
            timeout_counter: r.read_u32()?,
            keepalive_rcv: r.read_u8()?,
        })
    }

    /// Encode payload into a fixed 28-byte stack buffer.
    #[inline]
    pub fn to_payload(&self) -> [u8; Self::WIRE_LEN] {
        let mut out = [0u8; Self::WIRE_LEN];
        out[0..2].copy_from_slice(&self.short_addr.to_le_bytes());
        out[2..4].copy_from_slice(&self.addr_idx.to_le_bytes());
        out[4] = self.node_relation;
        out[5] = self.dev_status;
        out[6] = self.assoc_cnt;
        out[7] = self.age;
        out[8] = self.tx_counter;
        out[9] = self.tx_cost;
        out[10] = self.rx_lqi;
        out[11] = self.in_key_seq_num;
        out[12..16].copy_from_slice(&self.in_frm_cntr.to_le_bytes());
        out[16..18].copy_from_slice(&self.tx_failure.to_le_bytes());
        out[18] = self.end_dev_cfg;
        out[19..23].copy_from_slice(&self.device_timeout.to_le_bytes());
        out[23..27].copy_from_slice(&self.timeout_counter.to_le_bytes());
        out[27] = self.keepalive_rcv;
        out
    }

    pub fn to_frame(&self) -> MtFrame {
        MtFrame::srsp(
            MtSubsys::Util,
            util_cmd::ASSOC_FIND_DEVICE,
            self.to_payload().to_vec(),
        )
    }
}

// ---------------------------------------------------------------------------
// APP_CNF commands
// ---------------------------------------------------------------------------

/// `APP_CNF_BDB_SET_CHANNEL` request (`SREQ 0x2F 0x08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppCnfBdbSetChannelReq {
    pub is_primary: bool,
    pub channel_mask: u32,
}

impl AppCnfBdbSetChannelReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        let is_primary = r.read_u8()? != 0;
        let channel_mask = r.read_u32()?;
        Ok(Self {
            is_primary,
            channel_mask,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        let mut out = Vec::with_capacity(5);
        out.push(u8::from(self.is_primary));
        out.extend_from_slice(&self.channel_mask.to_le_bytes());
        MtFrame::sreq(MtSubsys::AppCnf, app_cnf_cmd::BDB_SET_CHANNEL, out)
    }
}

/// `APP_CNF_BDB_START_COMMISSIONING` request (`SREQ 0x2F 0x05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppCnfBdbStartCommissioningReq {
    pub mode: u8,
}

impl AppCnfBdbStartCommissioningReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self { mode: r.read_u8()? })
    }

    pub fn to_frame(&self) -> MtFrame {
        MtFrame::sreq(
            MtSubsys::AppCnf,
            app_cnf_cmd::BDB_START_COMMISSIONING,
            vec![self.mode],
        )
    }
}

/// `APP_CNF_BDB_ADD_INSTALLCODE` request (`SREQ 0x2F 0x04`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppCnfBdbAddInstallCodeReq {
    /// `0x01` = 16-byte install code + 2-byte CRC, `0x02` = 16-byte derived key.
    pub install_code_format: u8,
    pub ieee_addr: [u8; 8],
    pub install_code: Vec<u8>,
}

impl AppCnfBdbAddInstallCodeReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        let install_code_format = r.read_u8()?;
        let ieee_addr = r.read_array::<8>()?;
        let install_code = r.read_rest().to_vec();
        if install_code.is_empty() {
            return Err(CodecError::Truncated);
        }
        Ok(Self {
            install_code_format,
            ieee_addr,
            install_code,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        let mut out = Vec::with_capacity(9 + self.install_code.len());
        out.push(self.install_code_format);
        out.extend_from_slice(&self.ieee_addr);
        out.extend_from_slice(&self.install_code);
        MtFrame::sreq(MtSubsys::AppCnf, app_cnf_cmd::BDB_ADD_INSTALLCODE, out)
    }
}

/// `APP_CNF_BDB_SET_TC_REQUIRE_KEY_EXCHANGE` request (`SREQ 0x2F 0x09`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppCnfBdbSetTcRequireKeyExchangeReq {
    pub require_key_exchange: bool,
}

impl AppCnfBdbSetTcRequireKeyExchangeReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            require_key_exchange: r.read_u8()? != 0,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        MtFrame::sreq(
            MtSubsys::AppCnf,
            app_cnf_cmd::BDB_SET_TC_REQUIRE_KEY_EXCHANGE,
            vec![u8::from(self.require_key_exchange)],
        )
    }
}

/// `APP_CNF_BDB_SET_JOIN_USES_INSTALL_CODE_KEY` request (`SREQ 0x2F 0x06`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppCnfBdbSetJoinUsesInstallCodeKeyReq {
    pub join_uses_install_code_key: bool,
}

impl AppCnfBdbSetJoinUsesInstallCodeKeyReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            join_uses_install_code_key: r.read_u8()? != 0,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        MtFrame::sreq(
            MtSubsys::AppCnf,
            app_cnf_cmd::BDB_SET_JOIN_USES_INSTALL_CODE_KEY,
            vec![u8::from(self.join_uses_install_code_key)],
        )
    }
}

/// `APP_CNF_BDB_COMMISSIONING_NOTIFICATION` indication (`AREQ 0x4F 0x80`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppCnfBdbCommissioningNotification {
    pub status: u8,
    pub commissioning_mode: u8,
    pub remaining_commissioning_modes: u8,
}

impl AppCnfBdbCommissioningNotification {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            status: r.read_u8()?,
            commissioning_mode: r.read_u8()?,
            remaining_commissioning_modes: r.read_u8()?,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        MtFrame::areq(
            MtSubsys::AppCnf,
            app_cnf_cmd::BDB_COMMISSIONING_NOTIFICATION,
            vec![
                self.status,
                self.commissioning_mode,
                self.remaining_commissioning_modes,
            ],
        )
    }
}

// ---------------------------------------------------------------------------
// SAPI commands
// ---------------------------------------------------------------------------

/// `SAPI_READ_CONFIGURATION` request (`SREQ 0x26 0x04`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SapiReadConfigurationReq {
    pub config_id: u8,
}

impl SapiReadConfigurationReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        Ok(Self {
            config_id: r.read_u8()?,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        MtFrame::sreq(
            MtSubsys::Sapi,
            sapi_cmd::READ_CONFIGURATION,
            vec![self.config_id],
        )
    }
}

/// `SAPI_READ_CONFIGURATION` response (`SRSP 0x66 0x04`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SapiReadConfigurationRsp {
    pub status: u8,
    pub config_id: u8,
    pub value: Vec<u8>,
}

impl SapiReadConfigurationRsp {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        let status = r.read_u8()?;
        let config_id = r.read_u8()?;
        let len = usize::from(r.read_u8()?);
        let value = r.read_bytes(len)?.to_vec();
        Ok(Self {
            status,
            config_id,
            value,
        })
    }

    pub fn to_frame(&self) -> MtFrame {
        let len = self.value.len().min(255);
        let mut out = Vec::with_capacity(3 + len);
        out.push(self.status);
        out.push(self.config_id);
        out.push(len as u8);
        out.extend_from_slice(&self.value[..len]);
        MtFrame::srsp(MtSubsys::Sapi, sapi_cmd::READ_CONFIGURATION, out)
    }
}

/// `SAPI_WRITE_CONFIGURATION` request (`SREQ 0x26 0x05`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SapiWriteConfigurationReq {
    pub config_id: u8,
    pub value: Vec<u8>,
}

impl SapiWriteConfigurationReq {
    pub fn decode(payload: &[u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        let config_id = r.read_u8()?;
        let len = usize::from(r.read_u8()?);
        let value = r.read_bytes(len)?.to_vec();
        Ok(Self { config_id, value })
    }

    pub fn to_frame(&self) -> MtFrame {
        let len = self.value.len().min(255);
        let mut out = Vec::with_capacity(2 + len);
        out.push(self.config_id);
        out.push(len as u8);
        out.extend_from_slice(&self.value[..len]);
        MtFrame::sreq(MtSubsys::Sapi, sapi_cmd::WRITE_CONFIGURATION, out)
    }
}

// ---------------------------------------------------------------------------
// GP (Green Power) commands
// ---------------------------------------------------------------------------

/// Borrowed encode/decode view of `GP_DATA_IND` (`AREQ 0x55 0x04`, `SWRA198` Rev 1.19 §3.14.2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GpDataIndRef<'a> {
    pub status: u8,
    pub rssi: i8,
    pub link_quality: u8,
    pub seq_num: u8,
    pub src_addr_mode: u8,
    pub src_pan_id: u16,
    pub src_addr: [u8; 8],
    pub frame_type: u8,
    pub app_id: u8,
    pub gpdf_sec_lvl: u8,
    pub gpdf_key_type: u8,
    pub auto_commissioning: u8,
    pub rx_after_tx: u8,
    pub src_id: u32,
    pub endpoint: u8,
    pub gpd_sec_frame_counter: u32,
    pub gpd_cmd_id: u8,
    pub gpd_asdu: &'a [u8],
    pub mic: u32,
}

impl<'a> GpDataIndRef<'a> {
    /// Fixed header length before `gpd_asdu` bytes (32 bytes, `SWRA198` Rev 1.19 §3.14.2.3).
    pub const HEADER_LEN: usize = 32;

    /// Trailing `MIC` field length in bytes (4 bytes).
    pub const TRAILER_LEN: usize = 4;

    /// Wire payload length in bytes (`36 + gpd_asdu.len()`).
    #[inline]
    pub const fn payload_len(&self) -> usize {
        Self::HEADER_LEN + self.gpd_asdu.len() + Self::TRAILER_LEN
    }

    pub fn decode(payload: &'a [u8]) -> Result<Self, CodecError> {
        let mut r = Reader::new(payload);
        let status = r.read_u8()?;
        let rssi = r.read_i8()?;
        let link_quality = r.read_u8()?;
        let seq_num = r.read_u8()?;
        let src_addr_mode = r.read_u8()?;
        let src_pan_id = r.read_u16()?;
        let src_addr = r.read_array::<8>()?;
        let frame_type = r.read_u8()?;
        let app_id = r.read_u8()?;
        let gpdf_sec_lvl = r.read_u8()?;
        let gpdf_key_type = r.read_u8()?;
        let auto_commissioning = r.read_u8()?;
        let rx_after_tx = r.read_u8()?;
        let src_id = r.read_u32()?;
        let endpoint = r.read_u8()?;
        let gpd_sec_frame_counter = r.read_u32()?;
        let gpd_cmd_id = r.read_u8()?;
        let gpd_asdu_len = usize::from(r.read_u8()?);
        let gpd_asdu = r.read_bytes(gpd_asdu_len)?;
        let mic = r.read_u32()?;
        Ok(Self {
            status,
            rssi,
            link_quality,
            seq_num,
            src_addr_mode,
            src_pan_id,
            src_addr,
            frame_type,
            app_id,
            gpdf_sec_lvl,
            gpdf_key_type,
            auto_commissioning,
            rx_after_tx,
            src_id,
            endpoint,
            gpd_sec_frame_counter,
            gpd_cmd_id,
            gpd_asdu,
            mic,
        })
    }

    /// Encode the `GP_DATA_IND` payload directly into `out`, returning bytes written.
    pub fn encode_payload_into(&self, out: &mut [u8]) -> Result<usize, FrameError> {
        let total = self.payload_len();
        if total > MAX_PAYLOAD_LEN {
            return Err(FrameError::PayloadTooLong(total));
        }
        if out.len() < total {
            return Err(FrameError::BufferTooSmall {
                required: total,
                available: out.len(),
            });
        }
        let asdu_end = Self::HEADER_LEN + self.gpd_asdu.len();
        out[0] = self.status;
        out[1] = self.rssi as u8;
        out[2] = self.link_quality;
        out[3] = self.seq_num;
        out[4] = self.src_addr_mode;
        out[5..7].copy_from_slice(&self.src_pan_id.to_le_bytes());
        out[7..15].copy_from_slice(&self.src_addr);
        out[15] = self.frame_type;
        out[16] = self.app_id;
        out[17] = self.gpdf_sec_lvl;
        out[18] = self.gpdf_key_type;
        out[19] = self.auto_commissioning;
        out[20] = self.rx_after_tx;
        out[21..25].copy_from_slice(&self.src_id.to_le_bytes());
        out[25] = self.endpoint;
        out[26..30].copy_from_slice(&self.gpd_sec_frame_counter.to_le_bytes());
        out[30] = self.gpd_cmd_id;
        out[31] = self.gpd_asdu.len() as u8;
        out[32..asdu_end].copy_from_slice(self.gpd_asdu);
        out[asdu_end..total].copy_from_slice(&self.mic.to_le_bytes());
        Ok(total)
    }

    pub fn to_frame(&self) -> MtFrame {
        let total = self.payload_len();
        if total <= MAX_PAYLOAD_LEN {
            let mut out = vec![0u8; total];
            if let Ok(n) = self.encode_payload_into(&mut out) {
                out.truncate(n);
                return MtFrame::areq(MtSubsys::Gp, gp_cmd::DATA_IND, out);
            }
        }
        let asdu_len = self.gpd_asdu.len().min(255);
        let mut out = Vec::with_capacity(Self::HEADER_LEN + asdu_len + Self::TRAILER_LEN);
        out.push(self.status);
        out.push(self.rssi as u8);
        out.push(self.link_quality);
        out.push(self.seq_num);
        out.push(self.src_addr_mode);
        out.extend_from_slice(&self.src_pan_id.to_le_bytes());
        out.extend_from_slice(&self.src_addr);
        out.push(self.frame_type);
        out.push(self.app_id);
        out.push(self.gpdf_sec_lvl);
        out.push(self.gpdf_key_type);
        out.push(self.auto_commissioning);
        out.push(self.rx_after_tx);
        out.extend_from_slice(&self.src_id.to_le_bytes());
        out.push(self.endpoint);
        out.extend_from_slice(&self.gpd_sec_frame_counter.to_le_bytes());
        out.push(self.gpd_cmd_id);
        out.push(asdu_len as u8);
        out.extend_from_slice(&self.gpd_asdu[..asdu_len]);
        out.extend_from_slice(&self.mic.to_le_bytes());
        MtFrame::areq(MtSubsys::Gp, gp_cmd::DATA_IND, out)
    }
}

/// Helper to build a single-byte status `SRSP`.
#[inline]
pub fn status_srsp(subsys: MtSubsys, cmd1: u8, status: u8) -> MtFrame {
    MtFrame::srsp(subsys, cmd1, vec![status])
}
