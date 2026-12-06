//! Stateful Z-Stack 3.x.0 ZNP server handling MT requests locally against
//! [`NvStore`] and emitting high-level [`ZnpAction`] events for the Zigbee host.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;

use crate::commands::*;
use crate::frame::{MtCmdType, MtFrame, MtSubsys};
use crate::nv::*;

/// Default IEEE 802.15.4 channel (channel 15 = `1 << 15`).
pub const DEFAULT_CHANNEL: u8 = 15;
/// Default channel mask (channel 15).
pub const DEFAULT_CHANNEL_MASK: u32 = 1u32 << DEFAULT_CHANNEL;
/// Default PAN ID (`0x1A62`, matching standard Zigbee coordinator defaults).
pub const DEFAULT_PAN_ID: u16 = 0x1A62;
/// Default TX power in dBm.
pub const DEFAULT_TX_POWER_DBM: i8 = 5;
/// Default security level (5 = ENC-MIC-32).
pub const DEFAULT_SECURITY_LEVEL: u8 = 0x05;

/// Registered Application Framework (AF) endpoint descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AfEndpoint {
    pub endpoint: u8,
    pub app_prof_id: u16,
    pub app_device_id: u16,
    pub app_dev_ver: u8,
    pub latency_req: u8,
    pub in_clusters: Vec<u16>,
    pub out_clusters: Vec<u16>,
}

/// Unified outgoing AF data request emitted to the host stack.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AfSendRequest {
    /// Destination address mode (`0x01` group, `0x02` short, `0x03` IEEE, `0x0F` broadcast).
    pub dst_addr_mode: u8,
    /// Destination address (for short/group modes, lower 2 bytes are LE `u16`).
    pub dst_addr: [u8; 8],
    pub dst_endpoint: u8,
    pub dst_pan_id: u16,
    pub src_endpoint: u8,
    pub cluster_id: u16,
    pub trans_id: u8,
    pub options: u8,
    pub radius: u8,
    /// Optional source-routing relay list (populated by `AF_DATA_REQUEST_SRC_RTG`).
    pub relay_list: Vec<u16>,
    pub data: Vec<u8>,
}

impl AfSendRequest {
    /// Convenience accessor for the 16-bit short/group destination address.
    #[inline]
    pub const fn dst_short_addr(&self) -> u16 {
        u16::from_le_bytes([self.dst_addr[0], self.dst_addr[1]])
    }
}

/// High-level action emitted by [`ZnpServer`] for the Zigbee host runtime to execute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZnpAction {
    /// Host requested a soft or hard coordinator reset.
    SoftReset { reset_type: u8 },
    /// Form or restore the Zigbee coordinator network.
    FormNetwork {
        channel_mask: u32,
        pan_id: u16,
        extended_pan_id: [u8; 8],
        network_key: Option<[u8; 16]>,
    },
    /// Open/start BDB network steering.
    StartNetworkSteering,
    /// Permit or close joining on coordinator or remote router.
    PermitJoin {
        addr_mode: u8,
        dst_addr: u16,
        duration: u8,
        tc_significance: u8,
    },
    /// Transmit an APS/AF data frame.
    SendAfData(AfSendRequest),
    /// Transmit a ZDO request payload (if bridged directly).
    SendZdo { cluster_id: u16, payload: Vec<u8> },
    /// Install a device-specific Trust Center link key / install code.
    AddInstallCode {
        format: u8,
        ieee_addr: [u8; 8],
        code: Vec<u8>,
    },
    /// Update radio transmit power in dBm.
    SetTxPower { dbm: i8 },
}

/// Result of handling one incoming [`MtFrame`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ZnpOutput {
    /// Outgoing MT `SRSP` and/or `AREQ` frames to send back over serial.
    pub responses: Vec<MtFrame>,
    /// High-level actions for the host Zigbee stack to execute.
    pub actions: Vec<ZnpAction>,
}

/// Stateful Z-Stack 3.x.0 ZNP protocol server.
#[derive(Debug, Clone)]
pub struct ZnpServer<N: NvStore> {
    nv: N,
    ieee_addr: [u8; 8],
    short_addr: u16,
    pan_id: u16,
    extended_pan_id: [u8; 8],
    channel: u8,
    primary_channel_mask: u32,
    secondary_channel_mask: u32,
    device_state: ZdoDeviceState,
    tx_power: i8,
    tc_require_key_exchange: bool,
    join_uses_install_code_key: bool,
    version: SysVersionRsp,
    capabilities: u16,
    endpoints: BTreeMap<u8, AfEndpoint>,
    zdo_callbacks: BTreeSet<u16>,
    addr_mgr: BTreeMap<u64, u16>,
    assoc_devices: Vec<u16>,
    groups: Vec<(u8, u16, Vec<u8>)>,
}

impl<N: NvStore> ZnpServer<N> {
    /// Construct a new `ZnpServer` with the given NV backend and coordinator IEEE address.
    pub fn new(mut nv: N, ieee_addr: [u8; 8]) -> Self {
        // Seed NV_EXTADDR if not already persisted (single lookup, zero-copy).
        let mut ext_buf = [0u8; 8];
        let persisted_ieee =
            match nv.get_into(NV_SYS_ID_OSAL, NV_EXTADDR, NV_OSAL_SUB_ID, &mut ext_buf) {
                Some(8) => ext_buf,
                Some(_) => ieee_addr,
                None => {
                    nv.set_osal(NV_EXTADDR, &ieee_addr);
                    ieee_addr
                }
            };
        // Pre-seed NV_NWKKEY (0x0082, 21 zero bytes) so Z2M AdapterNvMemory.init()
        // detects unaligned Z-Stack 3.x NV struct layout.
        if !nv.exists(NV_SYS_ID_OSAL, NV_NWKKEY, NV_OSAL_SUB_ID) {
            nv.set_osal(NV_NWKKEY, &[0u8; 21]);
        }

        let pan_id = nv
            .get_osal(NV_PANID)
            .and_then(|v| {
                if v.len() >= 2 {
                    Some(u16::from_le_bytes([v[0], v[1]]))
                } else {
                    None
                }
            })
            .unwrap_or(DEFAULT_PAN_ID);

        let extended_pan_id = nv
            .get_osal(NV_EXTENDED_PAN_ID)
            .and_then(|v| <[u8; 8]>::try_from(v.as_slice()).ok())
            .unwrap_or(persisted_ieee);

        let primary_channel_mask = nv
            .get_osal(NV_CHANLIST)
            .and_then(|v| {
                if v.len() >= 4 {
                    Some(u32::from_le_bytes([v[0], v[1], v[2], v[3]]))
                } else {
                    None
                }
            })
            .unwrap_or(DEFAULT_CHANNEL_MASK);

        let channel = first_channel_from_mask(primary_channel_mask).unwrap_or(DEFAULT_CHANNEL);

        Self {
            nv,
            ieee_addr: persisted_ieee,
            short_addr: 0x0000,
            pan_id,
            extended_pan_id,
            channel,
            primary_channel_mask,
            secondary_channel_mask: 0,
            device_state: ZdoDeviceState::Hold,
            tx_power: DEFAULT_TX_POWER_DBM,
            tc_require_key_exchange: true,
            join_uses_install_code_key: false,
            version: SysVersionRsp::zstack_3x0_default(),
            capabilities: mt_cap::DEFAULT,
            endpoints: BTreeMap::new(),
            zdo_callbacks: BTreeSet::new(),
            addr_mgr: BTreeMap::new(),
            assoc_devices: Vec::new(),
            groups: Vec::new(),
        }
    }

    /// Borrow the underlying NV store.
    pub fn nv(&self) -> &N {
        &self.nv
    }

    /// Mutably borrow the underlying NV store.
    pub fn nv_mut(&mut self) -> &mut N {
        &mut self.nv
    }

    /// Current coordinator 64-bit IEEE address.
    #[inline]
    pub const fn ieee_addr(&self) -> [u8; 8] {
        self.ieee_addr
    }

    /// Current coordinator 16-bit short address.
    #[inline]
    pub const fn short_addr(&self) -> u16 {
        self.short_addr
    }

    /// Current PAN ID.
    #[inline]
    pub const fn pan_id(&self) -> u16 {
        self.pan_id
    }

    /// Current 64-bit Extended PAN ID.
    #[inline]
    pub const fn extended_pan_id(&self) -> [u8; 8] {
        self.extended_pan_id
    }

    /// Active IEEE 802.15.4 channel (11..=26).
    #[inline]
    pub const fn channel(&self) -> u8 {
        self.channel
    }

    /// Current ZDO device state.
    #[inline]
    pub const fn device_state(&self) -> ZdoDeviceState {
        self.device_state
    }

    /// Current TX power in dBm.
    #[inline]
    pub const fn tx_power(&self) -> i8 {
        self.tx_power
    }

    /// Whether Trust Center link key exchange is required.
    #[inline]
    pub const fn tc_require_key_exchange(&self) -> bool {
        self.tc_require_key_exchange
    }

    /// Map of currently registered AF endpoints.
    pub fn endpoints(&self) -> &BTreeMap<u8, AfEndpoint> {
        &self.endpoints
    }

    /// Set of ZDO cluster IDs registered via `ZDO_MSG_CB_REGISTER`.
    pub fn zdo_callbacks(&self) -> &BTreeSet<u16> {
        &self.zdo_callbacks
    }

    /// Override the reported `SYS_VERSION` response.
    pub fn set_version(&mut self, version: SysVersionRsp) {
        self.version = version;
    }

    /// Record or update an IEEE <-> short address mapping for `UTIL_ADDRMGR_EXT_ADDR_LOOKUP`.
    pub fn register_device_addr(&mut self, ieee_addr: [u8; 8], short_addr: u16) {
        self.addr_mgr
            .insert(u64::from_le_bytes(ieee_addr), short_addr);
        if short_addr != 0x0000 && !self.assoc_devices.contains(&short_addr) {
            self.assoc_devices.push(short_addr);
        }
    }

    /// Notify the ZNP server that the host stack has formed/restored the network.
    ///
    /// Transitions device state to [`ZdoDeviceState::ZbCoord`] and returns the
    /// `ZDO_STATE_CHANGE_IND(0x09)` and `APP_CNF_BDB_COMMISSIONING_NOTIFICATION`
    /// indication frames to send to the host.
    pub fn set_network_formed(
        &mut self,
        pan_id: u16,
        extended_pan_id: [u8; 8],
        channel: u8,
    ) -> Vec<MtFrame> {
        self.pan_id = pan_id;
        self.extended_pan_id = extended_pan_id;
        self.channel = channel;
        self.device_state = ZdoDeviceState::ZbCoord;

        let ieee_addr = self.ieee_addr;
        self.set_osal_if_changed(NV_EXTADDR, &ieee_addr);
        self.set_osal_if_changed(NV_PANID, &pan_id.to_le_bytes());
        self.set_osal_if_changed(NV_EXTENDED_PAN_ID, &extended_pan_id);
        self.set_osal_if_changed(NV_BDBNODEISONANETWORK, &[0x01]);

        let security_level = self
            .nv
            .get_osal(NV_SECURITY_LEVEL)
            .and_then(|v| v.first().copied())
            .unwrap_or(DEFAULT_SECURITY_LEVEL);

        // Populate NV_NIB (0x0021) — 110-byte unaligned Z-Stack 3.x NIB.
        let nib = build_unaligned_nib(
            self.short_addr,
            self.ieee_addr,
            pan_id,
            extended_pan_id,
            channel,
            security_level,
        );
        self.set_osal_if_changed(NV_NIB, &nib);

        // Populate NV_NWK_ACTIVE_KEY_INFO (0x003A, 17 B) and NV_NWKKEY (0x0082, 21 B).
        let active_key = self
            .nv
            .get_osal(NV_PRECFGKEY)
            .and_then(|v| <[u8; 16]>::try_from(v.as_slice()).ok())
            .or_else(|| {
                self.nv.get_osal(NV_NWK_ACTIVE_KEY_INFO).and_then(|v| {
                    if v.len() >= 17 {
                        <[u8; 16]>::try_from(&v[1..17]).ok()
                    } else {
                        None
                    }
                })
            })
            .unwrap_or([0u8; 16]);
        let mut active_key_info = [0u8; 17];
        active_key_info[0] = 0x00; // keySeqNum
        active_key_info[1..17].copy_from_slice(&active_key);
        self.set_osal_if_changed(NV_NWK_ACTIVE_KEY_INFO, &active_key_info);
        self.set_osal_if_changed(NV_NWK_ALTERN_KEY_INFO, &active_key_info);

        let existing_fc = self
            .nv
            .get(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0)
            .and_then(|v| {
                if v.len() >= 4 {
                    Some(u32::from_le_bytes([v[0], v[1], v[2], v[3]]))
                } else {
                    None
                }
            })
            .unwrap_or(0);

        let mut nwk_key = [0u8; 21];
        nwk_key[0] = 0x00; // keySeqNum
        nwk_key[1..17].copy_from_slice(&active_key);
        nwk_key[17..21].copy_from_slice(&existing_fc.to_le_bytes());
        self.set_osal_if_changed(NV_NWKKEY, &nwk_key);

        // Populate EX_NWK_SEC_MATERIAL_TABLE (sys_id=1, item_id=7, sub_id=0, 12 B):
        // FrameCounter (u32 LE) + extendedPanID (8 B).
        let mut sec_mat = [0u8; 12];
        sec_mat[0..4].copy_from_slice(&existing_fc.to_le_bytes());
        sec_mat[4..12].copy_from_slice(&extended_pan_id);
        self.set_nv_if_changed(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0, &sec_mat);

        vec![
            ZdoStateChangeInd {
                state: ZdoDeviceState::ZbCoord.as_u8(),
            }
            .to_frame(),
            AppCnfBdbCommissioningNotification {
                status: ZnpStatus::Success.as_u8(),
                commissioning_mode: bdb_mode::NETWORK_FORMATION,
                remaining_commissioning_modes: 0,
            }
            .to_frame(),
        ]
    }

    /// Build `AF_DATA_CONFIRM` indication frame.
    pub fn build_af_data_confirm(&self, status: u8, endpoint: u8, trans_id: u8) -> MtFrame {
        AfDataConfirm {
            status,
            endpoint,
            trans_id,
        }
        .to_frame()
    }

    /// Build `AF_INCOMING_MSG` indication frame.
    pub fn build_af_incoming_msg(&self, msg: &AfIncomingMsg) -> MtFrame {
        msg.to_frame()
    }

    /// Build `AF_INCOMING_MSG_EXT` indication frame.
    pub fn build_af_incoming_msg_ext(&self, msg: &AfIncomingMsgExt) -> MtFrame {
        msg.to_frame()
    }

    /// Update state and build `ZDO_STATE_CHANGE_IND` indication frame.
    pub fn build_zdo_state_change_ind(&mut self, state: ZdoDeviceState) -> MtFrame {
        self.device_state = state;
        ZdoStateChangeInd {
            state: state.as_u8(),
        }
        .to_frame()
    }

    /// Record device address and build `ZDO_END_DEVICE_ANNCE_IND` frame.
    pub fn build_zdo_end_device_annce_ind(&mut self, ind: &ZdoEndDeviceAnnceInd) -> MtFrame {
        self.register_device_addr(ind.ieee_addr, ind.nwk_addr);
        ind.to_frame()
    }

    /// Record device address and build `ZDO_TC_DEV_IND` frame.
    pub fn build_zdo_tc_dev_ind(&mut self, ind: &ZdoTcDevInd) -> MtFrame {
        self.register_device_addr(ind.ext_addr, ind.src_nwk_addr);
        ind.to_frame()
    }

    /// Build `ZDO_LEAVE_IND` frame.
    pub fn build_zdo_leave_ind(&mut self, ind: &ZdoLeaveInd) -> MtFrame {
        if ind.rejoin == 0 {
            self.addr_mgr.remove(&u64::from_le_bytes(ind.ext_addr));
            self.assoc_devices.retain(|&a| a != ind.src_addr);
        }
        ind.to_frame()
    }

    /// Build `ZDO_PERMIT_JOIN_IND` frame.
    pub fn build_zdo_permit_join_ind(&self, duration: u8) -> MtFrame {
        ZdoPermitJoinInd { duration }.to_frame()
    }

    /// Build `ZDO_MGMT_PERMIT_JOIN_RSP` frame.
    pub fn build_zdo_mgmt_permit_join_rsp(&self, src_addr: u16, status: u8) -> MtFrame {
        ZdoMgmtPermitJoinRsp { src_addr, status }.to_frame()
    }

    /// Build `ZDO_SRC_RTG_IND` frame.
    pub fn build_zdo_src_rtg_ind(&self, ind: &ZdoSrcRtgInd) -> MtFrame {
        ind.to_frame()
    }

    /// Build `ZDO_MSG_CB_INCOMING` frame if the host registered for `msg.cluster_id`
    /// (or wildcard `0xFFFF`).
    pub fn build_zdo_msg_cb_incoming(&self, msg: &ZdoMsgCbIncoming) -> Option<MtFrame> {
        if self.zdo_callbacks.contains(&msg.cluster_id) || self.zdo_callbacks.contains(&0xFFFF) {
            Some(msg.to_frame())
        } else {
            None
        }
    }

    /// Dispatch an incoming [`MtFrame`] and produce outgoing frames and host actions.
    pub fn handle_frame(&mut self, frame: &MtFrame) -> ZnpOutput {
        let mut out = ZnpOutput::default();
        match frame.subsys {
            MtSubsys::Sys => self.handle_sys(frame, &mut out),
            MtSubsys::Af => self.handle_af(frame, &mut out),
            MtSubsys::Zdo => self.handle_zdo(frame, &mut out),
            MtSubsys::Util => self.handle_util(frame, &mut out),
            MtSubsys::AppCnf => self.handle_app_cnf(frame, &mut out),
            MtSubsys::Sapi => self.handle_sapi(frame, &mut out),
            _ => {
                if frame.cmd_type == MtCmdType::Sreq {
                    out.responses.push(build_rpc_error(
                        rpc_err::SUBSYSTEM_NOT_SUPPORTED,
                        frame.cmd0(),
                        frame.cmd1,
                    ));
                }
            }
        }
        out
    }

    // -----------------------------------------------------------------------
    // SYS subsystem
    // -----------------------------------------------------------------------

    fn handle_sys(&mut self, frame: &MtFrame, out: &mut ZnpOutput) {
        match frame.cmd1 {
            sys_cmd::RESET_REQ => {
                let reset_type = SysResetReq::decode(&frame.payload)
                    .map(|r| r.reset_type)
                    .unwrap_or(0x01);

                // Honor NV_STARTUP_OPTION clear-state / clear-config bits if set.
                if let Some(opt) = self
                    .nv
                    .get_osal(NV_STARTUP_OPTION)
                    .and_then(|v| v.first().copied())
                {
                    if (opt & 0x03) != 0 {
                        self.nv.delete_osal(NV_BDBNODEISONANETWORK);
                        self.nv.set_osal(NV_STARTUP_OPTION, &[0x00]);
                    }
                }

                self.device_state = ZdoDeviceState::Hold;
                self.endpoints.clear();
                self.zdo_callbacks.clear();

                out.actions.push(ZnpAction::SoftReset { reset_type });
                out.responses.push(
                    SysResetInd {
                        reason: if reset_type == 0x00 { 0x00 } else { 0x01 },
                        transportrev: self.version.transportrev,
                        product: self.version.product,
                        majorrel: self.version.majorrel,
                        minorrel: self.version.minorrel,
                        hwrev: 0x00,
                    }
                    .to_frame(),
                );
            }
            sys_cmd::PING => {
                out.responses.push(
                    SysPingRsp {
                        capabilities: self.capabilities,
                    }
                    .to_frame(),
                );
            }
            sys_cmd::VERSION => {
                out.responses.push(self.version.to_frame());
            }
            sys_cmd::SET_EXTADDR => match SysSetExtAddrReq::decode(&frame.payload) {
                Ok(req) => {
                    self.ieee_addr = req.ext_addr;
                    self.set_osal_if_changed(NV_EXTADDR, &req.ext_addr);
                    out.responses.push(status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::SET_EXTADDR,
                        ZnpStatus::Success.as_u8(),
                    ));
                }
                Err(_) => {
                    out.responses.push(status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::SET_EXTADDR,
                        ZnpStatus::InvalidParam.as_u8(),
                    ));
                }
            },
            sys_cmd::GET_EXTADDR => {
                out.responses.push(
                    SysGetExtAddrRsp {
                        ext_addr: self.ieee_addr,
                    }
                    .to_frame(),
                );
            }
            sys_cmd::OSAL_NV_ITEM_INIT => match SysOsalNvItemInitReq::decode(&frame.payload) {
                Ok(req) => {
                    let status = if self.nv.exists(NV_SYS_ID_OSAL, req.id, NV_OSAL_SUB_ID) {
                        ZnpStatus::Success.as_u8()
                    } else {
                        let target_len = usize::from(req.item_len).max(req.init_data.len());
                        let mut buf = vec![0u8; target_len];
                        let copy_len = req.init_data.len().min(target_len);
                        buf[..copy_len].copy_from_slice(&req.init_data[..copy_len]);
                        self.nv.set_osal(req.id, &buf);
                        self.sync_from_osal_nv(req.id, &buf);
                        ZnpStatus::NvItemUninit.as_u8()
                    };
                    out.responses.push(status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::OSAL_NV_ITEM_INIT,
                        status,
                    ));
                }
                Err(_) => {
                    out.responses.push(status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::OSAL_NV_ITEM_INIT,
                        ZnpStatus::InvalidParam.as_u8(),
                    ));
                }
            },
            sys_cmd::OSAL_NV_READ => match SysOsalNvReadReq::decode(&frame.payload) {
                Ok(req) => {
                    let rsp = self.read_nv_slice(
                        NV_SYS_ID_OSAL,
                        req.id,
                        NV_OSAL_SUB_ID,
                        usize::from(req.offset),
                        None,
                    );
                    out.responses.push(rsp.to_frame(sys_cmd::OSAL_NV_READ));
                }
                Err(_) => {
                    out.responses.push(
                        SysNvReadRsp {
                            status: ZnpStatus::InvalidParam.as_u8(),
                            value: Vec::new(),
                        }
                        .to_frame(sys_cmd::OSAL_NV_READ),
                    );
                }
            },
            sys_cmd::OSAL_NV_WRITE => match SysOsalNvWriteReq::decode(&frame.payload) {
                Ok(req) => {
                    let status = self.write_nv_slice(
                        NV_SYS_ID_OSAL,
                        req.id,
                        NV_OSAL_SUB_ID,
                        usize::from(req.offset),
                        &req.value,
                    );
                    out.responses
                        .push(status_srsp(MtSubsys::Sys, sys_cmd::OSAL_NV_WRITE, status));
                }
                Err(_) => {
                    out.responses.push(status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::OSAL_NV_WRITE,
                        ZnpStatus::InvalidParam.as_u8(),
                    ));
                }
            },
            sys_cmd::OSAL_NV_DELETE => match SysOsalNvDeleteReq::decode(&frame.payload) {
                Ok(req) => {
                    let status = if self.nv.delete_osal(req.id) {
                        ZnpStatus::Success.as_u8()
                    } else {
                        ZnpStatus::NvOperFailed.as_u8()
                    };
                    out.responses
                        .push(status_srsp(MtSubsys::Sys, sys_cmd::OSAL_NV_DELETE, status));
                }
                Err(_) => {
                    out.responses.push(status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::OSAL_NV_DELETE,
                        ZnpStatus::InvalidParam.as_u8(),
                    ));
                }
            },
            sys_cmd::OSAL_NV_LENGTH => match SysOsalNvLengthReq::decode(&frame.payload) {
                Ok(req) => {
                    let len = self.nv.len_osal(req.id).unwrap_or(0).min(u16::MAX as usize) as u16;
                    out.responses.push(MtFrame::srsp(
                        MtSubsys::Sys,
                        sys_cmd::OSAL_NV_LENGTH,
                        len.to_le_bytes().to_vec(),
                    ));
                }
                Err(_) => {
                    out.responses.push(MtFrame::srsp(
                        MtSubsys::Sys,
                        sys_cmd::OSAL_NV_LENGTH,
                        0u16.to_le_bytes().to_vec(),
                    ));
                }
            },
            sys_cmd::OSAL_NV_READ_EXT => match SysOsalNvReadExtReq::decode(&frame.payload) {
                Ok(req) => {
                    let rsp = self.read_nv_slice(
                        NV_SYS_ID_OSAL,
                        req.id,
                        NV_OSAL_SUB_ID,
                        usize::from(req.offset),
                        None,
                    );
                    out.responses.push(rsp.to_frame(sys_cmd::OSAL_NV_READ_EXT));
                }
                Err(_) => {
                    out.responses.push(
                        SysNvReadRsp {
                            status: ZnpStatus::InvalidParam.as_u8(),
                            value: Vec::new(),
                        }
                        .to_frame(sys_cmd::OSAL_NV_READ_EXT),
                    );
                }
            },
            sys_cmd::OSAL_NV_WRITE_EXT => match SysOsalNvWriteExtReq::decode(&frame.payload) {
                Ok(req) => {
                    let status = self.write_nv_slice(
                        NV_SYS_ID_OSAL,
                        req.id,
                        NV_OSAL_SUB_ID,
                        usize::from(req.offset),
                        &req.value,
                    );
                    out.responses.push(status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::OSAL_NV_WRITE_EXT,
                        status,
                    ));
                }
                Err(_) => {
                    out.responses.push(status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::OSAL_NV_WRITE_EXT,
                        ZnpStatus::InvalidParam.as_u8(),
                    ));
                }
            },
            sys_cmd::STACK_TUNE => match SysStackTuneReq::decode(&frame.payload) {
                Ok(req) => {
                    if req.operation == 0x00 {
                        self.tx_power = req.value;
                        out.actions.push(ZnpAction::SetTxPower { dbm: req.value });
                    }
                    out.responses.push(MtFrame::srsp(
                        MtSubsys::Sys,
                        sys_cmd::STACK_TUNE,
                        vec![req.value as u8],
                    ));
                }
                Err(_) => {
                    out.responses.push(MtFrame::srsp(
                        MtSubsys::Sys,
                        sys_cmd::STACK_TUNE,
                        vec![self.tx_power as u8],
                    ));
                }
            },
            sys_cmd::SET_TX_POWER => match SysSetTxPowerReq::decode(&frame.payload) {
                Ok(req) => {
                    self.tx_power = req.tx_power;
                    out.actions
                        .push(ZnpAction::SetTxPower { dbm: req.tx_power });
                    out.responses.push(status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::SET_TX_POWER,
                        ZnpStatus::Success.as_u8(),
                    ));
                }
                Err(_) => {
                    out.responses.push(status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::SET_TX_POWER,
                        ZnpStatus::InvalidParam.as_u8(),
                    ));
                }
            },
            sys_cmd::NV_CREATE => match SysNvCreateReq::decode(&frame.payload) {
                Ok(req) => {
                    let status = if self.nv.exists(req.sys_id, req.item_id, req.sub_id) {
                        ZnpStatus::Failure.as_u8()
                    } else {
                        let len = (req.length as usize).min(4096);
                        let zeros = vec![0u8; len];
                        self.nv.set(req.sys_id, req.item_id, req.sub_id, &zeros);
                        ZnpStatus::Success.as_u8()
                    };
                    out.responses
                        .push(status_srsp(MtSubsys::Sys, sys_cmd::NV_CREATE, status));
                }
                Err(_) => {
                    out.responses.push(status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::NV_CREATE,
                        ZnpStatus::InvalidParam.as_u8(),
                    ));
                }
            },
            sys_cmd::NV_DELETE => match SysNvKeyReq::decode(&frame.payload) {
                Ok(req) => {
                    let status = if self.nv.delete(req.sys_id, req.item_id, req.sub_id) {
                        ZnpStatus::Success.as_u8()
                    } else {
                        ZnpStatus::NvOperFailed.as_u8()
                    };
                    out.responses
                        .push(status_srsp(MtSubsys::Sys, sys_cmd::NV_DELETE, status));
                }
                Err(_) => {
                    out.responses.push(status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::NV_DELETE,
                        ZnpStatus::InvalidParam.as_u8(),
                    ));
                }
            },
            sys_cmd::NV_LENGTH => match SysNvKeyReq::decode(&frame.payload) {
                Ok(req) => {
                    let len = self
                        .nv
                        .len(req.sys_id, req.item_id, req.sub_id)
                        .unwrap_or(0) as u32;
                    out.responses.push(MtFrame::srsp(
                        MtSubsys::Sys,
                        sys_cmd::NV_LENGTH,
                        len.to_le_bytes().to_vec(),
                    ));
                }
                Err(_) => {
                    out.responses.push(MtFrame::srsp(
                        MtSubsys::Sys,
                        sys_cmd::NV_LENGTH,
                        0u32.to_le_bytes().to_vec(),
                    ));
                }
            },
            sys_cmd::NV_READ => match SysNvReadReq::decode(&frame.payload) {
                Ok(req) => {
                    let rsp = self.read_nv_slice(
                        req.sys_id,
                        req.item_id,
                        req.sub_id,
                        usize::from(req.offset),
                        Some(usize::from(req.len)),
                    );
                    out.responses.push(rsp.to_frame(sys_cmd::NV_READ));
                }
                Err(_) => {
                    out.responses.push(
                        SysNvReadRsp {
                            status: ZnpStatus::InvalidParam.as_u8(),
                            value: Vec::new(),
                        }
                        .to_frame(sys_cmd::NV_READ),
                    );
                }
            },
            sys_cmd::NV_WRITE => match SysNvWriteReq::decode(&frame.payload) {
                Ok(req) => {
                    let status = self.write_nv_slice(
                        req.sys_id,
                        req.item_id,
                        req.sub_id,
                        usize::from(req.offset),
                        &req.value,
                    );
                    out.responses
                        .push(status_srsp(MtSubsys::Sys, sys_cmd::NV_WRITE, status));
                }
                Err(_) => {
                    out.responses.push(status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::NV_WRITE,
                        ZnpStatus::InvalidParam.as_u8(),
                    ));
                }
            },
            sys_cmd::NV_UPDATE => match SysNvUpdateReq::decode(&frame.payload) {
                Ok(req) => {
                    self.set_nv_if_changed(req.sys_id, req.item_id, req.sub_id, &req.value);
                    if req.sys_id == NV_SYS_ID_OSAL && req.sub_id == NV_OSAL_SUB_ID {
                        self.sync_from_osal_nv(req.item_id, &req.value);
                    }
                    out.responses.push(status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::NV_UPDATE,
                        ZnpStatus::Success.as_u8(),
                    ));
                }
                Err(_) => {
                    out.responses.push(status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::NV_UPDATE,
                        ZnpStatus::InvalidParam.as_u8(),
                    ));
                }
            },
            _ => {
                if frame.cmd_type == MtCmdType::Sreq {
                    out.responses.push(build_rpc_error(
                        rpc_err::COMMAND_ID_NOT_SUPPORTED,
                        frame.cmd0(),
                        frame.cmd1,
                    ));
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // AF subsystem
    // -----------------------------------------------------------------------

    fn handle_af(&mut self, frame: &MtFrame, out: &mut ZnpOutput) {
        match frame.cmd1 {
            af_cmd::REGISTER => match AfRegisterReq::decode(&frame.payload) {
                Ok(req) => {
                    let status = if let alloc::collections::btree_map::Entry::Vacant(e) =
                        self.endpoints.entry(req.endpoint)
                    {
                        e.insert(AfEndpoint {
                            endpoint: req.endpoint,
                            app_prof_id: req.app_prof_id,
                            app_device_id: req.app_device_id,
                            app_dev_ver: req.app_dev_ver,
                            latency_req: req.latency_req,
                            in_clusters: req.in_clusters,
                            out_clusters: req.out_clusters,
                        });
                        ZnpStatus::Success.as_u8()
                    } else {
                        ZnpStatus::DuplicateEntry.as_u8()
                    };
                    out.responses
                        .push(status_srsp(MtSubsys::Af, af_cmd::REGISTER, status));
                }
                Err(_) => {
                    out.responses.push(status_srsp(
                        MtSubsys::Af,
                        af_cmd::REGISTER,
                        ZnpStatus::InvalidParam.as_u8(),
                    ));
                }
            },
            af_cmd::DELETE => match AfDeleteReq::decode(&frame.payload) {
                Ok(req) => {
                    let status = if self.endpoints.remove(&req.endpoint).is_some() {
                        ZnpStatus::Success.as_u8()
                    } else {
                        ZnpStatus::Failure.as_u8()
                    };
                    out.responses
                        .push(status_srsp(MtSubsys::Af, af_cmd::DELETE, status));
                }
                Err(_) => {
                    out.responses.push(status_srsp(
                        MtSubsys::Af,
                        af_cmd::DELETE,
                        ZnpStatus::InvalidParam.as_u8(),
                    ));
                }
            },
            af_cmd::DATA_REQUEST => match AfDataRequest::decode(&frame.payload) {
                Ok(req) => {
                    let mut dst_addr = [0u8; 8];
                    dst_addr[0..2].copy_from_slice(&req.dst_addr.to_le_bytes());
                    out.actions.push(ZnpAction::SendAfData(AfSendRequest {
                        dst_addr_mode: 0x02,
                        dst_addr,
                        dst_endpoint: req.dst_endpoint,
                        dst_pan_id: self.pan_id,
                        src_endpoint: req.src_endpoint,
                        cluster_id: req.cluster_id,
                        trans_id: req.trans_id,
                        options: req.options,
                        radius: req.radius,
                        relay_list: Vec::new(),
                        data: req.data,
                    }));
                    out.responses.push(status_srsp(
                        MtSubsys::Af,
                        af_cmd::DATA_REQUEST,
                        ZnpStatus::Success.as_u8(),
                    ));
                }
                Err(_) => {
                    out.responses.push(status_srsp(
                        MtSubsys::Af,
                        af_cmd::DATA_REQUEST,
                        ZnpStatus::InvalidParam.as_u8(),
                    ));
                }
            },
            af_cmd::DATA_REQUEST_EXT => match AfDataRequestExt::decode(&frame.payload) {
                Ok(req) => {
                    out.actions.push(ZnpAction::SendAfData(AfSendRequest {
                        dst_addr_mode: req.dst_addr_mode,
                        dst_addr: req.dst_addr,
                        dst_endpoint: req.dst_endpoint,
                        dst_pan_id: req.dst_pan_id,
                        src_endpoint: req.src_endpoint,
                        cluster_id: req.cluster_id,
                        trans_id: req.trans_id,
                        options: req.options,
                        radius: req.radius,
                        relay_list: Vec::new(),
                        data: req.data,
                    }));
                    out.responses.push(status_srsp(
                        MtSubsys::Af,
                        af_cmd::DATA_REQUEST_EXT,
                        ZnpStatus::Success.as_u8(),
                    ));
                }
                Err(_) => {
                    out.responses.push(status_srsp(
                        MtSubsys::Af,
                        af_cmd::DATA_REQUEST_EXT,
                        ZnpStatus::InvalidParam.as_u8(),
                    ));
                }
            },
            af_cmd::DATA_REQUEST_SRC_RTG => match AfDataRequestSrcRtg::decode(&frame.payload) {
                Ok(req) => {
                    let mut dst_addr = [0u8; 8];
                    dst_addr[0..2].copy_from_slice(&req.dst_addr.to_le_bytes());
                    out.actions.push(ZnpAction::SendAfData(AfSendRequest {
                        dst_addr_mode: 0x02,
                        dst_addr,
                        dst_endpoint: req.dst_endpoint,
                        dst_pan_id: self.pan_id,
                        src_endpoint: req.src_endpoint,
                        cluster_id: req.cluster_id,
                        trans_id: req.trans_id,
                        options: req.options,
                        radius: req.radius,
                        relay_list: req.relay_list,
                        data: req.data,
                    }));
                    out.responses.push(status_srsp(
                        MtSubsys::Af,
                        af_cmd::DATA_REQUEST_SRC_RTG,
                        ZnpStatus::Success.as_u8(),
                    ));
                }
                Err(_) => {
                    out.responses.push(status_srsp(
                        MtSubsys::Af,
                        af_cmd::DATA_REQUEST_SRC_RTG,
                        ZnpStatus::InvalidParam.as_u8(),
                    ));
                }
            },
            _ => {
                if frame.cmd_type == MtCmdType::Sreq {
                    out.responses.push(build_rpc_error(
                        rpc_err::COMMAND_ID_NOT_SUPPORTED,
                        frame.cmd0(),
                        frame.cmd1,
                    ));
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // ZDO subsystem
    // -----------------------------------------------------------------------

    fn handle_zdo(&mut self, frame: &MtFrame, out: &mut ZnpOutput) {
        match frame.cmd1 {
            zdo_cmd::STARTUP_FROM_APP => match ZdoStartupFromAppReq::decode(&frame.payload) {
                Ok(_) => {
                    let restored = self
                        .nv
                        .get_osal(NV_BDBNODEISONANETWORK)
                        .and_then(|v| v.first().copied())
                        .unwrap_or(0)
                        != 0;
                    self.device_state = ZdoDeviceState::CoordStarting;
                    out.actions.push(self.build_form_network_action());
                    // 0x00 = RestoredNetworkState, 0x01 = NewNetworkState.
                    let status = if restored { 0x00 } else { 0x01 };
                    out.responses.push(status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::STARTUP_FROM_APP,
                        status,
                    ));
                }
                Err(_) => {
                    out.responses.push(status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::STARTUP_FROM_APP,
                        ZnpStatus::InvalidParam.as_u8(),
                    ));
                }
            },
            zdo_cmd::ACTIVE_EP_REQ => {
                out.responses.push(status_srsp(
                    MtSubsys::Zdo,
                    zdo_cmd::ACTIVE_EP_REQ,
                    ZnpStatus::Success.as_u8(),
                ));
                let dst_addr = if frame.payload.len() >= 2 {
                    u16::from_le_bytes([frame.payload[0], frame.payload[1]])
                } else {
                    0xFFFF
                };
                if dst_addr == self.short_addr {
                    let mut p = Vec::with_capacity(6 + self.endpoints.len());
                    p.extend_from_slice(&self.short_addr.to_le_bytes()); // srcaddr
                    p.push(ZnpStatus::Success.as_u8()); // status
                    p.extend_from_slice(&self.short_addr.to_le_bytes()); // nwkaddr
                    p.push(self.endpoints.len().min(255) as u8); // activeepcount
                    for &ep in self.endpoints.keys().take(255) {
                        p.push(ep);
                    }
                    out.responses.push(MtFrame::new(
                        MtCmdType::Areq,
                        MtSubsys::Zdo,
                        zdo_cmd::ACTIVE_EP_RSP,
                        p,
                    ));
                } else {
                    out.actions.push(ZnpAction::SendZdo {
                        cluster_id: u16::from(frame.cmd1),
                        payload: frame.payload.clone(),
                    });
                }
            }
            zdo_cmd::NODE_DESC_REQ => {
                out.responses.push(status_srsp(
                    MtSubsys::Zdo,
                    zdo_cmd::NODE_DESC_REQ,
                    ZnpStatus::Success.as_u8(),
                ));
                let dst_addr = if frame.payload.len() >= 2 {
                    u16::from_le_bytes([frame.payload[0], frame.payload[1]])
                } else {
                    0xFFFF
                };
                if dst_addr == self.short_addr {
                    let mut p = Vec::with_capacity(18);
                    p.extend_from_slice(&self.short_addr.to_le_bytes()); // srcaddr
                    p.push(ZnpStatus::Success.as_u8()); // status
                    p.extend_from_slice(&self.short_addr.to_le_bytes()); // nwkaddr
                    p.push(0x00); // logicaltype=Coordinator(0) | complex/user=0
                    p.push(0x40); // apsflags=0 | freqband=2.4GHz (bit 6)
                    p.push(0x8F); // maccapflags (Coordinator, FFD, mains, rxOn, allocAddr)
                    p.extend_from_slice(&0x0000u16.to_le_bytes()); // manufacturercode
                    p.push(0x50); // maxbuffersize (80)
                    p.extend_from_slice(&0x00A0u16.to_le_bytes()); // maxintransfersize (160)
                    p.extend_from_slice(&0x2C01u16.to_le_bytes()); // servermask (Primary TC | Stack Rev 22)
                    p.extend_from_slice(&0x00A0u16.to_le_bytes()); // maxouttransfersize (160)
                    p.push(0x00); // descriptorcap
                    out.responses.push(MtFrame::new(
                        MtCmdType::Areq,
                        MtSubsys::Zdo,
                        zdo_cmd::NODE_DESC_RSP,
                        p,
                    ));
                } else {
                    out.actions.push(ZnpAction::SendZdo {
                        cluster_id: u16::from(frame.cmd1),
                        payload: frame.payload.clone(),
                    });
                }
            }
            zdo_cmd::SIMPLE_DESC_REQ => {
                out.responses.push(status_srsp(
                    MtSubsys::Zdo,
                    zdo_cmd::SIMPLE_DESC_REQ,
                    ZnpStatus::Success.as_u8(),
                ));
                let dst_addr = if frame.payload.len() >= 2 {
                    u16::from_le_bytes([frame.payload[0], frame.payload[1]])
                } else {
                    0xFFFF
                };
                if dst_addr == self.short_addr && frame.payload.len() >= 5 {
                    let ep_id = frame.payload[4];
                    let mut p = Vec::new();
                    p.extend_from_slice(&self.short_addr.to_le_bytes()); // srcaddr
                    if let Some(ep) = self.endpoints.get(&ep_id) {
                        let desc_len = 8 + ep.in_clusters.len() * 2 + ep.out_clusters.len() * 2;
                        p.push(ZnpStatus::Success.as_u8()); // status
                        p.extend_from_slice(&self.short_addr.to_le_bytes()); // nwkaddr
                        p.push(desc_len.min(255) as u8); // len
                        p.push(ep.endpoint);
                        p.extend_from_slice(&ep.app_prof_id.to_le_bytes());
                        p.extend_from_slice(&ep.app_device_id.to_le_bytes());
                        p.push(ep.app_dev_ver);
                        p.push(ep.in_clusters.len().min(255) as u8);
                        for &c in &ep.in_clusters {
                            p.extend_from_slice(&c.to_le_bytes());
                        }
                        p.push(ep.out_clusters.len().min(255) as u8);
                        for &c in &ep.out_clusters {
                            p.extend_from_slice(&c.to_le_bytes());
                        }
                    } else {
                        p.push(0x82); // ZDO_INVALID_EP
                        p.extend_from_slice(&self.short_addr.to_le_bytes());
                        p.push(0);
                    }
                    out.responses.push(MtFrame::new(
                        MtCmdType::Areq,
                        MtSubsys::Zdo,
                        zdo_cmd::SIMPLE_DESC_RSP,
                        p,
                    ));
                } else {
                    out.actions.push(ZnpAction::SendZdo {
                        cluster_id: u16::from(frame.cmd1),
                        payload: frame.payload.clone(),
                    });
                }
            }
            zdo_cmd::NWK_ADDR_REQ
            | zdo_cmd::IEEE_ADDR_REQ
            | zdo_cmd::BIND_REQ
            | zdo_cmd::UNBIND_REQ
            | zdo_cmd::MGMT_LQI_REQ
            | zdo_cmd::MGMT_RTG_REQ
            | zdo_cmd::MGMT_BIND_REQ
            | zdo_cmd::MGMT_LEAVE_REQ
            | zdo_cmd::EXT_ROUTE_DISC
            | zdo_cmd::EXT_ROUTE_CHECK => {
                out.actions.push(ZnpAction::SendZdo {
                    cluster_id: u16::from(frame.cmd1),
                    payload: frame.payload.clone(),
                });
                out.responses.push(status_srsp(
                    MtSubsys::Zdo,
                    frame.cmd1,
                    ZnpStatus::Success.as_u8(),
                ));
            }
            zdo_cmd::EXT_FIND_GROUP => match ZdoExtFindGroupReq::decode(&frame.payload) {
                Ok(req) => {
                    let rsp = match self
                        .groups
                        .iter()
                        .find(|(ep, gid, _)| *ep == req.endpoint && *gid == req.group_id)
                    {
                        Some((_, _, name)) => ZdoExtFindGroupRsp {
                            status: ZnpStatus::Success.as_u8(),
                            group_id: req.group_id,
                            group_name: name.clone(),
                        },
                        None => ZdoExtFindGroupRsp {
                            status: ZnpStatus::Failure.as_u8(),
                            group_id: 0x0000,
                            group_name: Vec::new(),
                        },
                    };
                    out.responses.push(rsp.to_frame());
                }
                Err(_) => {
                    out.responses.push(
                        ZdoExtFindGroupRsp {
                            status: ZnpStatus::InvalidParam.as_u8(),
                            group_id: 0x0000,
                            group_name: Vec::new(),
                        }
                        .to_frame(),
                    );
                }
            },
            zdo_cmd::EXT_ADD_GROUP => match ZdoExtAddGroupReq::decode(&frame.payload) {
                Ok(req) => {
                    let status = if self
                        .groups
                        .iter()
                        .any(|(ep, gid, _)| *ep == req.endpoint && *gid == req.group_id)
                    {
                        ZnpStatus::DuplicateEntry.as_u8()
                    } else {
                        self.groups
                            .push((req.endpoint, req.group_id, req.group_name));
                        ZnpStatus::Success.as_u8()
                    };
                    out.responses
                        .push(status_srsp(MtSubsys::Zdo, zdo_cmd::EXT_ADD_GROUP, status));
                }
                Err(_) => {
                    out.responses.push(status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::EXT_ADD_GROUP,
                        ZnpStatus::InvalidParam.as_u8(),
                    ));
                }
            },
            zdo_cmd::EXT_REMOVE_GROUP => match ZdoExtRemoveGroupReq::decode(&frame.payload) {
                Ok(req) => {
                    let status = if let Some(pos) = self
                        .groups
                        .iter()
                        .position(|(ep, gid, _)| *ep == req.endpoint && *gid == req.group_id)
                    {
                        self.groups.swap_remove(pos);
                        ZnpStatus::Success.as_u8()
                    } else {
                        ZnpStatus::Failure.as_u8()
                    };
                    out.responses.push(status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::EXT_REMOVE_GROUP,
                        status,
                    ));
                }
                Err(_) => {
                    out.responses.push(status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::EXT_REMOVE_GROUP,
                        ZnpStatus::InvalidParam.as_u8(),
                    ));
                }
            },
            zdo_cmd::EXT_NWK_INFO => {
                out.responses.push(
                    ZdoExtNwkInfoRsp {
                        short_addr: self.short_addr,
                        dev_state: self.device_state.as_u8(),
                        pan_id: self.pan_id,
                        parent_addr: 0xFFFE,
                        extended_pan_id: self.extended_pan_id,
                        extended_parent_addr: [0u8; 8],
                        channel: self.channel,
                    }
                    .to_frame(),
                );
            }
            zdo_cmd::MSG_CB_REGISTER => match ZdoMsgCbRegisterReq::decode(&frame.payload) {
                Ok(req) => {
                    self.zdo_callbacks.insert(req.cluster_id);
                    out.responses.push(status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::MSG_CB_REGISTER,
                        ZnpStatus::Success.as_u8(),
                    ));
                }
                Err(_) => {
                    out.responses.push(status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::MSG_CB_REGISTER,
                        ZnpStatus::InvalidParam.as_u8(),
                    ));
                }
            },
            zdo_cmd::MGMT_PERMIT_JOIN_REQ => match ZdoMgmtPermitJoinReq::decode(&frame.payload) {
                Ok(req) => {
                    out.actions.push(ZnpAction::PermitJoin {
                        addr_mode: req.addr_mode,
                        dst_addr: req.dst_addr,
                        duration: req.duration,
                        tc_significance: req.tc_significance,
                    });
                    out.responses.push(status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::MGMT_PERMIT_JOIN_REQ,
                        ZnpStatus::Success.as_u8(),
                    ));
                }
                Err(_) => {
                    out.responses.push(status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::MGMT_PERMIT_JOIN_REQ,
                        ZnpStatus::InvalidParam.as_u8(),
                    ));
                }
            },
            _ => {
                if frame.cmd_type == MtCmdType::Sreq {
                    out.responses.push(build_rpc_error(
                        rpc_err::COMMAND_ID_NOT_SUPPORTED,
                        frame.cmd0(),
                        frame.cmd1,
                    ));
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // UTIL subsystem
    // -----------------------------------------------------------------------

    fn handle_util(&mut self, frame: &MtFrame, out: &mut ZnpOutput) {
        match frame.cmd1 {
            util_cmd::GET_DEVICE_INFO => {
                out.responses.push(
                    UtilGetDeviceInfoRsp {
                        status: ZnpStatus::Success.as_u8(),
                        ieee_addr: self.ieee_addr,
                        short_addr: self.short_addr,
                        device_type: 0x07, // Coordinator | Router | EndDevice capable
                        device_state: self.device_state.as_u8(),
                        assoc_devices: self.assoc_devices.clone(),
                    }
                    .to_frame(),
                );
            }
            util_cmd::GET_NV_INFO => {
                let security_level = self
                    .nv
                    .get_osal(NV_SECURITY_LEVEL)
                    .and_then(|v| v.first().copied())
                    .unwrap_or(DEFAULT_SECURITY_LEVEL);
                let preconfig_key = self
                    .nv
                    .get_osal(NV_PRECFGKEY)
                    .and_then(|v| <[u8; 16]>::try_from(v.as_slice()).ok())
                    .unwrap_or([0u8; 16]);
                out.responses.push(
                    UtilGetNvInfoRsp {
                        status: ZnpStatus::Success.as_u8(),
                        ieee_addr: self.ieee_addr,
                        scan_channels: self.primary_channel_mask,
                        pan_id: self.pan_id,
                        security_level,
                        preconfig_key,
                    }
                    .to_frame(),
                );
            }
            util_cmd::LED_CONTROL => match UtilLedControlReq::decode(&frame.payload) {
                Ok(_) => {
                    out.responses.push(status_srsp(
                        MtSubsys::Util,
                        util_cmd::LED_CONTROL,
                        ZnpStatus::Success.as_u8(),
                    ));
                }
                Err(_) => {
                    out.responses.push(status_srsp(
                        MtSubsys::Util,
                        util_cmd::LED_CONTROL,
                        ZnpStatus::InvalidParam.as_u8(),
                    ));
                }
            },
            util_cmd::ASSOC_FIND_DEVICE => match UtilAssocFindDeviceReq::decode(&frame.payload) {
                Ok(req) => {
                    let idx = usize::from(req.number);
                    let rsp = if let Some(&short_addr) = self.assoc_devices.get(idx) {
                        UtilAssocFindDeviceRsp {
                            short_addr,
                            addr_idx: idx as u16,
                            node_relation: 0x02,
                            ..UtilAssocFindDeviceRsp::not_found()
                        }
                    } else {
                        UtilAssocFindDeviceRsp::not_found()
                    };
                    out.responses.push(rsp.to_frame());
                }
                Err(_) => {
                    out.responses
                        .push(UtilAssocFindDeviceRsp::not_found().to_frame());
                }
            },
            util_cmd::ASSOC_GET_WITH_ADDRESS => {
                // Request payload: extaddr(8 LE) + nwkaddr(2 LE) = 10 bytes.
                // Response payload: 18-byte associated_devices_t struct (same layout as ASSOC_FIND_DEVICE).
                let rsp = if frame.payload.len() >= 10 {
                    let mut ext = [0u8; 8];
                    ext.copy_from_slice(&frame.payload[0..8]);
                    let req_nwk = u16::from_le_bytes([frame.payload[8], frame.payload[9]]);
                    let short = if req_nwk != 0xFFFE && req_nwk != 0xFFFF {
                        Some(req_nwk)
                    } else {
                        self.addr_mgr.get(&u64::from_le_bytes(ext)).copied()
                    };
                    if let Some(s) = short {
                        if let Some(idx) = self.assoc_devices.iter().position(|&a| a == s) {
                            UtilAssocFindDeviceRsp {
                                short_addr: s,
                                addr_idx: idx as u16,
                                node_relation: 0x02,
                                ..UtilAssocFindDeviceRsp::not_found()
                            }
                        } else {
                            UtilAssocFindDeviceRsp::not_found()
                        }
                    } else {
                        UtilAssocFindDeviceRsp::not_found()
                    }
                } else {
                    UtilAssocFindDeviceRsp::not_found()
                };
                let mut f = rsp.to_frame();
                f.cmd1 = util_cmd::ASSOC_GET_WITH_ADDRESS;
                out.responses.push(f);
            }
            util_cmd::ADDRMGR_EXT_ADDR_LOOKUP => {
                match UtilAddrMgrExtAddrLookupReq::decode(&frame.payload) {
                    Ok(req) => {
                        let short = if req.ext_addr == self.ieee_addr {
                            self.short_addr
                        } else {
                            self.addr_mgr
                                .get(&u64::from_le_bytes(req.ext_addr))
                                .copied()
                                .unwrap_or(0xFFFE)
                        };
                        out.responses.push(MtFrame::srsp(
                            MtSubsys::Util,
                            util_cmd::ADDRMGR_EXT_ADDR_LOOKUP,
                            short.to_le_bytes().to_vec(),
                        ));
                    }
                    Err(_) => {
                        out.responses.push(MtFrame::srsp(
                            MtSubsys::Util,
                            util_cmd::ADDRMGR_EXT_ADDR_LOOKUP,
                            0xFFFEu16.to_le_bytes().to_vec(),
                        ));
                    }
                }
            }
            _ => {
                if frame.cmd_type == MtCmdType::Sreq {
                    out.responses.push(build_rpc_error(
                        rpc_err::COMMAND_ID_NOT_SUPPORTED,
                        frame.cmd0(),
                        frame.cmd1,
                    ));
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // APP_CNF subsystem
    // -----------------------------------------------------------------------

    fn handle_app_cnf(&mut self, frame: &MtFrame, out: &mut ZnpOutput) {
        match frame.cmd1 {
            app_cnf_cmd::BDB_SET_CHANNEL => match AppCnfBdbSetChannelReq::decode(&frame.payload) {
                Ok(req) => {
                    if req.is_primary {
                        self.primary_channel_mask = req.channel_mask;
                        if let Some(ch) = first_channel_from_mask(req.channel_mask) {
                            self.channel = ch;
                        }
                        self.set_osal_if_changed(NV_CHANLIST, &req.channel_mask.to_le_bytes());
                    } else {
                        self.secondary_channel_mask = req.channel_mask;
                    }
                    out.responses.push(status_srsp(
                        MtSubsys::AppCnf,
                        app_cnf_cmd::BDB_SET_CHANNEL,
                        ZnpStatus::Success.as_u8(),
                    ));
                }
                Err(_) => {
                    out.responses.push(status_srsp(
                        MtSubsys::AppCnf,
                        app_cnf_cmd::BDB_SET_CHANNEL,
                        ZnpStatus::InvalidParam.as_u8(),
                    ));
                }
            },
            app_cnf_cmd::BDB_START_COMMISSIONING => {
                match AppCnfBdbStartCommissioningReq::decode(&frame.payload) {
                    Ok(req) => {
                        if (req.mode & bdb_mode::NETWORK_FORMATION) != 0
                            || req.mode == bdb_mode::INITIALIZATION
                        {
                            self.device_state = ZdoDeviceState::CoordStarting;
                            out.actions.push(self.build_form_network_action());
                        }
                        if (req.mode & bdb_mode::NETWORK_STEERING) != 0 {
                            out.actions.push(ZnpAction::StartNetworkSteering);
                        }
                        out.responses.push(status_srsp(
                            MtSubsys::AppCnf,
                            app_cnf_cmd::BDB_START_COMMISSIONING,
                            ZnpStatus::Success.as_u8(),
                        ));
                    }
                    Err(_) => {
                        out.responses.push(status_srsp(
                            MtSubsys::AppCnf,
                            app_cnf_cmd::BDB_START_COMMISSIONING,
                            ZnpStatus::InvalidParam.as_u8(),
                        ));
                    }
                }
            }
            app_cnf_cmd::BDB_ADD_INSTALLCODE => {
                match AppCnfBdbAddInstallCodeReq::decode(&frame.payload) {
                    Ok(req) => {
                        out.actions.push(ZnpAction::AddInstallCode {
                            format: req.install_code_format,
                            ieee_addr: req.ieee_addr,
                            code: req.install_code,
                        });
                        out.responses.push(status_srsp(
                            MtSubsys::AppCnf,
                            app_cnf_cmd::BDB_ADD_INSTALLCODE,
                            ZnpStatus::Success.as_u8(),
                        ));
                    }
                    Err(_) => {
                        out.responses.push(status_srsp(
                            MtSubsys::AppCnf,
                            app_cnf_cmd::BDB_ADD_INSTALLCODE,
                            ZnpStatus::InvalidParam.as_u8(),
                        ));
                    }
                }
            }
            app_cnf_cmd::BDB_SET_JOIN_USES_INSTALL_CODE_KEY => {
                match AppCnfBdbSetJoinUsesInstallCodeKeyReq::decode(&frame.payload) {
                    Ok(req) => {
                        self.join_uses_install_code_key = req.join_uses_install_code_key;
                        out.responses.push(status_srsp(
                            MtSubsys::AppCnf,
                            app_cnf_cmd::BDB_SET_JOIN_USES_INSTALL_CODE_KEY,
                            ZnpStatus::Success.as_u8(),
                        ));
                    }
                    Err(_) => {
                        out.responses.push(status_srsp(
                            MtSubsys::AppCnf,
                            app_cnf_cmd::BDB_SET_JOIN_USES_INSTALL_CODE_KEY,
                            ZnpStatus::InvalidParam.as_u8(),
                        ));
                    }
                }
            }
            app_cnf_cmd::BDB_SET_TC_REQUIRE_KEY_EXCHANGE => {
                match AppCnfBdbSetTcRequireKeyExchangeReq::decode(&frame.payload) {
                    Ok(req) => {
                        self.tc_require_key_exchange = req.require_key_exchange;
                        out.responses.push(status_srsp(
                            MtSubsys::AppCnf,
                            app_cnf_cmd::BDB_SET_TC_REQUIRE_KEY_EXCHANGE,
                            ZnpStatus::Success.as_u8(),
                        ));
                    }
                    Err(_) => {
                        out.responses.push(status_srsp(
                            MtSubsys::AppCnf,
                            app_cnf_cmd::BDB_SET_TC_REQUIRE_KEY_EXCHANGE,
                            ZnpStatus::InvalidParam.as_u8(),
                        ));
                    }
                }
            }
            _ => {
                if frame.cmd_type == MtCmdType::Sreq {
                    out.responses.push(build_rpc_error(
                        rpc_err::COMMAND_ID_NOT_SUPPORTED,
                        frame.cmd0(),
                        frame.cmd1,
                    ));
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // SAPI subsystem
    // -----------------------------------------------------------------------

    fn handle_sapi(&mut self, frame: &MtFrame, out: &mut ZnpOutput) {
        match frame.cmd1 {
            sapi_cmd::READ_CONFIGURATION => {
                match SapiReadConfigurationReq::decode(&frame.payload) {
                    Ok(req) => {
                        let rsp = match self.nv.get_osal(u16::from(req.config_id)) {
                            Some(value) => SapiReadConfigurationRsp {
                                status: ZnpStatus::Success.as_u8(),
                                config_id: req.config_id,
                                value,
                            },
                            None => SapiReadConfigurationRsp {
                                status: ZnpStatus::NvOperFailed.as_u8(),
                                config_id: req.config_id,
                                value: Vec::new(),
                            },
                        };
                        out.responses.push(rsp.to_frame());
                    }
                    Err(_) => {
                        out.responses.push(
                            SapiReadConfigurationRsp {
                                status: ZnpStatus::InvalidParam.as_u8(),
                                config_id: 0,
                                value: Vec::new(),
                            }
                            .to_frame(),
                        );
                    }
                }
            }
            sapi_cmd::WRITE_CONFIGURATION => {
                match SapiWriteConfigurationReq::decode(&frame.payload) {
                    Ok(req) => {
                        let id = u16::from(req.config_id);
                        self.set_osal_if_changed(id, &req.value);
                        self.sync_from_osal_nv(id, &req.value);
                        out.responses.push(status_srsp(
                            MtSubsys::Sapi,
                            sapi_cmd::WRITE_CONFIGURATION,
                            ZnpStatus::Success.as_u8(),
                        ));
                    }
                    Err(_) => {
                        out.responses.push(status_srsp(
                            MtSubsys::Sapi,
                            sapi_cmd::WRITE_CONFIGURATION,
                            ZnpStatus::InvalidParam.as_u8(),
                        ));
                    }
                }
            }
            _ => {
                if frame.cmd_type == MtCmdType::Sreq {
                    out.responses.push(build_rpc_error(
                        rpc_err::COMMAND_ID_NOT_SUPPORTED,
                        frame.cmd0(),
                        frame.cmd1,
                    ));
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Internal NV helpers
    // -----------------------------------------------------------------------

    fn read_nv_slice(
        &self,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
        offset: usize,
        max_len: Option<usize>,
    ) -> SysNvReadRsp {
        match self.nv.get(sys_id, item_id, sub_id) {
            Some(data) => {
                if offset > data.len() {
                    return SysNvReadRsp {
                        status: ZnpStatus::InvalidParam.as_u8(),
                        value: Vec::new(),
                    };
                }
                let avail = &data[offset..];
                let take = max_len.map_or(avail.len(), |m| m.min(avail.len())).min(248);
                SysNvReadRsp {
                    status: ZnpStatus::Success.as_u8(),
                    value: avail[..take].to_vec(),
                }
            }
            None => SysNvReadRsp {
                status: ZnpStatus::NvOperFailed.as_u8(),
                value: Vec::new(),
            },
        }
    }

    fn set_nv_if_changed(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
        if value.len() <= 256 {
            let mut buf = [0u8; 256];
            if let Some(existing_len) = self.nv.get_into(sys_id, item_id, sub_id, &mut buf) {
                if existing_len == value.len() && &buf[..existing_len] == value {
                    return;
                }
            }
        } else if let Some(existing) = self.nv.get(sys_id, item_id, sub_id) {
            if existing.as_slice() == value {
                return;
            }
        }
        self.nv.set(sys_id, item_id, sub_id, value);
    }

    #[inline]
    fn set_osal_if_changed(&mut self, item_id: u16, value: &[u8]) {
        self.set_nv_if_changed(NV_SYS_ID_OSAL, item_id, NV_OSAL_SUB_ID, value);
    }

    fn write_nv_slice(
        &mut self,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
        offset: usize,
        chunk: &[u8],
    ) -> u8 {
        let end = match offset.checked_add(chunk.len()) {
            Some(e) => e,
            None => return ZnpStatus::InvalidParam.as_u8(),
        };
        let existing = self.nv.get(sys_id, item_id, sub_id);
        let mut data = match existing {
            Some(d) => {
                if end <= d.len() && &d[offset..end] == chunk {
                    return ZnpStatus::Success.as_u8();
                }
                d
            }
            None => Vec::new(),
        };
        if end > data.len() {
            data.resize(end, 0);
        }
        data[offset..end].copy_from_slice(chunk);
        self.nv.set(sys_id, item_id, sub_id, &data);
        if sys_id == NV_SYS_ID_OSAL && sub_id == NV_OSAL_SUB_ID {
            self.sync_from_osal_nv(item_id, &data);
        }
        ZnpStatus::Success.as_u8()
    }

    fn sync_from_osal_nv(&mut self, id: u16, data: &[u8]) {
        match id {
            NV_EXTADDR if data.len() >= 8 => {
                self.ieee_addr.copy_from_slice(&data[..8]);
            }
            NV_PANID if data.len() >= 2 => {
                self.pan_id = u16::from_le_bytes([data[0], data[1]]);
            }
            NV_EXTENDED_PAN_ID if data.len() >= 8 => {
                self.extended_pan_id.copy_from_slice(&data[..8]);
            }
            NV_CHANLIST if data.len() >= 4 => {
                let mask = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
                self.primary_channel_mask = mask;
                if let Some(ch) = first_channel_from_mask(mask) {
                    self.channel = ch;
                }
            }
            _ => {}
        }
    }

    fn build_form_network_action(&self) -> ZnpAction {
        let network_key = self
            .nv
            .get_osal(NV_PRECFGKEY)
            .and_then(|v| <[u8; 16]>::try_from(v.as_slice()).ok());
        ZnpAction::FormNetwork {
            channel_mask: self.primary_channel_mask,
            pan_id: self.pan_id,
            extended_pan_id: self.extended_pan_id,
            network_key,
        }
    }
}

/// Extract the lowest IEEE 802.15.4 channel (11..=26) set in `mask`.
fn first_channel_from_mask(mask: u32) -> Option<u8> {
    (11u8..=26u8).find(|&ch| (mask & (1u32 << ch)) != 0)
}

/// Static 110-byte unaligned Z-Stack 3.x NIB template with fixed default fields.
const NIB_TEMPLATE: [u8; 110] = {
    let mut nib = [0u8; 110];
    nib[1] = 5; // PassiveAckTimeout
    nib[2] = 2; // MaxBroadcastRetries
    nib[3] = 20; // MaxChildren
    nib[4] = 20; // MaxDepth
    nib[5] = 6; // MaxRouters
    nib[7] = 30; // BroadcastDeliveryTime
    nib[9] = 3; // RouteDiscRetries
    nib[11] = 1; // SecureAllFrames
    nib[13] = 1; // SymLink
    nib[14] = 0x8F; // CapabilityFlags (Coordinator, FFD, mains, rxOnWhenIdle, allocAddr)
    nib[15] = 0xF4; // TransactionPersistenceTime (0x01F4 LE)
    nib[16] = 0x01;
    nib[17] = 2; // nwkProtocolVersion (Zigbee PRO)
    nib[18] = 13; // RouteDiscoveryTime
    nib[19] = 30; // RouteExpiryTime
    nib[35] = 8; // nwkState (NWK_ROUTER)
    nib[40] = 15; // beaconOrder
    nib[41] = 15; // superFrameOrder
    nib[42] = 5; // scanDuration
    nib[44] = 1; // allocatedRouterAddresses (1u32 LE)
    nib[48] = 1; // allocatedEndDeviceAddresses (1u32 LE)
    nib[61] = 1; // nwkKeyLoaded
    nib[98] = 15; // nwkLinkStatusPeriod
    nib[99] = 3; // nwkRouterAgeLimit
    nib[101] = 1; // nwkIsConcentrator
    nib[103] = 10; // nwkConcentratorRadius
    nib[104] = 1; // nwkAllFresh
    nib
};

/// Build the 110-byte unaligned Z-Stack 3.x Network Information Base (`NV_NIB` = `0x0021`).
fn build_unaligned_nib(
    short_addr: u16,
    coord_ieee: [u8; 8],
    pan_id: u16,
    extended_pan_id: [u8; 8],
    channel: u8,
    security_level: u8,
) -> [u8; 110] {
    let mut nib = NIB_TEMPLATE;
    nib[12] = security_level; // SecurityLevel
    nib[20..22].copy_from_slice(&short_addr.to_le_bytes()); // nwkDevAddress
    nib[22] = channel; // nwkLogicalChannel
    nib[25..33].copy_from_slice(&coord_ieee); // nwkCoordExtAddress
    nib[33..35].copy_from_slice(&pan_id.to_le_bytes()); // nwkPanId
    let chan_mask = if (11..=26).contains(&channel) {
        1u32 << channel
    } else {
        DEFAULT_CHANNEL_MASK
    };
    nib[36..40].copy_from_slice(&chan_mask.to_le_bytes()); // channelList
    nib[53..61].copy_from_slice(&extended_pan_id); // extendedPANID
    nib
}
