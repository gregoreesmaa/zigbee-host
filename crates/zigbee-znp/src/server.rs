//! Stateful Z-Stack 3.x.0 ZNP server handling MT requests locally against
//! [`NvStore`] and emitting high-level [`ZnpAction`] events for the Zigbee host.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::vec;
use alloc::vec::Vec;

use zeroize::{Zeroize, Zeroizing};

use crate::commands::*;
use crate::frame::{MtCmdType, MtFrame, MtFrameRef, MtSubsys, MAX_PAYLOAD_LEN};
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
/// Maximum permitted NV item length in bytes (prevents OOM from malformed host requests).
const MAX_NV_ITEM_LEN: usize = 4096;
/// Maximum number of ZDO group entries stored in RAM.
const MAX_GROUPS: usize = 64;
/// Maximum number of associated short addresses tracked in RAM (matches the
/// maximum capacity of `UTIL_GET_DEVICE_INFO` payload: `(250 - 14) / 2 = 118`).
const MAX_ASSOC_DEVICES: usize = (MAX_PAYLOAD_LEN - 14) / 2;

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

/// Borrowed outgoing AF data request emitted to the host stack.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AfSendRequestRef<'a> {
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
    pub relay_list: &'a [u16],
    pub data: &'a [u8],
}

impl<'a> AfSendRequestRef<'a> {
    /// Convenience accessor for the 16-bit short/group destination address.
    #[inline]
    pub const fn dst_short_addr(&self) -> u16 {
        u16::from_le_bytes([self.dst_addr[0], self.dst_addr[1]])
    }

    /// Allocate an owned [`AfSendRequest`] copy of this request.
    pub fn to_owned(&self) -> AfSendRequest {
        AfSendRequest {
            dst_addr_mode: self.dst_addr_mode,
            dst_addr: self.dst_addr,
            dst_endpoint: self.dst_endpoint,
            dst_pan_id: self.dst_pan_id,
            src_endpoint: self.src_endpoint,
            cluster_id: self.cluster_id,
            trans_id: self.trans_id,
            options: self.options,
            radius: self.radius,
            relay_list: self.relay_list.to_vec(),
            data: self.data.to_vec(),
        }
    }
}

/// Borrowed high-level action emitted by [`ZnpServer`] for the Zigbee host runtime to execute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZnpActionRef<'a> {
    /// Host requested a soft or hard coordinator reset.
    SoftReset {
        reset_type: u8,
        clear_config: bool,
        clear_state: bool,
    },
    /// Form or restore the Zigbee coordinator network.
    FormNetwork {
        channel_mask: u32,
        pan_id: u16,
        extended_pan_id: [u8; 8],
        network_key: Option<Zeroizing<[u8; 16]>>,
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
    SendAfData(AfSendRequestRef<'a>),
    /// Transmit a ZDO request payload (if bridged directly).
    SendZdo { cluster_id: u16, payload: &'a [u8] },
    /// Install a device-specific Trust Center link key / install code.
    AddInstallCode {
        format: u8,
        ieee_addr: [u8; 8],
        code: &'a [u8],
    },
    /// Update radio transmit power in dBm.
    SetTxPower { dbm: i8 },
    /// Inter-PAN control (`AF_INTER_PAN_CTL`: Clr/Set/Reg).
    InterPanCtl {
        cmd: u8,
        channel: Option<u8>,
        endpoint: Option<u8>,
    },
    /// Enable or disable BDB `bdbJoinUsesInstallCodeKey` enforcement.
    SetJoinUsesInstallCodeKey(bool),
    /// Enable or disable BDB `bdbTrustCenterRequireKeyExchange` (`APP_CNF_BDB_SET_TC_REQUIRE_KEY_EXCHANGE`).
    SetTcRequireKeyExchange(bool),
}

impl<'a> ZnpActionRef<'a> {
    /// Allocate an owned [`ZnpAction`] copy of this action.
    pub fn to_owned(&self) -> ZnpAction {
        match self {
            Self::SoftReset {
                reset_type,
                clear_config,
                clear_state,
            } => ZnpAction::SoftReset {
                reset_type: *reset_type,
                clear_config: *clear_config,
                clear_state: *clear_state,
            },
            Self::FormNetwork {
                channel_mask,
                pan_id,
                extended_pan_id,
                network_key,
            } => ZnpAction::FormNetwork {
                channel_mask: *channel_mask,
                pan_id: *pan_id,
                extended_pan_id: *extended_pan_id,
                network_key: network_key.clone(),
            },
            Self::StartNetworkSteering => ZnpAction::StartNetworkSteering,
            Self::PermitJoin {
                addr_mode,
                dst_addr,
                duration,
                tc_significance,
            } => ZnpAction::PermitJoin {
                addr_mode: *addr_mode,
                dst_addr: *dst_addr,
                duration: *duration,
                tc_significance: *tc_significance,
            },
            Self::SendAfData(req) => ZnpAction::SendAfData(req.to_owned()),
            Self::SendZdo {
                cluster_id,
                payload,
            } => ZnpAction::SendZdo {
                cluster_id: *cluster_id,
                payload: payload.to_vec(),
            },
            Self::AddInstallCode {
                format,
                ieee_addr,
                code,
            } => ZnpAction::AddInstallCode {
                format: *format,
                ieee_addr: *ieee_addr,
                code: code.to_vec(),
            },
            Self::SetTxPower { dbm } => ZnpAction::SetTxPower { dbm: *dbm },
            Self::InterPanCtl {
                cmd,
                channel,
                endpoint,
            } => ZnpAction::InterPanCtl {
                cmd: *cmd,
                channel: *channel,
                endpoint: *endpoint,
            },
            Self::SetJoinUsesInstallCodeKey(enabled) => {
                ZnpAction::SetJoinUsesInstallCodeKey(*enabled)
            }
            Self::SetTcRequireKeyExchange(require) => ZnpAction::SetTcRequireKeyExchange(*require),
        }
    }
}

/// High-level action emitted by [`ZnpServer`] for the Zigbee host runtime to execute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZnpAction {
    /// Host requested a soft or hard coordinator reset.
    SoftReset {
        reset_type: u8,
        clear_config: bool,
        clear_state: bool,
    },
    /// Form or restore the Zigbee coordinator network.
    FormNetwork {
        channel_mask: u32,
        pan_id: u16,
        extended_pan_id: [u8; 8],
        network_key: Option<Zeroizing<[u8; 16]>>,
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
    /// Inter-PAN control (`AF_INTER_PAN_CTL`: Clr/Set/Reg).
    InterPanCtl {
        cmd: u8,
        channel: Option<u8>,
        endpoint: Option<u8>,
    },
    /// Enable or disable BDB `bdbJoinUsesInstallCodeKey` enforcement.
    SetJoinUsesInstallCodeKey(bool),
    /// Enable or disable BDB `bdbTrustCenterRequireKeyExchange` (`APP_CNF_BDB_SET_TC_REQUIRE_KEY_EXCHANGE`).
    SetTcRequireKeyExchange(bool),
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
    use_external_addr_mgr: bool,
    assoc_devices: Vec<u16>,
    assoc_relations: BTreeMap<u16, u8>,
    groups: Vec<(u8, u16, Vec<u8>)>,
    deleted_virtual_nv: Vec<u64>,
    interpan_channel: Option<u8>,
    interpan_endpoint: Option<u8>,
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
                    if matches!(
                        nv.try_len(NV_SYS_ID_OSAL, NV_EXTADDR, NV_OSAL_SUB_ID),
                        Ok(None)
                    ) {
                        nv.set_osal(NV_EXTADDR, &ieee_addr);
                    }
                    ieee_addr
                }
            };
        // Pre-seed NV_NWKKEY (0x0082, 21 zero bytes) so Z2M AdapterNvMemory.init()
        // detects unaligned Z-Stack 3.x NV struct layout.
        if matches!(
            nv.try_len(NV_SYS_ID_OSAL, NV_NWKKEY, NV_OSAL_SUB_ID),
            Ok(None)
        ) {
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

        let mut server = Self {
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
            use_external_addr_mgr: false,
            assoc_devices: Vec::new(),
            assoc_relations: BTreeMap::new(),
            groups: Vec::new(),
            deleted_virtual_nv: Vec::new(),
            interpan_channel: None,
            interpan_endpoint: None,
        };
        if let Some(nib) = server.nv.get_osal(NV_NIB) {
            server.sync_from_osal_nv(NV_NIB, &nib);
        }
        server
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

    /// Update the active IEEE 802.15.4 channel (11..=26) and synchronize `NV_CHANLIST` and `NV_NIB[22]`.
    pub fn set_channel(&mut self, channel: u8) {
        if !(11..=26).contains(&channel) {
            return;
        }
        let mask = 1u32 << channel;
        self.channel = channel;
        self.primary_channel_mask = mask;
        self.set_osal_if_changed(NV_CHANLIST, &mask.to_le_bytes());
        let mut nib = [0u8; 110];
        let mask_bytes = mask.to_le_bytes();
        if self
            .nv
            .get_into(NV_SYS_ID_OSAL, NV_NIB, NV_OSAL_SUB_ID, &mut nib)
            == Some(110)
            && (nib[22] != channel || nib[36..40] != mask_bytes)
        {
            nib[22] = channel;
            nib[36..40].copy_from_slice(&mask_bytes);
            let _ = self
                .nv
                .try_set(NV_SYS_ID_OSAL, NV_NIB, NV_OSAL_SUB_ID, &nib);
        }
    }

    /// Active Inter-PAN channel if configured via `AF_INTER_PAN_CTL(Set)`.
    #[inline]
    pub const fn interpan_channel(&self) -> Option<u8> {
        self.interpan_channel
    }

    /// Clear any active Inter-PAN channel override (e.g. after restoring the home channel).
    #[inline]
    pub fn clear_interpan_channel(&mut self) {
        self.interpan_channel = None;
    }

    /// Registered Inter-PAN endpoint if configured via `AF_INTER_PAN_CTL(Reg)`.
    #[inline]
    pub const fn interpan_endpoint(&self) -> Option<u8> {
        self.interpan_endpoint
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

    /// Whether Zigbee 3.0 BDB `bdbJoinUsesInstallCodeKey` enforcement is active.
    #[inline]
    pub const fn join_uses_install_code_key(&self) -> bool {
        self.join_uses_install_code_key
    }

    /// Map of currently registered AF endpoints.
    pub fn endpoints(&self) -> &BTreeMap<u8, AfEndpoint> {
        &self.endpoints
    }

    /// Set of ZDO cluster IDs registered via `ZDO_MSG_CB_REGISTER`.
    pub fn zdo_callbacks(&self) -> &BTreeSet<u16> {
        &self.zdo_callbacks
    }

    /// Return `true` if the host registered a ZDO callback for `cluster_id`
    /// (or wildcard `0xFFFF`).
    #[inline]
    pub fn has_zdo_callback(&self, cluster_id: u16) -> bool {
        self.zdo_callbacks.contains(&cluster_id) || self.zdo_callbacks.contains(&0xFFFF)
    }

    /// Override the reported `SYS_VERSION` response.
    pub fn set_version(&mut self, version: SysVersionRsp) {
        self.version = version;
    }

    /// Configure whether IEEE <-> short address mappings are maintained externally.
    ///
    /// When `enabled` is `true`, [`Self::register_device_addr`] updates `assoc_devices`
    /// without populating the internal `addr_mgr` map, avoiding a duplicate `BTreeMap`
    /// when the host resolves lookups via [`Self::handle_frame_ref_with_addr_lookup`].
    #[inline]
    pub fn set_use_external_addr_mgr(&mut self, enabled: bool) {
        self.use_external_addr_mgr = enabled;
    }

    /// Record or update an IEEE <-> short address mapping for `UTIL_ADDRMGR_EXT_ADDR_LOOKUP`.
    pub fn register_device_addr(&mut self, ieee_addr: [u8; 8], short_addr: u16) {
        if short_addr == 0x0000 || short_addr >= 0xFFF8 {
            return;
        }
        if !self.use_external_addr_mgr {
            let ieee_u64 = u64::from_le_bytes(ieee_addr);
            let mut displaced_other = false;
            self.addr_mgr.retain(|&k, &mut v| {
                if k != ieee_u64 && v == short_addr {
                    displaced_other = true;
                    false
                } else {
                    true
                }
            });
            if displaced_other {
                self.assoc_relations.remove(&short_addr);
            }
            if let Some(old_short) = self.addr_mgr.insert(ieee_u64, short_addr) {
                if old_short != short_addr && !self.addr_mgr.values().any(|&v| v == old_short) {
                    self.assoc_devices.retain(|&a| a != old_short);
                    self.assoc_relations.remove(&old_short);
                }
            }
        }
        if !self.assoc_devices.contains(&short_addr) {
            if self.assoc_devices.len() >= MAX_ASSOC_DEVICES {
                let evicted = self.assoc_devices.remove(0);
                self.assoc_relations.remove(&evicted);
                if !self.use_external_addr_mgr {
                    self.addr_mgr.retain(|_, &mut s| s != evicted);
                }
            }
            self.assoc_devices.push(short_addr);
        }
    }

    /// Record the Z-Stack `nodeRelation` (`0x00`=parent, `0x01`=child_rfd, `0x02`=child_rfd_rx_idle,
    /// `0x03`=child_ffd, `0x04`=child_ffd_rx_idle, `0x05`=neighbor) for an associated device.
    pub fn set_assoc_node_relation(&mut self, short_addr: u16, node_relation: u8) {
        if short_addr != 0x0000 && self.assoc_devices.contains(&short_addr) {
            self.assoc_relations.insert(short_addr, node_relation);
        }
    }

    /// Associated device short addresses currently tracked by the ZNP server.
    #[inline]
    pub fn assoc_devices(&self) -> &[u16] {
        &self.assoc_devices
    }

    /// Remove a short address from the associated device list.
    ///
    /// Used when [`Self::set_use_external_addr_mgr`] is enabled and an external
    /// address manager replaces or evicts an existing device's short address.
    pub fn remove_assoc_short_addr(&mut self, short_addr: u16) {
        self.assoc_devices.retain(|&a| a != short_addr);
        self.assoc_relations.remove(&short_addr);
    }

    /// Clear all tracked associated device entries and their node relations.
    pub fn clear_assoc_devices(&mut self) {
        self.assoc_devices.clear();
        self.assoc_relations.clear();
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
        if (11..=26).contains(&channel) {
            let mask = 1u32 << channel;
            self.primary_channel_mask = mask;
            self.set_osal_if_changed(NV_CHANLIST, &mask.to_le_bytes());
        }
        self.interpan_channel = None;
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
        // Preserve restored fields (e.g., nwkUpdateId, nwkManagerAddr) when a full
        // 110-byte NIB is already present in NV; fail closed on transient NV read errors.
        let mut nib = NIB_TEMPLATE;
        let nib_io_err = match self.nv.try_len(NV_SYS_ID_OSAL, NV_NIB, NV_OSAL_SUB_ID) {
            Err(()) => true,
            Ok(None) => false,
            Ok(Some(len)) => {
                if len == nib.len() {
                    self.nv
                        .get_into(NV_SYS_ID_OSAL, NV_NIB, NV_OSAL_SUB_ID, &mut nib)
                        != Some(nib.len())
                } else {
                    false
                }
            }
        };
        if !nib_io_err {
            update_unaligned_nib(
                &mut nib,
                self.short_addr,
                self.ieee_addr,
                pan_id,
                extended_pan_id,
                channel,
                security_level,
            );
            self.set_osal_if_changed(NV_NIB, &nib);
        }

        // Populate NV_NWK_ACTIVE_KEY_INFO (0x003A, 17 B) and NV_NWKKEY (0x0082, 21 B),
        // preserving any existing keySeqNum from NV_NWK_ACTIVE_KEY_INFO[0] or NV_NWKKEY[0],
        // and failing closed on any transient NV read error.
        let (precfg_key, precfg_io_err) =
            match self
                .nv
                .try_len(NV_SYS_ID_OSAL, NV_PRECFGKEY, NV_OSAL_SUB_ID)
            {
                Err(()) => (None, true),
                Ok(None) => (None, false),
                Ok(Some(_)) => {
                    let mut key_buf = Zeroizing::new([0u8; 16]);
                    match self.nv.get_into(
                        NV_SYS_ID_OSAL,
                        NV_PRECFGKEY,
                        NV_OSAL_SUB_ID,
                        &mut key_buf[..],
                    ) {
                        Some(16) if *key_buf != [0u8; 16] => (Some(key_buf), false),
                        Some(_) => (None, false),
                        None => (None, true),
                    }
                }
            };
        let (active_info_seq, active_info_key, active_info_io_err) = match self.nv.try_len(
            NV_SYS_ID_OSAL,
            NV_NWK_ACTIVE_KEY_INFO,
            NV_OSAL_SUB_ID,
        ) {
            Err(()) => (None, None, true),
            Ok(None) => (None, None, false),
            Ok(Some(_)) => {
                let mut active_buf = Zeroizing::new([0u8; 17]);
                match self.nv.get_into(
                    NV_SYS_ID_OSAL,
                    NV_NWK_ACTIVE_KEY_INFO,
                    NV_OSAL_SUB_ID,
                    &mut active_buf[..],
                ) {
                    Some(n) => {
                        let seq = (n >= 1).then_some(active_buf[0]);
                        let key = if n >= 17 && active_buf[1..17] != [0u8; 16] {
                            let mut k = Zeroizing::new([0u8; 16]);
                            k.copy_from_slice(&active_buf[1..17]);
                            Some(k)
                        } else {
                            None
                        };
                        (seq, key, false)
                    }
                    None => (None, None, true),
                }
            }
        };
        let (nwk_key_seq, nwk_key_fc, nwk_key_io_err) =
            match self.nv.try_len(NV_SYS_ID_OSAL, NV_NWKKEY, NV_OSAL_SUB_ID) {
                Err(()) => (None, 0u32, true),
                Ok(None) => (None, 0u32, false),
                Ok(Some(_)) => {
                    let mut nwk_key_read_buf = Zeroizing::new([0u8; 21]);
                    match self.nv.get_into(
                        NV_SYS_ID_OSAL,
                        NV_NWKKEY,
                        NV_OSAL_SUB_ID,
                        &mut nwk_key_read_buf[..],
                    ) {
                        Some(n) => {
                            let seq = (n >= 1).then_some(nwk_key_read_buf[0]);
                            let fc = if n >= 21 {
                                u32::from_le_bytes([
                                    nwk_key_read_buf[17],
                                    nwk_key_read_buf[18],
                                    nwk_key_read_buf[19],
                                    nwk_key_read_buf[20],
                                ])
                            } else {
                                0
                            };
                            (seq, fc, false)
                        }
                        None => (None, 0u32, true),
                    }
                }
            };
        let (sec_mat_fc, sec_mat_io_err) = match self.nv.try_len(
            NV_SYS_ID_ZSTACK,
            EX_NWK_SEC_MATERIAL_TABLE,
            0,
        ) {
            Err(()) => (0u32, true),
            Ok(None) => (0u32, false),
            Ok(Some(_)) => match self
                .nv
                .get(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0)
            {
                Some(v) if v.len() >= 4 => (u32::from_le_bytes([v[0], v[1], v[2], v[3]]), false),
                Some(_) => (0u32, false),
                None => (0u32, true),
            },
        };

        let key_seq_num = active_info_seq.or(nwk_key_seq).unwrap_or(0x00);
        let active_key = precfg_key
            .or(active_info_key)
            .unwrap_or_else(|| Zeroizing::new([0u8; 16]));
        let key_material_io_err = precfg_io_err || active_info_io_err;
        let active_info_write_ok =
            !key_material_io_err && (active_info_seq.is_some() || !nwk_key_io_err);
        let mut active_key_info = Zeroizing::new([0u8; 17]);
        active_key_info[0] = key_seq_num;
        active_key_info[1..17].copy_from_slice(&active_key[..]);
        if active_info_write_ok {
            self.set_osal_if_changed(NV_NWK_ACTIVE_KEY_INFO, &active_key_info[..]);
            if matches!(
                self.nv
                    .try_len(NV_SYS_ID_OSAL, NV_NWK_ALTERN_KEY_INFO, NV_OSAL_SUB_ID),
                Ok(None)
            ) {
                self.set_osal_if_changed(NV_NWK_ALTERN_KEY_INFO, &active_key_info[..]);
            }
        }

        let existing_fc = sec_mat_fc.max(nwk_key_fc);
        if !key_material_io_err && !nwk_key_io_err && !sec_mat_io_err {
            let mut nwk_key = Zeroizing::new([0u8; 21]);
            nwk_key[0] = key_seq_num;
            nwk_key[1..17].copy_from_slice(&active_key[..]);
            nwk_key[17..21].copy_from_slice(&existing_fc.to_le_bytes());
            self.set_osal_if_changed(NV_NWKKEY, &nwk_key[..]);
        }

        // Populate EX_NWK_SEC_MATERIAL_TABLE (sys_id=1, item_id=7, sub_id=0, 12 B):
        // FrameCounter (u32 LE) + extendedPanID (8 B).
        if !sec_mat_io_err && !nwk_key_io_err {
            let mut sec_mat = [0u8; 12];
            sec_mat[0..4].copy_from_slice(&existing_fc.to_le_bytes());
            sec_mat[4..12].copy_from_slice(&extended_pan_id);
            self.set_nv_if_changed(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0, &sec_mat);
        }

        vec![
            ZdoStateChangeInd {
                state: ZdoDeviceState::ZbCoord.as_u8(),
            }
            .to_frame(),
            AppCnfBdbCommissioningNotification {
                status: ZnpStatus::Success.as_u8(),
                commissioning_mode: bdb_notif_mode::FORMATION,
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
        if ind.rejoin == 0 && !self.use_external_addr_mgr {
            let ieee = u64::from_le_bytes(ind.ext_addr);
            let old_short = self.addr_mgr.remove(&ieee);
            if let Some(s) = old_short {
                if !self.addr_mgr.values().any(|&v| v == s) {
                    self.assoc_devices.retain(|&a| a != s);
                    self.assoc_relations.remove(&s);
                }
            }
            if !self.addr_mgr.values().any(|&v| v == ind.src_addr) {
                self.assoc_devices.retain(|&a| a != ind.src_addr);
                self.assoc_relations.remove(&ind.src_addr);
            }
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
        if self.has_zdo_callback(msg.cluster_id) {
            Some(msg.to_frame())
        } else {
            None
        }
    }

    /// Dispatch an incoming [`MtFrame`] and produce outgoing frames and host actions.
    pub fn handle_frame(&mut self, frame: &MtFrame) -> ZnpOutput {
        let mut out = ZnpOutput::default();
        self.handle_frame_ref_with(
            frame.as_ref(),
            |rsp| out.responses.push(rsp.to_owned()),
            |act| out.actions.push(act.to_owned()),
        );
        out
    }

    /// Dispatch an incoming [`MtFrameRef`], emitting borrowed responses and actions
    /// directly to caller-supplied callbacks without intermediate heap allocations.
    pub fn handle_frame_ref_with<FR, FA>(
        &mut self,
        frame: MtFrameRef<'_>,
        mut on_response: FR,
        mut on_action: FA,
    ) where
        FR: FnMut(MtFrameRef<'_>),
        FA: FnMut(ZnpActionRef<'_>),
    {
        self.handle_frame_ref_dyn(frame, &mut on_response, &mut on_action, &|_| None);
    }

    /// Dispatch an incoming [`MtFrameRef`] with an external IEEE-to-short address
    /// lookup fallback for `UTIL_ADDRMGR_EXT_ADDR_LOOKUP` and `UTIL_ASSOC_GET_WITH_ADDRESS`.
    pub fn handle_frame_ref_with_addr_lookup<FR, FA, FL>(
        &mut self,
        frame: MtFrameRef<'_>,
        mut on_response: FR,
        mut on_action: FA,
        lookup_short: FL,
    ) where
        FR: FnMut(MtFrameRef<'_>),
        FA: FnMut(ZnpActionRef<'_>),
        FL: Fn(u64) -> Option<u16>,
    {
        self.handle_frame_ref_dyn(frame, &mut on_response, &mut on_action, &lookup_short);
    }

    #[inline(never)]
    fn handle_frame_ref_dyn(
        &mut self,
        frame: MtFrameRef<'_>,
        on_response: &mut dyn FnMut(MtFrameRef<'_>),
        on_action: &mut dyn FnMut(ZnpActionRef<'_>),
        lookup_short: &dyn Fn(u64) -> Option<u16>,
    ) {
        match frame.subsys {
            MtSubsys::Sys => self.handle_sys_ref(frame, on_response, on_action),
            MtSubsys::Af => self.handle_af_ref(frame, on_response, on_action),
            MtSubsys::Zdo => self.handle_zdo_ref(frame, on_response, on_action),
            MtSubsys::Util => self.handle_util_ref(frame, on_response, lookup_short),
            MtSubsys::AppCnf => self.handle_app_cnf_ref(frame, on_response, on_action),
            MtSubsys::Sapi => self.handle_sapi_ref(frame, on_response),
            MtSubsys::Gp => self.handle_gp_ref(frame, on_response),
            _ => {
                if frame.cmd_type == MtCmdType::Sreq {
                    emit_rpc_error(rpc_err::SUBSYSTEM_NOT_SUPPORTED, frame, on_response);
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // SYS subsystem
    // -----------------------------------------------------------------------

    #[inline(never)]
    fn handle_sys_ref(
        &mut self,
        frame: MtFrameRef<'_>,
        on_response: &mut dyn FnMut(MtFrameRef<'_>),
        on_action: &mut dyn FnMut(ZnpActionRef<'_>),
    ) {
        match frame.cmd1 {
            sys_cmd::RESET_REQ => {
                let reset_type = SysResetReq::decode(frame.payload)
                    .map(|r| r.reset_type)
                    .unwrap_or(0x01);

                // Honor NV_STARTUP_OPTION clear-state / clear-config bits if set.
                let mut opt_buf = [0u8; 1];
                let opt = if self
                    .nv
                    .get_into(
                        NV_SYS_ID_OSAL,
                        NV_STARTUP_OPTION,
                        NV_OSAL_SUB_ID,
                        &mut opt_buf,
                    )
                    .is_some_and(|len| len >= 1)
                {
                    opt_buf[0]
                } else {
                    0
                };
                let clear_config = (opt & 0x01) != 0;
                let clear_state = (opt & 0x02) != 0;
                if clear_config || clear_state {
                    self.nv.delete_osal(NV_BDBNODEISONANETWORK);
                    self.nv.delete_osal(NV_ZNP_HAS_CONFIGURED_ZSTACK3);
                    self.nv.delete_osal(NV_ZNP_HAS_CONFIGURED_ZSTACK1);
                    self.nv.set_osal(NV_STARTUP_OPTION, &[0x00]);
                    self.nv.delete_osal(NV_NIB);
                    self.nv.delete_osal(NV_NWK_ACTIVE_KEY_INFO);
                    self.nv.delete_osal(NV_NWK_ALTERN_KEY_INFO);
                    // Re-seed NV_NWKKEY (21 zero bytes) matching ZnpServer::new() so
                    // Z2M 2.14.4 AdapterNvMemory.init() never crashes on null NV_NWKKEY.
                    self.nv.set_osal(NV_NWKKEY, &[0u8; 21]);
                    for sub_id in 0u16..2 {
                        self.nv
                            .delete(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, sub_id);
                    }
                }
                if clear_state {
                    self.assoc_devices.clear();
                    self.assoc_relations.clear();
                    self.addr_mgr.clear();
                    self.groups.clear();
                    self.deleted_virtual_nv.clear();
                    self.nv.delete_osal(NV_APS_LINK_KEY_TABLE);
                    self.nv.delete_osal(NV_TCLK_SEED);
                    self.nv.delete_osal(NV_DEVICE_LIST);
                    self.nv.delete_osal(NV_ADDRMGR);
                    for item_id in [
                        EX_ADDRMGR,
                        EX_BINDING_TABLE,
                        EX_DEVICE_LIST,
                        EX_TCLK_TABLE,
                        EX_TCLK_IC_TABLE,
                        EX_APS_KEY_DATA_TABLE,
                    ] {
                        for sub_id in 0u16..256 {
                            self.nv.delete(NV_SYS_ID_ZSTACK, item_id, sub_id);
                        }
                    }
                }
                if clear_config {
                    self.nv.delete_osal(NV_PRECFGKEY);
                    self.nv.delete_osal(NV_PANID);
                    self.nv.delete_osal(NV_EXTENDED_PAN_ID);
                    self.nv.delete_osal(NV_CHANLIST);
                    self.nv.delete_osal(NV_APS_USE_EXT_PANID);
                    self.nv.delete_osal(NV_PRECFGKEYS_ENABLE);
                    self.nv.delete_osal(NV_SECURITY_LEVEL);
                    self.nv.delete_osal(NV_LOGICAL_TYPE);
                    self.nv.delete_osal(NV_ZDO_DIRECT_CB);
                    self.pan_id = DEFAULT_PAN_ID;
                    self.extended_pan_id = self.ieee_addr;
                    self.primary_channel_mask = DEFAULT_CHANNEL_MASK;
                    self.channel = DEFAULT_CHANNEL;
                }

                self.device_state = ZdoDeviceState::Hold;
                self.endpoints.clear();
                self.zdo_callbacks.clear();
                self.interpan_channel = None;
                self.interpan_endpoint = None;
                self.tc_require_key_exchange = true;
                self.join_uses_install_code_key = false;

                on_action(ZnpActionRef::SoftReset {
                    reset_type,
                    clear_config,
                    clear_state,
                });
                let ind = SysResetInd {
                    reason: if reset_type == 0x00 { 0x00 } else { 0x01 },
                    transportrev: self.version.transportrev,
                    product: self.version.product,
                    majorrel: self.version.majorrel,
                    minorrel: self.version.minorrel,
                    hwrev: 0x00,
                }
                .to_payload();
                on_response(MtFrameRef::areq(MtSubsys::Sys, sys_cmd::RESET_IND, &ind));
            }
            sys_cmd::PING => {
                let bytes = self.capabilities.to_le_bytes();
                on_response(MtFrameRef::srsp(MtSubsys::Sys, sys_cmd::PING, &bytes));
            }
            sys_cmd::VERSION => {
                let mut buf = [0u8; 9];
                let len = self.version.encode_payload_into(&mut buf);
                on_response(MtFrameRef::srsp(
                    MtSubsys::Sys,
                    sys_cmd::VERSION,
                    &buf[..len],
                ));
            }
            sys_cmd::SET_EXTADDR => match SysSetExtAddrReq::decode(frame.payload) {
                Ok(req) => {
                    let status = if self.set_osal_if_changed(NV_EXTADDR, &req.ext_addr) {
                        self.ieee_addr = req.ext_addr;
                        ZnpStatus::Success.as_u8()
                    } else {
                        ZnpStatus::NvOperFailed.as_u8()
                    };
                    emit_status_srsp(MtSubsys::Sys, sys_cmd::SET_EXTADDR, status, on_response);
                }
                Err(_) => {
                    emit_status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::SET_EXTADDR,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            },
            sys_cmd::GET_EXTADDR => {
                let addr = self.ieee_addr;
                on_response(MtFrameRef::srsp(MtSubsys::Sys, sys_cmd::GET_EXTADDR, &addr));
            }
            sys_cmd::OSAL_NV_ITEM_INIT => {
                let parsed = if frame.payload.len() >= 5 {
                    let id = u16::from_le_bytes([frame.payload[0], frame.payload[1]]);
                    let item_len = u16::from_le_bytes([frame.payload[2], frame.payload[3]]);
                    let init_len = usize::from(frame.payload[4]);
                    frame
                        .payload
                        .get(5..5 + init_len)
                        .map(|init_data| (id, item_len, init_data))
                } else {
                    None
                };
                match parsed {
                    Some((id, item_len, init_data)) => {
                        let status = match self.nv_try_effective_len(
                            NV_SYS_ID_OSAL,
                            id,
                            NV_OSAL_SUB_ID,
                        ) {
                            Err(()) => ZnpStatus::NvOperFailed.as_u8(),
                            Ok(Some(_)) => ZnpStatus::Success.as_u8(),
                            Ok(None) => {
                                let target_len = usize::from(item_len).max(init_data.len());
                                if target_len > MAX_NV_ITEM_LEN {
                                    ZnpStatus::NvBadItemLen.as_u8()
                                } else if target_len <= 256 {
                                    let mut buf = Zeroizing::new([0u8; 256]);
                                    let copy_len = init_data.len().min(target_len);
                                    buf[..copy_len].copy_from_slice(&init_data[..copy_len]);
                                    if self.nv.try_set(
                                        NV_SYS_ID_OSAL,
                                        id,
                                        NV_OSAL_SUB_ID,
                                        &buf[..target_len],
                                    ) {
                                        self.clear_virtual_nv_tombstone(
                                            NV_SYS_ID_OSAL,
                                            id,
                                            NV_OSAL_SUB_ID,
                                        );
                                        self.sync_from_osal_nv(id, &buf[..target_len]);
                                        ZnpStatus::NvItemUninit.as_u8()
                                    } else {
                                        ZnpStatus::NvOperFailed.as_u8()
                                    }
                                } else {
                                    let mut buf = vec![0u8; target_len];
                                    let copy_len = init_data.len().min(target_len);
                                    buf[..copy_len].copy_from_slice(&init_data[..copy_len]);
                                    let status = if self
                                        .nv
                                        .try_set(NV_SYS_ID_OSAL, id, NV_OSAL_SUB_ID, &buf)
                                    {
                                        self.clear_virtual_nv_tombstone(
                                            NV_SYS_ID_OSAL,
                                            id,
                                            NV_OSAL_SUB_ID,
                                        );
                                        self.sync_from_osal_nv(id, &buf);
                                        ZnpStatus::NvItemUninit.as_u8()
                                    } else {
                                        ZnpStatus::NvOperFailed.as_u8()
                                    };
                                    buf.as_mut_slice().zeroize();
                                    status
                                }
                            }
                        };
                        emit_status_srsp(
                            MtSubsys::Sys,
                            sys_cmd::OSAL_NV_ITEM_INIT,
                            status,
                            on_response,
                        );
                    }
                    None => {
                        emit_status_srsp(
                            MtSubsys::Sys,
                            sys_cmd::OSAL_NV_ITEM_INIT,
                            ZnpStatus::InvalidParam.as_u8(),
                            on_response,
                        );
                    }
                }
            }
            sys_cmd::OSAL_NV_READ => match SysOsalNvReadReq::decode(frame.payload) {
                Ok(req) => {
                    self.emit_nv_read_rsp(
                        sys_cmd::OSAL_NV_READ,
                        NV_SYS_ID_OSAL,
                        req.id,
                        NV_OSAL_SUB_ID,
                        usize::from(req.offset),
                        None,
                        on_response,
                    );
                }
                Err(_) => {
                    let buf = [ZnpStatus::InvalidParam.as_u8(), 0];
                    on_response(MtFrameRef::srsp(MtSubsys::Sys, sys_cmd::OSAL_NV_READ, &buf));
                }
            },
            sys_cmd::OSAL_NV_WRITE => {
                if frame.payload.len() >= 4 {
                    let id = u16::from_le_bytes([frame.payload[0], frame.payload[1]]);
                    let offset = usize::from(frame.payload[2]);
                    let len = usize::from(frame.payload[3]);
                    if let Some(value) = frame.payload.get(4..4 + len) {
                        let status =
                            self.write_nv_slice(NV_SYS_ID_OSAL, id, NV_OSAL_SUB_ID, offset, value);
                        emit_status_srsp(
                            MtSubsys::Sys,
                            sys_cmd::OSAL_NV_WRITE,
                            status,
                            on_response,
                        );
                    } else {
                        emit_status_srsp(
                            MtSubsys::Sys,
                            sys_cmd::OSAL_NV_WRITE,
                            ZnpStatus::InvalidParam.as_u8(),
                            on_response,
                        );
                    }
                } else {
                    emit_status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::OSAL_NV_WRITE,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            }
            sys_cmd::OSAL_NV_DELETE => match SysOsalNvDeleteReq::decode(frame.payload) {
                Ok(req) => {
                    let status = match self.nv.try_len(NV_SYS_ID_OSAL, req.id, NV_OSAL_SUB_ID) {
                        Err(()) => ZnpStatus::NvOperFailed.as_u8(),
                        Ok(Some(len)) if len != usize::from(req.item_len) => {
                            ZnpStatus::NvBadItemLen.as_u8()
                        }
                        Ok(Some(_)) => {
                            if self.nv.delete_osal(req.id) {
                                let _ = self.tombstone_virtual_nv(
                                    NV_SYS_ID_OSAL,
                                    req.id,
                                    NV_OSAL_SUB_ID,
                                );
                                ZnpStatus::Success.as_u8()
                            } else {
                                ZnpStatus::NvOperFailed.as_u8()
                            }
                        }
                        Ok(None) => {
                            match self.nv_default_len_active(NV_SYS_ID_OSAL, req.id, NV_OSAL_SUB_ID)
                            {
                                None => ZnpStatus::NvItemUninit.as_u8(),
                                Some(len) if len != usize::from(req.item_len) => {
                                    ZnpStatus::NvBadItemLen.as_u8()
                                }
                                Some(_) => {
                                    let _ = self.tombstone_virtual_nv(
                                        NV_SYS_ID_OSAL,
                                        req.id,
                                        NV_OSAL_SUB_ID,
                                    );
                                    ZnpStatus::Success.as_u8()
                                }
                            }
                        }
                    };
                    emit_status_srsp(MtSubsys::Sys, sys_cmd::OSAL_NV_DELETE, status, on_response);
                }
                Err(_) => {
                    emit_status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::OSAL_NV_DELETE,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            },
            sys_cmd::OSAL_NV_LENGTH => match SysOsalNvLengthReq::decode(frame.payload) {
                Ok(req) => {
                    let len = self
                        .nv_effective_len(NV_SYS_ID_OSAL, req.id, NV_OSAL_SUB_ID)
                        .unwrap_or(0)
                        .min(u16::MAX as usize) as u16;
                    let bytes = len.to_le_bytes();
                    on_response(MtFrameRef::srsp(
                        MtSubsys::Sys,
                        sys_cmd::OSAL_NV_LENGTH,
                        &bytes,
                    ));
                }
                Err(_) => {
                    let bytes = 0u16.to_le_bytes();
                    on_response(MtFrameRef::srsp(
                        MtSubsys::Sys,
                        sys_cmd::OSAL_NV_LENGTH,
                        &bytes,
                    ));
                }
            },
            sys_cmd::OSAL_NV_READ_EXT => match SysOsalNvReadExtReq::decode(frame.payload) {
                Ok(req) => {
                    self.emit_nv_read_rsp(
                        sys_cmd::OSAL_NV_READ_EXT,
                        NV_SYS_ID_OSAL,
                        req.id,
                        NV_OSAL_SUB_ID,
                        usize::from(req.offset),
                        None,
                        on_response,
                    );
                }
                Err(_) => {
                    let buf = [ZnpStatus::InvalidParam.as_u8(), 0];
                    on_response(MtFrameRef::srsp(
                        MtSubsys::Sys,
                        sys_cmd::OSAL_NV_READ_EXT,
                        &buf,
                    ));
                }
            },
            sys_cmd::OSAL_NV_WRITE_EXT => {
                if frame.payload.len() >= 5 {
                    let id = u16::from_le_bytes([frame.payload[0], frame.payload[1]]);
                    let offset =
                        usize::from(u16::from_le_bytes([frame.payload[2], frame.payload[3]]));
                    let len = usize::from(frame.payload[4]);
                    if let Some(value) = frame.payload.get(5..5 + len) {
                        let status =
                            self.write_nv_slice(NV_SYS_ID_OSAL, id, NV_OSAL_SUB_ID, offset, value);
                        emit_status_srsp(
                            MtSubsys::Sys,
                            sys_cmd::OSAL_NV_WRITE_EXT,
                            status,
                            on_response,
                        );
                    } else {
                        emit_status_srsp(
                            MtSubsys::Sys,
                            sys_cmd::OSAL_NV_WRITE_EXT,
                            ZnpStatus::InvalidParam.as_u8(),
                            on_response,
                        );
                    }
                } else {
                    emit_status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::OSAL_NV_WRITE_EXT,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            }
            sys_cmd::STACK_TUNE => match SysStackTuneReq::decode(frame.payload) {
                Ok(req) => {
                    if req.operation == 0x00 {
                        self.tx_power = req.value;
                    }
                    let buf = [req.value as u8];
                    on_response(MtFrameRef::srsp(MtSubsys::Sys, sys_cmd::STACK_TUNE, &buf));
                    if req.operation == 0x00 {
                        on_action(ZnpActionRef::SetTxPower { dbm: req.value });
                    }
                }
                Err(_) => {
                    let buf = [self.tx_power as u8];
                    on_response(MtFrameRef::srsp(MtSubsys::Sys, sys_cmd::STACK_TUNE, &buf));
                }
            },
            sys_cmd::SET_TX_POWER => match SysSetTxPowerReq::decode(frame.payload) {
                Ok(req) => {
                    self.tx_power = req.tx_power;
                    emit_status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::SET_TX_POWER,
                        ZnpStatus::Success.as_u8(),
                        on_response,
                    );
                    on_action(ZnpActionRef::SetTxPower { dbm: req.tx_power });
                }
                Err(_) => {
                    emit_status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::SET_TX_POWER,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            },
            sys_cmd::NV_CREATE => match SysNvCreateReq::decode(frame.payload) {
                Ok(req) => {
                    let (sys_id, item_id, sub_id) =
                        normalize_nv_key(req.sys_id, req.item_id, req.sub_id);
                    let status = match self.nv.try_len(sys_id, item_id, sub_id) {
                        Err(()) | Ok(Some(_)) => ZnpStatus::NvOperFailed.as_u8(),
                        Ok(None) if req.length as usize > MAX_NV_ITEM_LEN => {
                            ZnpStatus::NvBadItemLen.as_u8()
                        }
                        Ok(None) => {
                            static ZEROS: [u8; 256] = [0u8; 256];
                            let len = req.length as usize;
                            let written = if len <= ZEROS.len() {
                                self.nv.try_set(sys_id, item_id, sub_id, &ZEROS[..len])
                            } else {
                                let zeros = vec![0u8; len];
                                self.nv.try_set(sys_id, item_id, sub_id, &zeros)
                            };
                            if written {
                                self.clear_virtual_nv_tombstone(sys_id, item_id, sub_id);
                                ZnpStatus::Success.as_u8()
                            } else {
                                ZnpStatus::NvOperFailed.as_u8()
                            }
                        }
                    };
                    emit_status_srsp(MtSubsys::Sys, sys_cmd::NV_CREATE, status, on_response);
                }
                Err(_) => {
                    emit_status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::NV_CREATE,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            },
            sys_cmd::NV_DELETE => match SysNvKeyReq::decode(frame.payload) {
                Ok(req) => {
                    let (sys_id, item_id, sub_id) =
                        normalize_nv_key(req.sys_id, req.item_id, req.sub_id);
                    let status = match self.nv.try_len(sys_id, item_id, sub_id) {
                        Err(()) => ZnpStatus::NvOperFailed.as_u8(),
                        Ok(Some(_)) => {
                            if self.nv.delete(sys_id, item_id, sub_id) {
                                let _ = self.tombstone_virtual_nv(sys_id, item_id, sub_id);
                                ZnpStatus::Success.as_u8()
                            } else {
                                ZnpStatus::NvOperFailed.as_u8()
                            }
                        }
                        Ok(None) => {
                            if self.tombstone_virtual_nv(sys_id, item_id, sub_id) {
                                ZnpStatus::Success.as_u8()
                            } else {
                                ZnpStatus::NvOperFailed.as_u8()
                            }
                        }
                    };
                    emit_status_srsp(MtSubsys::Sys, sys_cmd::NV_DELETE, status, on_response);
                }
                Err(_) => {
                    emit_status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::NV_DELETE,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            },
            sys_cmd::NV_LENGTH => match SysNvKeyReq::decode(frame.payload) {
                Ok(req) => {
                    let (sys_id, item_id, sub_id) =
                        normalize_nv_key(req.sys_id, req.item_id, req.sub_id);
                    let len = self.nv_effective_len(sys_id, item_id, sub_id).unwrap_or(0) as u32;
                    let bytes = len.to_le_bytes();
                    on_response(MtFrameRef::srsp(MtSubsys::Sys, sys_cmd::NV_LENGTH, &bytes));
                }
                Err(_) => {
                    let bytes = 0u32.to_le_bytes();
                    on_response(MtFrameRef::srsp(MtSubsys::Sys, sys_cmd::NV_LENGTH, &bytes));
                }
            },
            sys_cmd::NV_READ => match SysNvReadReq::decode(frame.payload) {
                Ok(req) => {
                    let (sys_id, item_id, sub_id) =
                        normalize_nv_key(req.sys_id, req.item_id, req.sub_id);
                    self.emit_nv_read_rsp(
                        sys_cmd::NV_READ,
                        sys_id,
                        item_id,
                        sub_id,
                        usize::from(req.offset),
                        Some(usize::from(req.len)),
                        on_response,
                    );
                }
                Err(_) => {
                    let buf = [ZnpStatus::InvalidParam.as_u8(), 0];
                    on_response(MtFrameRef::srsp(MtSubsys::Sys, sys_cmd::NV_READ, &buf));
                }
            },
            sys_cmd::NV_WRITE => {
                if frame.payload.len() >= 8 {
                    let raw_sys_id = frame.payload[0];
                    let raw_item_id = u16::from_le_bytes([frame.payload[1], frame.payload[2]]);
                    let raw_sub_id = u16::from_le_bytes([frame.payload[3], frame.payload[4]]);
                    let (sys_id, item_id, sub_id) =
                        normalize_nv_key(raw_sys_id, raw_item_id, raw_sub_id);
                    let offset =
                        usize::from(u16::from_le_bytes([frame.payload[5], frame.payload[6]]));
                    let len = usize::from(frame.payload[7]);
                    if let Some(value) = frame.payload.get(8..8 + len) {
                        let status = self.write_nv_slice(sys_id, item_id, sub_id, offset, value);
                        emit_status_srsp(MtSubsys::Sys, sys_cmd::NV_WRITE, status, on_response);
                    } else {
                        emit_status_srsp(
                            MtSubsys::Sys,
                            sys_cmd::NV_WRITE,
                            ZnpStatus::InvalidParam.as_u8(),
                            on_response,
                        );
                    }
                } else {
                    emit_status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::NV_WRITE,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            }
            sys_cmd::NV_UPDATE => {
                if frame.payload.len() >= 6 {
                    let raw_sys_id = frame.payload[0];
                    let raw_item_id = u16::from_le_bytes([frame.payload[1], frame.payload[2]]);
                    let raw_sub_id = u16::from_le_bytes([frame.payload[3], frame.payload[4]]);
                    let (sys_id, item_id, sub_id) =
                        normalize_nv_key(raw_sys_id, raw_item_id, raw_sub_id);
                    let len = usize::from(frame.payload[5]);
                    if let Some(value) = frame.payload.get(6..6 + len) {
                        let status = if self.set_nv_if_changed(sys_id, item_id, sub_id, value) {
                            if sys_id == NV_SYS_ID_OSAL && sub_id == NV_OSAL_SUB_ID {
                                self.sync_from_osal_nv(item_id, value);
                            }
                            ZnpStatus::Success.as_u8()
                        } else {
                            ZnpStatus::NvOperFailed.as_u8()
                        };
                        emit_status_srsp(MtSubsys::Sys, sys_cmd::NV_UPDATE, status, on_response);
                    } else {
                        emit_status_srsp(
                            MtSubsys::Sys,
                            sys_cmd::NV_UPDATE,
                            ZnpStatus::InvalidParam.as_u8(),
                            on_response,
                        );
                    }
                } else {
                    emit_status_srsp(
                        MtSubsys::Sys,
                        sys_cmd::NV_UPDATE,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            }
            _ => {
                if frame.cmd_type == MtCmdType::Sreq {
                    emit_rpc_error(rpc_err::COMMAND_ID_NOT_SUPPORTED, frame, on_response);
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // AF subsystem
    // -----------------------------------------------------------------------

    #[inline(never)]
    fn handle_af_ref(
        &mut self,
        frame: MtFrameRef<'_>,
        on_response: &mut dyn FnMut(MtFrameRef<'_>),
        on_action: &mut dyn FnMut(ZnpActionRef<'_>),
    ) {
        match frame.cmd1 {
            af_cmd::REGISTER => match AfRegisterReq::decode(frame.payload) {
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
                    emit_status_srsp(MtSubsys::Af, af_cmd::REGISTER, status, on_response);
                }
                Err(_) => {
                    emit_status_srsp(
                        MtSubsys::Af,
                        af_cmd::REGISTER,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            },
            af_cmd::DELETE => match AfDeleteReq::decode(frame.payload) {
                Ok(req) => {
                    if self.interpan_endpoint == Some(req.endpoint) {
                        self.interpan_endpoint = None;
                    }
                    let status = if self.endpoints.remove(&req.endpoint).is_some() {
                        ZnpStatus::Success.as_u8()
                    } else {
                        ZnpStatus::Failure.as_u8()
                    };
                    emit_status_srsp(MtSubsys::Af, af_cmd::DELETE, status, on_response);
                }
                Err(_) => {
                    emit_status_srsp(
                        MtSubsys::Af,
                        af_cmd::DELETE,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            },
            af_cmd::DATA_REQUEST => match AfDataRequestRef::decode(frame.payload) {
                Ok(req) => {
                    let mut dst_addr = [0u8; 8];
                    dst_addr[0..2].copy_from_slice(&req.dst_addr.to_le_bytes());
                    emit_status_srsp(
                        MtSubsys::Af,
                        af_cmd::DATA_REQUEST,
                        ZnpStatus::Success.as_u8(),
                        on_response,
                    );
                    on_action(ZnpActionRef::SendAfData(AfSendRequestRef {
                        dst_addr_mode: if req.dst_addr >= 0xFFF8 { 0x0F } else { 0x02 },
                        dst_addr,
                        dst_endpoint: req.dst_endpoint,
                        dst_pan_id: self.pan_id,
                        src_endpoint: req.src_endpoint,
                        cluster_id: req.cluster_id,
                        trans_id: req.trans_id,
                        options: req.options,
                        radius: req.radius,
                        relay_list: &[],
                        data: req.data,
                    }));
                }
                Err(_) => {
                    emit_status_srsp(
                        MtSubsys::Af,
                        af_cmd::DATA_REQUEST,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            },
            af_cmd::DATA_REQUEST_EXT => match AfDataRequestExtRef::decode(frame.payload) {
                Ok(req) => {
                    emit_status_srsp(
                        MtSubsys::Af,
                        af_cmd::DATA_REQUEST_EXT,
                        ZnpStatus::Success.as_u8(),
                        on_response,
                    );
                    on_action(ZnpActionRef::SendAfData(AfSendRequestRef {
                        dst_addr_mode: req.dst_addr_mode,
                        dst_addr: req.dst_addr,
                        dst_endpoint: req.dst_endpoint,
                        dst_pan_id: req.dst_pan_id,
                        src_endpoint: req.src_endpoint,
                        cluster_id: req.cluster_id,
                        trans_id: req.trans_id,
                        options: req.options,
                        radius: req.radius,
                        relay_list: &[],
                        data: req.data,
                    }));
                }
                Err(_) => {
                    emit_status_srsp(
                        MtSubsys::Af,
                        af_cmd::DATA_REQUEST_EXT,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            },
            af_cmd::DATA_REQUEST_SRC_RTG => match AfDataRequestSrcRtgRef::decode(frame.payload) {
                Ok(req) => {
                    let mut dst_addr = [0u8; 8];
                    dst_addr[0..2].copy_from_slice(&req.dst_addr.to_le_bytes());
                    emit_status_srsp(
                        MtSubsys::Af,
                        af_cmd::DATA_REQUEST_SRC_RTG,
                        ZnpStatus::Success.as_u8(),
                        on_response,
                    );
                    on_action(ZnpActionRef::SendAfData(AfSendRequestRef {
                        dst_addr_mode: if req.dst_addr >= 0xFFF8 { 0x0F } else { 0x02 },
                        dst_addr,
                        dst_endpoint: req.dst_endpoint,
                        dst_pan_id: self.pan_id,
                        src_endpoint: req.src_endpoint,
                        cluster_id: req.cluster_id,
                        trans_id: req.trans_id,
                        options: req.options,
                        radius: req.radius,
                        relay_list: req.relays(),
                        data: req.data,
                    }));
                }
                Err(_) => {
                    emit_status_srsp(
                        MtSubsys::Af,
                        af_cmd::DATA_REQUEST_SRC_RTG,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            },
            af_cmd::INTER_PAN_CTL => match AfInterPanCtlReq::decode(frame.payload) {
                Ok(req) => match InterPanCtlCmd::from_u8(req.cmd) {
                    Some(InterPanCtlCmd::Clr) => {
                        self.interpan_channel = None;
                        emit_status_srsp(
                            MtSubsys::Af,
                            af_cmd::INTER_PAN_CTL,
                            ZnpStatus::Success.as_u8(),
                            on_response,
                        );
                        on_action(ZnpActionRef::InterPanCtl {
                            cmd: InterPanCtlCmd::Clr.as_u8(),
                            channel: None,
                            endpoint: None,
                        });
                    }
                    Some(InterPanCtlCmd::Set)
                        if req.data_len >= 1 && (11..=26).contains(&req.data[0]) =>
                    {
                        let ch = req.data[0];
                        self.interpan_channel = Some(ch);
                        emit_status_srsp(
                            MtSubsys::Af,
                            af_cmd::INTER_PAN_CTL,
                            ZnpStatus::Success.as_u8(),
                            on_response,
                        );
                        on_action(ZnpActionRef::InterPanCtl {
                            cmd: InterPanCtlCmd::Set.as_u8(),
                            channel: Some(ch),
                            endpoint: None,
                        });
                    }
                    Some(InterPanCtlCmd::Reg)
                        if req.data_len >= 1 && self.endpoints.contains_key(&req.data[0]) =>
                    {
                        let ep = req.data[0];
                        self.interpan_endpoint = Some(ep);
                        emit_status_srsp(
                            MtSubsys::Af,
                            af_cmd::INTER_PAN_CTL,
                            ZnpStatus::Success.as_u8(),
                            on_response,
                        );
                        on_action(ZnpActionRef::InterPanCtl {
                            cmd: InterPanCtlCmd::Reg.as_u8(),
                            channel: None,
                            endpoint: Some(ep),
                        });
                    }
                    Some(InterPanCtlCmd::Chk) if req.data_len >= 3 => {
                        let pan_id = u16::from_le_bytes([req.data[0], req.data[1]]);
                        let ep = req.data[2];
                        let status = if ep == 0xFE || (pan_id != 0 && pan_id != self.pan_id) {
                            ZnpStatus::Success.as_u8()
                        } else {
                            ZnpStatus::Failure.as_u8()
                        };
                        emit_status_srsp(MtSubsys::Af, af_cmd::INTER_PAN_CTL, status, on_response);
                    }
                    _ => {
                        emit_status_srsp(
                            MtSubsys::Af,
                            af_cmd::INTER_PAN_CTL,
                            ZnpStatus::InvalidParam.as_u8(),
                            on_response,
                        );
                    }
                },
                Err(_) => {
                    emit_status_srsp(
                        MtSubsys::Af,
                        af_cmd::INTER_PAN_CTL,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            },
            _ => {
                if frame.cmd_type == MtCmdType::Sreq {
                    emit_rpc_error(rpc_err::COMMAND_ID_NOT_SUPPORTED, frame, on_response);
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // ZDO subsystem
    // -----------------------------------------------------------------------

    #[inline(never)]
    fn handle_zdo_ref(
        &mut self,
        frame: MtFrameRef<'_>,
        on_response: &mut dyn FnMut(MtFrameRef<'_>),
        on_action: &mut dyn FnMut(ZnpActionRef<'_>),
    ) {
        match frame.cmd1 {
            zdo_cmd::STARTUP_FROM_APP => match ZdoStartupFromAppReq::decode(frame.payload) {
                Ok(_) => {
                    let mut flag_buf = [0u8; 1];
                    let restored = self
                        .nv
                        .get_into(
                            NV_SYS_ID_OSAL,
                            NV_BDBNODEISONANETWORK,
                            NV_OSAL_SUB_ID,
                            &mut flag_buf,
                        )
                        .is_some_and(|n| n >= 1 && flag_buf[0] != 0);
                    self.device_state = ZdoDeviceState::CoordStarting;
                    // 0x00 = RestoredNetworkState, 0x01 = NewNetworkState.
                    let status = if restored { 0x00 } else { 0x01 };
                    emit_status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::STARTUP_FROM_APP,
                        status,
                        on_response,
                    );
                    on_action(self.build_form_network_action_ref());
                }
                Err(_) => {
                    emit_status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::STARTUP_FROM_APP,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            },
            zdo_cmd::ACTIVE_EP_REQ => {
                if frame.payload.len() < 4 {
                    emit_status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::ACTIVE_EP_REQ,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                    return;
                }
                emit_status_srsp(
                    MtSubsys::Zdo,
                    zdo_cmd::ACTIVE_EP_REQ,
                    ZnpStatus::Success.as_u8(),
                    on_response,
                );
                let dst_addr = u16::from_le_bytes([frame.payload[0], frame.payload[1]]);
                let nwk_addr_of_interest = u16::from_le_bytes([frame.payload[2], frame.payload[3]]);
                if dst_addr == self.short_addr {
                    if nwk_addr_of_interest != self.short_addr {
                        let mut p = [0u8; 6];
                        p[0..2].copy_from_slice(&self.short_addr.to_le_bytes()); // srcaddr
                        p[2] = 0x81; // ZDO_DEVICE_NOT_FOUND
                        p[3..5].copy_from_slice(&nwk_addr_of_interest.to_le_bytes()); // nwkaddr
                        p[5] = 0; // activeepcount
                        on_response(MtFrameRef::areq(MtSubsys::Zdo, zdo_cmd::ACTIVE_EP_RSP, &p));
                    } else {
                        let count = self.endpoints.len().min(MAX_PAYLOAD_LEN - 6);
                        let mut p = [0u8; MAX_PAYLOAD_LEN];
                        p[0..2].copy_from_slice(&self.short_addr.to_le_bytes()); // srcaddr
                        p[2] = ZnpStatus::Success.as_u8(); // status
                        p[3..5].copy_from_slice(&self.short_addr.to_le_bytes()); // nwkaddr
                        p[5] = count as u8; // activeepcount
                        for (slot, &ep) in p[6..6 + count].iter_mut().zip(self.endpoints.keys()) {
                            *slot = ep;
                        }
                        on_response(MtFrameRef::areq(
                            MtSubsys::Zdo,
                            zdo_cmd::ACTIVE_EP_RSP,
                            &p[..6 + count],
                        ));
                    }
                } else {
                    on_action(ZnpActionRef::SendZdo {
                        cluster_id: u16::from(frame.cmd1),
                        payload: frame.payload,
                    });
                }
            }
            zdo_cmd::NODE_DESC_REQ => {
                if frame.payload.len() < 4 {
                    emit_status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::NODE_DESC_REQ,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                    return;
                }
                emit_status_srsp(
                    MtSubsys::Zdo,
                    zdo_cmd::NODE_DESC_REQ,
                    ZnpStatus::Success.as_u8(),
                    on_response,
                );
                let dst_addr = u16::from_le_bytes([frame.payload[0], frame.payload[1]]);
                let nwk_addr_of_interest = u16::from_le_bytes([frame.payload[2], frame.payload[3]]);
                if dst_addr == self.short_addr {
                    if nwk_addr_of_interest != self.short_addr {
                        let mut p = [0u8; 18];
                        p[0..2].copy_from_slice(&self.short_addr.to_le_bytes()); // srcaddr
                        p[2] = 0x81; // ZDO_DEVICE_NOT_FOUND
                        p[3..5].copy_from_slice(&nwk_addr_of_interest.to_le_bytes()); // nwkaddr
                        on_response(MtFrameRef::areq(MtSubsys::Zdo, zdo_cmd::NODE_DESC_RSP, &p));
                    } else {
                        let mut p = [0u8; 18];
                        p[0..2].copy_from_slice(&self.short_addr.to_le_bytes()); // srcaddr
                        p[2] = ZnpStatus::Success.as_u8(); // status
                        p[3..5].copy_from_slice(&self.short_addr.to_le_bytes()); // nwkaddr
                        p[5] = 0x00; // logicaltype=Coordinator(0) | complex/user=0
                        p[6] = 0x40; // apsflags=0 | freqband=2.4GHz (bit 6)
                        p[7] = 0x8F; // maccapflags (Coordinator, FFD, mains, rxOn, allocAddr)
                        p[8..10].copy_from_slice(&0x0000u16.to_le_bytes()); // manufacturercode
                        p[10] = 82; // maxbuffersize (82, matching aps_zcl.rs)
                        p[11..13].copy_from_slice(&82u16.to_le_bytes()); // maxintransfersize (82)
                        p[13..15].copy_from_slice(&0x2C41u16.to_le_bytes()); // servermask (Primary TC | Network Manager | Stack Rev 22)
                        p[15..17].copy_from_slice(&82u16.to_le_bytes()); // maxouttransfersize (82)
                        p[17] = 0x00; // descriptorcap
                        on_response(MtFrameRef::areq(MtSubsys::Zdo, zdo_cmd::NODE_DESC_RSP, &p));
                    }
                } else {
                    on_action(ZnpActionRef::SendZdo {
                        cluster_id: u16::from(frame.cmd1),
                        payload: frame.payload,
                    });
                }
            }
            zdo_cmd::SIMPLE_DESC_REQ => {
                if frame.payload.len() < 5 {
                    emit_status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::SIMPLE_DESC_REQ,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                    return;
                }
                emit_status_srsp(
                    MtSubsys::Zdo,
                    zdo_cmd::SIMPLE_DESC_REQ,
                    ZnpStatus::Success.as_u8(),
                    on_response,
                );
                let dst_addr = u16::from_le_bytes([frame.payload[0], frame.payload[1]]);
                let nwk_addr_of_interest = u16::from_le_bytes([frame.payload[2], frame.payload[3]]);
                if dst_addr == self.short_addr {
                    if nwk_addr_of_interest != self.short_addr {
                        let mut p = [0u8; 6];
                        p[0..2].copy_from_slice(&self.short_addr.to_le_bytes());
                        p[2] = 0x81; // ZDO_DEVICE_NOT_FOUND
                        p[3..5].copy_from_slice(&nwk_addr_of_interest.to_le_bytes());
                        p[5] = 0;
                        on_response(MtFrameRef::areq(
                            MtSubsys::Zdo,
                            zdo_cmd::SIMPLE_DESC_RSP,
                            &p,
                        ));
                    } else {
                        let ep_id = frame.payload[4];
                        if let Some(ep) = self.endpoints.get(&ep_id) {
                            let max_clusters = (MAX_PAYLOAD_LEN - 14) / 2;
                            let in_count = ep.in_clusters.len().min(max_clusters);
                            let out_count = ep.out_clusters.len().min(max_clusters - in_count);
                            let desc_len = 8 + in_count * 2 + out_count * 2;
                            let mut p = [0u8; MAX_PAYLOAD_LEN];
                            p[0..2].copy_from_slice(&self.short_addr.to_le_bytes()); // srcaddr
                            p[2] = ZnpStatus::Success.as_u8(); // status
                            p[3..5].copy_from_slice(&self.short_addr.to_le_bytes()); // nwkaddr
                            p[5] = desc_len as u8; // len
                            p[6] = ep.endpoint;
                            p[7..9].copy_from_slice(&ep.app_prof_id.to_le_bytes());
                            p[9..11].copy_from_slice(&ep.app_device_id.to_le_bytes());
                            p[11] = ep.app_dev_ver;
                            p[12] = in_count as u8;
                            let mut off = 13;
                            for &c in ep.in_clusters.iter().take(in_count) {
                                p[off..off + 2].copy_from_slice(&c.to_le_bytes());
                                off += 2;
                            }
                            p[off] = out_count as u8;
                            off += 1;
                            for &c in ep.out_clusters.iter().take(out_count) {
                                p[off..off + 2].copy_from_slice(&c.to_le_bytes());
                                off += 2;
                            }
                            on_response(MtFrameRef::areq(
                                MtSubsys::Zdo,
                                zdo_cmd::SIMPLE_DESC_RSP,
                                &p[..off],
                            ));
                        } else {
                            let mut p = [0u8; 6];
                            p[0..2].copy_from_slice(&self.short_addr.to_le_bytes());
                            p[2] = if matches!(ep_id, 1..=240 | 242) {
                                0x83 // ZDO_NOT_ACTIVE
                            } else {
                                0x82 // ZDO_INVALID_EP
                            };
                            p[3..5].copy_from_slice(&self.short_addr.to_le_bytes());
                            p[5] = 0;
                            on_response(MtFrameRef::areq(
                                MtSubsys::Zdo,
                                zdo_cmd::SIMPLE_DESC_RSP,
                                &p,
                            ));
                        }
                    }
                } else {
                    on_action(ZnpActionRef::SendZdo {
                        cluster_id: u16::from(frame.cmd1),
                        payload: frame.payload,
                    });
                }
            }
            zdo_cmd::POWER_DESC_REQ => {
                if frame.payload.len() < 4 {
                    emit_status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::POWER_DESC_REQ,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                    return;
                }
                emit_status_srsp(
                    MtSubsys::Zdo,
                    zdo_cmd::POWER_DESC_REQ,
                    ZnpStatus::Success.as_u8(),
                    on_response,
                );
                let dst_addr = u16::from_le_bytes([frame.payload[0], frame.payload[1]]);
                let nwk_addr_of_interest = u16::from_le_bytes([frame.payload[2], frame.payload[3]]);
                if dst_addr == self.short_addr {
                    if nwk_addr_of_interest != self.short_addr {
                        let mut p = [0u8; 7];
                        p[0..2].copy_from_slice(&self.short_addr.to_le_bytes());
                        p[2] = 0x81; // ZDO_DEVICE_NOT_FOUND
                        p[3..5].copy_from_slice(&nwk_addr_of_interest.to_le_bytes());
                        on_response(MtFrameRef::areq(MtSubsys::Zdo, zdo_cmd::POWER_DESC_RSP, &p));
                    } else {
                        // SWRA198 §3.12.2.4: [SrcAddr(2), Status(1), NwkAddr(2), PowerDesc(2)]
                        // PowerDesc = 0xC110 (constant mains power, receiver on when idle, full level).
                        let mut p = [0u8; 7];
                        p[0..2].copy_from_slice(&self.short_addr.to_le_bytes());
                        p[2] = ZnpStatus::Success.as_u8();
                        p[3..5].copy_from_slice(&self.short_addr.to_le_bytes());
                        p[5..7].copy_from_slice(&0xC110u16.to_le_bytes());
                        on_response(MtFrameRef::areq(MtSubsys::Zdo, zdo_cmd::POWER_DESC_RSP, &p));
                    }
                } else {
                    on_action(ZnpActionRef::SendZdo {
                        cluster_id: u16::from(frame.cmd1),
                        payload: frame.payload,
                    });
                }
            }
            zdo_cmd::MATCH_DESC_REQ => {
                if frame.payload.len() < 8 {
                    emit_status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::MATCH_DESC_REQ,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                    return;
                }
                let num_in = usize::from(frame.payload[6]);
                let out_cnt_off = 7 + num_in * 2;
                let Some(&num_out_u8) = frame.payload.get(out_cnt_off) else {
                    emit_status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::MATCH_DESC_REQ,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                    return;
                };
                let num_out = usize::from(num_out_u8);
                let total_req_len = out_cnt_off + 1 + num_out * 2;
                if frame.payload.len() < total_req_len {
                    emit_status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::MATCH_DESC_REQ,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                    return;
                }
                emit_status_srsp(
                    MtSubsys::Zdo,
                    zdo_cmd::MATCH_DESC_REQ,
                    ZnpStatus::Success.as_u8(),
                    on_response,
                );
                let dst_addr = u16::from_le_bytes([frame.payload[0], frame.payload[1]]);
                let nwk_addr_of_interest = u16::from_le_bytes([frame.payload[2], frame.payload[3]]);
                if dst_addr == self.short_addr {
                    if nwk_addr_of_interest != self.short_addr && nwk_addr_of_interest < 0xFFF8 {
                        let mut p = [0u8; 6];
                        p[0..2].copy_from_slice(&self.short_addr.to_le_bytes());
                        p[2] = 0x81; // ZDO_DEVICE_NOT_FOUND
                        p[3..5].copy_from_slice(&nwk_addr_of_interest.to_le_bytes());
                        p[5] = 0;
                        on_response(MtFrameRef::areq(MtSubsys::Zdo, zdo_cmd::MATCH_DESC_RSP, &p));
                    } else {
                        let profile_id = u16::from_le_bytes([frame.payload[4], frame.payload[5]]);
                        let in_bytes = &frame.payload[7..out_cnt_off];
                        let out_bytes = &frame.payload[out_cnt_off + 1..total_req_len];
                        let mut p = [0u8; MAX_PAYLOAD_LEN];
                        p[0..2].copy_from_slice(&self.short_addr.to_le_bytes());
                        p[2] = ZnpStatus::Success.as_u8();
                        p[3..5].copy_from_slice(&self.short_addr.to_le_bytes());
                        let mut count = 0usize;
                        let max_eps = MAX_PAYLOAD_LEN - 6;
                        for ep in self.endpoints.values() {
                            if count >= max_eps {
                                break;
                            }
                            if ep.app_prof_id != profile_id && profile_id != 0xFFFF {
                                continue;
                            }
                            let in_match = in_bytes
                                .as_chunks::<2>()
                                .0
                                .iter()
                                .any(|&c| ep.in_clusters.contains(&u16::from_le_bytes(c)));
                            let out_match = out_bytes
                                .as_chunks::<2>()
                                .0
                                .iter()
                                .any(|&c| ep.out_clusters.contains(&u16::from_le_bytes(c)));
                            if in_match || out_match {
                                p[6 + count] = ep.endpoint;
                                count += 1;
                            }
                        }
                        p[5] = count as u8;
                        on_response(MtFrameRef::areq(
                            MtSubsys::Zdo,
                            zdo_cmd::MATCH_DESC_RSP,
                            &p[..6 + count],
                        ));
                    }
                } else {
                    on_action(ZnpActionRef::SendZdo {
                        cluster_id: u16::from(frame.cmd1),
                        payload: frame.payload,
                    });
                }
            }
            zdo_cmd::MGMT_NWK_UPDATE_REQ => {
                // SWRA198 §3.12.1.23 (pp. 140–141): 11-byte payload maps to Zigbee PRO
                // §2.4.3.3.9 OTA cluster 0x0038 (`Mgmt_NWK_Update_req`), NOT 0x0037.
                if frame.payload.len() < 11 {
                    emit_status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::MGMT_NWK_UPDATE_REQ,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                    return;
                }
                emit_status_srsp(
                    MtSubsys::Zdo,
                    zdo_cmd::MGMT_NWK_UPDATE_REQ,
                    ZnpStatus::Success.as_u8(),
                    on_response,
                );
                on_action(ZnpActionRef::SendZdo {
                    cluster_id: 0x0038,
                    payload: frame.payload,
                });
            }
            zdo_cmd::NWK_ADDR_REQ
            | zdo_cmd::IEEE_ADDR_REQ
            | zdo_cmd::BIND_REQ
            | zdo_cmd::UNBIND_REQ
            | zdo_cmd::MGMT_LQI_REQ
            | zdo_cmd::MGMT_RTG_REQ
            | zdo_cmd::MGMT_BIND_REQ
            | zdo_cmd::MGMT_LEAVE_REQ => {
                let valid_len = match frame.cmd1 {
                    zdo_cmd::NWK_ADDR_REQ => frame.payload.len() >= 10,
                    zdo_cmd::IEEE_ADDR_REQ => frame.payload.len() >= 4,
                    zdo_cmd::BIND_REQ | zdo_cmd::UNBIND_REQ => {
                        frame.payload.len() >= 16
                            && (frame.payload[13] != 0x03 || frame.payload.len() >= 23)
                    }
                    zdo_cmd::MGMT_LQI_REQ | zdo_cmd::MGMT_RTG_REQ | zdo_cmd::MGMT_BIND_REQ => {
                        frame.payload.len() >= 3
                    }
                    zdo_cmd::MGMT_LEAVE_REQ => frame.payload.len() >= 11,
                    _ => true,
                };
                if !valid_len {
                    emit_status_srsp(
                        MtSubsys::Zdo,
                        frame.cmd1,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                    return;
                }
                emit_status_srsp(
                    MtSubsys::Zdo,
                    frame.cmd1,
                    ZnpStatus::Success.as_u8(),
                    on_response,
                );
                on_action(ZnpActionRef::SendZdo {
                    cluster_id: u16::from(frame.cmd1),
                    payload: frame.payload,
                });
            }
            zdo_cmd::EXT_ROUTE_DISC | zdo_cmd::EXT_ROUTE_CHECK => {
                emit_status_srsp(
                    MtSubsys::Zdo,
                    frame.cmd1,
                    ZnpStatus::Success.as_u8(),
                    on_response,
                );
            }
            zdo_cmd::EXT_FIND_GROUP => match ZdoExtFindGroupReq::decode(frame.payload) {
                Ok(req) => {
                    match self
                        .groups
                        .iter()
                        .find(|(ep, gid, _)| *ep == req.endpoint && *gid == req.group_id)
                    {
                        Some((_, _, name)) => {
                            let name_len = name.len().min(MAX_PAYLOAD_LEN - 4);
                            let mut buf = [0u8; MAX_PAYLOAD_LEN];
                            buf[0] = ZnpStatus::Success.as_u8();
                            buf[1..3].copy_from_slice(&req.group_id.to_le_bytes());
                            buf[3] = name_len as u8;
                            buf[4..4 + name_len].copy_from_slice(&name[..name_len]);
                            on_response(MtFrameRef::srsp(
                                MtSubsys::Zdo,
                                zdo_cmd::EXT_FIND_GROUP,
                                &buf[..4 + name_len],
                            ));
                        }
                        None => {
                            let buf = [ZnpStatus::Failure.as_u8(), 0x00, 0x00, 0x00];
                            on_response(MtFrameRef::srsp(
                                MtSubsys::Zdo,
                                zdo_cmd::EXT_FIND_GROUP,
                                &buf,
                            ));
                        }
                    }
                }
                Err(_) => {
                    let buf = [ZnpStatus::InvalidParam.as_u8(), 0x00, 0x00, 0x00];
                    on_response(MtFrameRef::srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::EXT_FIND_GROUP,
                        &buf,
                    ));
                }
            },
            zdo_cmd::EXT_ADD_GROUP => match ZdoExtAddGroupReq::decode(frame.payload) {
                Ok(req) => {
                    let status = if self
                        .groups
                        .iter()
                        .any(|(ep, gid, _)| *ep == req.endpoint && *gid == req.group_id)
                    {
                        ZnpStatus::DuplicateEntry.as_u8()
                    } else if self.groups.len() >= MAX_GROUPS {
                        ZnpStatus::MemError.as_u8()
                    } else {
                        self.groups
                            .push((req.endpoint, req.group_id, req.group_name));
                        ZnpStatus::Success.as_u8()
                    };
                    emit_status_srsp(MtSubsys::Zdo, zdo_cmd::EXT_ADD_GROUP, status, on_response);
                }
                Err(_) => {
                    emit_status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::EXT_ADD_GROUP,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            },
            zdo_cmd::EXT_REMOVE_GROUP => match ZdoExtRemoveGroupReq::decode(frame.payload) {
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
                    emit_status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::EXT_REMOVE_GROUP,
                        status,
                        on_response,
                    );
                }
                Err(_) => {
                    emit_status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::EXT_REMOVE_GROUP,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            },
            zdo_cmd::EXT_NWK_INFO => {
                let payload = ZdoExtNwkInfoRsp {
                    short_addr: self.short_addr,
                    dev_state: self.device_state.as_u8(),
                    pan_id: self.pan_id,
                    parent_addr: 0xFFFE,
                    extended_pan_id: self.extended_pan_id,
                    extended_parent_addr: [0u8; 8],
                    channel: self.channel,
                }
                .to_payload();
                on_response(MtFrameRef::srsp(
                    MtSubsys::Zdo,
                    zdo_cmd::EXT_NWK_INFO,
                    &payload,
                ));
            }
            zdo_cmd::MSG_CB_REGISTER => match ZdoMsgCbRegisterReq::decode(frame.payload) {
                Ok(req) => {
                    self.zdo_callbacks.insert(req.cluster_id);
                    emit_status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::MSG_CB_REGISTER,
                        ZnpStatus::Success.as_u8(),
                        on_response,
                    );
                }
                Err(_) => {
                    emit_status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::MSG_CB_REGISTER,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            },
            zdo_cmd::MSG_CB_REMOVE => match ZdoMsgCbRegisterReq::decode(frame.payload) {
                Ok(req) => {
                    let status = if self.zdo_callbacks.remove(&req.cluster_id) {
                        ZnpStatus::Success.as_u8()
                    } else {
                        ZnpStatus::Failure.as_u8()
                    };
                    emit_status_srsp(MtSubsys::Zdo, zdo_cmd::MSG_CB_REMOVE, status, on_response);
                }
                Err(_) => {
                    emit_status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::MSG_CB_REMOVE,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            },
            zdo_cmd::MGMT_PERMIT_JOIN_REQ => match ZdoMgmtPermitJoinReq::decode(frame.payload) {
                Ok(req) => {
                    // EDGE-CASE: Legacy ZNP hosts may pass `0xFF` ("always open"), but
                    // Zigbee 3.0 (BDB 3.0.1 §8.2/§9.5) caps permit-join at 254 s (`0xFE`)
                    // and forbids permanent open joining.
                    let duration = req.duration.min(254);
                    emit_status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::MGMT_PERMIT_JOIN_REQ,
                        ZnpStatus::Success.as_u8(),
                        on_response,
                    );
                    on_action(ZnpActionRef::PermitJoin {
                        addr_mode: req.addr_mode,
                        dst_addr: req.dst_addr,
                        duration,
                        tc_significance: req.tc_significance,
                    });
                }
                Err(_) => {
                    emit_status_srsp(
                        MtSubsys::Zdo,
                        zdo_cmd::MGMT_PERMIT_JOIN_REQ,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            },
            _ => {
                if frame.cmd_type == MtCmdType::Sreq {
                    emit_rpc_error(rpc_err::COMMAND_ID_NOT_SUPPORTED, frame, on_response);
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // UTIL subsystem
    // -----------------------------------------------------------------------

    #[inline(never)]
    fn handle_util_ref(
        &mut self,
        frame: MtFrameRef<'_>,
        on_response: &mut dyn FnMut(MtFrameRef<'_>),
        lookup_short: &dyn Fn(u64) -> Option<u16>,
    ) {
        match frame.cmd1 {
            util_cmd::GET_DEVICE_INFO => {
                let count = self.assoc_devices.len().min(MAX_ASSOC_DEVICES);
                let mut buf = [0u8; MAX_PAYLOAD_LEN];
                buf[0] = ZnpStatus::Success.as_u8();
                buf[1..9].copy_from_slice(&self.ieee_addr);
                buf[9..11].copy_from_slice(&self.short_addr.to_le_bytes());
                buf[11] = 0x07; // Coordinator | Router | EndDevice capable
                buf[12] = self.device_state.as_u8();
                buf[13] = count as u8;
                let mut off = 14;
                for &dev in self.assoc_devices.iter().take(count) {
                    buf[off..off + 2].copy_from_slice(&dev.to_le_bytes());
                    off += 2;
                }
                on_response(MtFrameRef::srsp(
                    MtSubsys::Util,
                    util_cmd::GET_DEVICE_INFO,
                    &buf[..off],
                ));
            }
            util_cmd::GET_NV_INFO => {
                let mut sec_buf = [0u8; 1];
                let security_level = match self.nv.get_into(
                    NV_SYS_ID_OSAL,
                    NV_SECURITY_LEVEL,
                    NV_OSAL_SUB_ID,
                    &mut sec_buf,
                ) {
                    Some(n) if n >= 1 => sec_buf[0],
                    _ => DEFAULT_SECURITY_LEVEL,
                };
                let mut payload = Zeroizing::new([0u8; 32]);
                payload[0] = ZnpStatus::Success.as_u8();
                payload[1..9].copy_from_slice(&self.ieee_addr);
                payload[9..13].copy_from_slice(&self.primary_channel_mask.to_le_bytes());
                payload[13..15].copy_from_slice(&self.pan_id.to_le_bytes());
                payload[15] = security_level;
                if self.nv.get_into(
                    NV_SYS_ID_OSAL,
                    NV_PRECFGKEY,
                    NV_OSAL_SUB_ID,
                    &mut payload[16..32],
                ) != Some(16)
                {
                    payload[0] |= 1 << 4;
                    payload[16..32].fill(0xFF);
                }
                on_response(MtFrameRef::srsp(
                    MtSubsys::Util,
                    util_cmd::GET_NV_INFO,
                    &payload[..],
                ));
            }
            util_cmd::LED_CONTROL => match UtilLedControlReq::decode(frame.payload) {
                Ok(_) => {
                    emit_status_srsp(
                        MtSubsys::Util,
                        util_cmd::LED_CONTROL,
                        ZnpStatus::Success.as_u8(),
                        on_response,
                    );
                }
                Err(_) => {
                    emit_status_srsp(
                        MtSubsys::Util,
                        util_cmd::LED_CONTROL,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            },
            util_cmd::ASSOC_FIND_DEVICE => match UtilAssocFindDeviceReq::decode(frame.payload) {
                Ok(req) => {
                    let idx = usize::from(req.number);
                    let rsp = if let Some(&short_addr) = self.assoc_devices.get(idx) {
                        UtilAssocFindDeviceRsp {
                            short_addr,
                            addr_idx: idx as u16,
                            node_relation: self
                                .assoc_relations
                                .get(&short_addr)
                                .copied()
                                .unwrap_or(0x02),
                            ..UtilAssocFindDeviceRsp::not_found()
                        }
                    } else {
                        UtilAssocFindDeviceRsp::not_found()
                    };
                    let payload = rsp.to_payload();
                    on_response(MtFrameRef::srsp(
                        MtSubsys::Util,
                        util_cmd::ASSOC_FIND_DEVICE,
                        &payload,
                    ));
                }
                Err(_) => {
                    let payload = UtilAssocFindDeviceRsp::not_found().to_payload();
                    on_response(MtFrameRef::srsp(
                        MtSubsys::Util,
                        util_cmd::ASSOC_FIND_DEVICE,
                        &payload,
                    ));
                }
            },
            util_cmd::ASSOC_GET_WITH_ADDRESS => {
                // Request payload: extaddr(8 LE) + nwkaddr(2 LE) = 10 bytes.
                // Response payload: 28-byte associated_devices_t struct (same layout as ASSOC_FIND_DEVICE).
                let rsp = if frame.payload.len() >= 10 {
                    let mut ext = [0u8; 8];
                    ext.copy_from_slice(&frame.payload[0..8]);
                    let req_nwk = u16::from_le_bytes([frame.payload[8], frame.payload[9]]);
                    let short = if ext != [0u8; 8] {
                        let ext_u64 = u64::from_le_bytes(ext);
                        self.addr_mgr
                            .get(&ext_u64)
                            .copied()
                            .or_else(|| lookup_short(ext_u64))
                    } else if req_nwk != 0x0000 && req_nwk != 0xFFFE && req_nwk != 0xFFFF {
                        Some(req_nwk)
                    } else {
                        None
                    };
                    if let Some(s) = short {
                        if let Some(idx) = self.assoc_devices.iter().position(|&a| a == s) {
                            UtilAssocFindDeviceRsp {
                                short_addr: s,
                                addr_idx: idx as u16,
                                node_relation: self
                                    .assoc_relations
                                    .get(&s)
                                    .copied()
                                    .unwrap_or(0x02),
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
                let payload = rsp.to_payload();
                on_response(MtFrameRef::srsp(
                    MtSubsys::Util,
                    util_cmd::ASSOC_GET_WITH_ADDRESS,
                    &payload,
                ));
            }
            util_cmd::ADDRMGR_EXT_ADDR_LOOKUP => {
                match UtilAddrMgrExtAddrLookupReq::decode(frame.payload) {
                    Ok(req) => {
                        let short = if req.ext_addr == self.ieee_addr {
                            self.short_addr
                        } else {
                            let ext_u64 = u64::from_le_bytes(req.ext_addr);
                            self.addr_mgr
                                .get(&ext_u64)
                                .copied()
                                .or_else(|| lookup_short(ext_u64))
                                .unwrap_or(0xFFFE)
                        };
                        let bytes = short.to_le_bytes();
                        on_response(MtFrameRef::srsp(
                            MtSubsys::Util,
                            util_cmd::ADDRMGR_EXT_ADDR_LOOKUP,
                            &bytes,
                        ));
                    }
                    Err(_) => {
                        let bytes = 0xFFFEu16.to_le_bytes();
                        on_response(MtFrameRef::srsp(
                            MtSubsys::Util,
                            util_cmd::ADDRMGR_EXT_ADDR_LOOKUP,
                            &bytes,
                        ));
                    }
                }
            }
            _ => {
                if frame.cmd_type == MtCmdType::Sreq {
                    emit_rpc_error(rpc_err::COMMAND_ID_NOT_SUPPORTED, frame, on_response);
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // APP_CNF subsystem
    // -----------------------------------------------------------------------

    #[inline(never)]
    fn handle_app_cnf_ref(
        &mut self,
        frame: MtFrameRef<'_>,
        on_response: &mut dyn FnMut(MtFrameRef<'_>),
        on_action: &mut dyn FnMut(ZnpActionRef<'_>),
    ) {
        match frame.cmd1 {
            app_cnf_cmd::BDB_SET_CHANNEL => match AppCnfBdbSetChannelReq::decode(frame.payload) {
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
                    emit_status_srsp(
                        MtSubsys::AppCnf,
                        app_cnf_cmd::BDB_SET_CHANNEL,
                        ZnpStatus::Success.as_u8(),
                        on_response,
                    );
                }
                Err(_) => {
                    emit_status_srsp(
                        MtSubsys::AppCnf,
                        app_cnf_cmd::BDB_SET_CHANNEL,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            },
            app_cnf_cmd::BDB_START_COMMISSIONING => {
                match AppCnfBdbStartCommissioningReq::decode(frame.payload) {
                    Ok(req) => {
                        let form = (req.mode & bdb_mode::NETWORK_FORMATION) != 0
                            || req.mode == bdb_mode::INITIALIZATION;
                        if form {
                            self.device_state = ZdoDeviceState::CoordStarting;
                        }
                        emit_status_srsp(
                            MtSubsys::AppCnf,
                            app_cnf_cmd::BDB_START_COMMISSIONING,
                            ZnpStatus::Success.as_u8(),
                            on_response,
                        );
                        if form {
                            on_action(self.build_form_network_action_ref());
                        }
                        if (req.mode & bdb_mode::NETWORK_STEERING) != 0 {
                            on_action(ZnpActionRef::StartNetworkSteering);
                        }
                    }
                    Err(_) => {
                        emit_status_srsp(
                            MtSubsys::AppCnf,
                            app_cnf_cmd::BDB_START_COMMISSIONING,
                            ZnpStatus::InvalidParam.as_u8(),
                            on_response,
                        );
                    }
                }
            }
            app_cnf_cmd::BDB_ADD_INSTALLCODE => {
                if frame.payload.len() >= 10 {
                    let format = frame.payload[0];
                    let mut ieee_addr = [0u8; 8];
                    ieee_addr.copy_from_slice(&frame.payload[1..9]);
                    let code = &frame.payload[9..];
                    let valid = (format == 0x01 && matches!(code.len(), 8 | 10 | 14 | 18) && {
                        let (body, crc_bytes) = code.split_at(code.len() - 2);
                        let expected_crc = u16::from_le_bytes([crc_bytes[0], crc_bytes[1]]);
                        zigbee_install_code_crc16(body) == expected_crc
                    }) || (format == 0x02 && code.len() == 16);
                    if valid {
                        emit_status_srsp(
                            MtSubsys::AppCnf,
                            app_cnf_cmd::BDB_ADD_INSTALLCODE,
                            ZnpStatus::Success.as_u8(),
                            on_response,
                        );
                        on_action(ZnpActionRef::AddInstallCode {
                            format,
                            ieee_addr,
                            code,
                        });
                    } else {
                        emit_status_srsp(
                            MtSubsys::AppCnf,
                            app_cnf_cmd::BDB_ADD_INSTALLCODE,
                            ZnpStatus::InvalidParam.as_u8(),
                            on_response,
                        );
                    }
                } else {
                    emit_status_srsp(
                        MtSubsys::AppCnf,
                        app_cnf_cmd::BDB_ADD_INSTALLCODE,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            }
            app_cnf_cmd::BDB_SET_JOIN_USES_INSTALL_CODE_KEY => {
                match AppCnfBdbSetJoinUsesInstallCodeKeyReq::decode(frame.payload) {
                    Ok(req) => {
                        self.join_uses_install_code_key = req.join_uses_install_code_key;
                        emit_status_srsp(
                            MtSubsys::AppCnf,
                            app_cnf_cmd::BDB_SET_JOIN_USES_INSTALL_CODE_KEY,
                            ZnpStatus::Success.as_u8(),
                            on_response,
                        );
                        on_action(ZnpActionRef::SetJoinUsesInstallCodeKey(
                            req.join_uses_install_code_key,
                        ));
                    }
                    Err(_) => {
                        emit_status_srsp(
                            MtSubsys::AppCnf,
                            app_cnf_cmd::BDB_SET_JOIN_USES_INSTALL_CODE_KEY,
                            ZnpStatus::InvalidParam.as_u8(),
                            on_response,
                        );
                    }
                }
            }
            app_cnf_cmd::BDB_SET_TC_REQUIRE_KEY_EXCHANGE => {
                match AppCnfBdbSetTcRequireKeyExchangeReq::decode(frame.payload) {
                    Ok(req) => {
                        self.tc_require_key_exchange = req.require_key_exchange;
                        emit_status_srsp(
                            MtSubsys::AppCnf,
                            app_cnf_cmd::BDB_SET_TC_REQUIRE_KEY_EXCHANGE,
                            ZnpStatus::Success.as_u8(),
                            on_response,
                        );
                        on_action(ZnpActionRef::SetTcRequireKeyExchange(
                            req.require_key_exchange,
                        ));
                    }
                    Err(_) => {
                        emit_status_srsp(
                            MtSubsys::AppCnf,
                            app_cnf_cmd::BDB_SET_TC_REQUIRE_KEY_EXCHANGE,
                            ZnpStatus::InvalidParam.as_u8(),
                            on_response,
                        );
                    }
                }
            }
            _ => {
                if frame.cmd_type == MtCmdType::Sreq {
                    emit_rpc_error(rpc_err::COMMAND_ID_NOT_SUPPORTED, frame, on_response);
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // SAPI subsystem
    // -----------------------------------------------------------------------

    #[inline(never)]
    fn handle_sapi_ref(
        &mut self,
        frame: MtFrameRef<'_>,
        on_response: &mut dyn FnMut(MtFrameRef<'_>),
    ) {
        match frame.cmd1 {
            sapi_cmd::READ_CONFIGURATION => match SapiReadConfigurationReq::decode(frame.payload) {
                Ok(req) => {
                    let id = u16::from(req.config_id);
                    let mut buf = Zeroizing::new([0u8; MAX_PAYLOAD_LEN]);
                    let fetched = self
                        .nv
                        .get_into(NV_SYS_ID_OSAL, id, NV_OSAL_SUB_ID, &mut buf[3..])
                        .or_else(|| {
                            if !matches!(
                                self.nv.try_len(NV_SYS_ID_OSAL, id, NV_OSAL_SUB_ID),
                                Ok(None)
                            ) {
                                return None;
                            }
                            self.nv_default_len_active(NV_SYS_ID_OSAL, id, NV_OSAL_SUB_ID)?;
                            fill_nv_default(NV_SYS_ID_OSAL, id, NV_OSAL_SUB_ID, &mut buf[3..])
                        });
                    match fetched {
                        Some(full_len) => {
                            let take = full_len.min(MAX_PAYLOAD_LEN - 3);
                            buf[0] = ZnpStatus::Success.as_u8();
                            buf[1] = req.config_id;
                            buf[2] = take as u8;
                            on_response(MtFrameRef::srsp(
                                MtSubsys::Sapi,
                                sapi_cmd::READ_CONFIGURATION,
                                &buf[..3 + take],
                            ));
                        }
                        None => {
                            let err_buf = [ZnpStatus::NvOperFailed.as_u8(), req.config_id, 0];
                            on_response(MtFrameRef::srsp(
                                MtSubsys::Sapi,
                                sapi_cmd::READ_CONFIGURATION,
                                &err_buf,
                            ));
                        }
                    }
                }
                Err(_) => {
                    let err_buf = [ZnpStatus::InvalidParam.as_u8(), 0, 0];
                    on_response(MtFrameRef::srsp(
                        MtSubsys::Sapi,
                        sapi_cmd::READ_CONFIGURATION,
                        &err_buf,
                    ));
                }
            },
            sapi_cmd::WRITE_CONFIGURATION => {
                if frame.payload.len() >= 2 {
                    let config_id = frame.payload[0];
                    let len = usize::from(frame.payload[1]);
                    if let Some(value) = frame.payload.get(2..2 + len) {
                        let id = u16::from(config_id);
                        let status = if self.set_osal_if_changed(id, value) {
                            self.sync_from_osal_nv(id, value);
                            ZnpStatus::Success.as_u8()
                        } else {
                            ZnpStatus::NvOperFailed.as_u8()
                        };
                        emit_status_srsp(
                            MtSubsys::Sapi,
                            sapi_cmd::WRITE_CONFIGURATION,
                            status,
                            on_response,
                        );
                    } else {
                        emit_status_srsp(
                            MtSubsys::Sapi,
                            sapi_cmd::WRITE_CONFIGURATION,
                            ZnpStatus::InvalidParam.as_u8(),
                            on_response,
                        );
                    }
                } else {
                    emit_status_srsp(
                        MtSubsys::Sapi,
                        sapi_cmd::WRITE_CONFIGURATION,
                        ZnpStatus::InvalidParam.as_u8(),
                        on_response,
                    );
                }
            }
            _ => {
                if frame.cmd_type == MtCmdType::Sreq {
                    emit_rpc_error(rpc_err::COMMAND_ID_NOT_SUPPORTED, frame, on_response);
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // GP (Green Power) subsystem
    // -----------------------------------------------------------------------

    #[inline(never)]
    fn handle_gp_ref(
        &mut self,
        frame: MtFrameRef<'_>,
        on_response: &mut dyn FnMut(MtFrameRef<'_>),
    ) {
        match frame.cmd1 {
            gp_cmd::DATA_REQ | gp_cmd::SEC_RSP => {
                if frame.cmd_type == MtCmdType::Sreq {
                    emit_status_srsp(
                        MtSubsys::Gp,
                        frame.cmd1,
                        ZnpStatus::Success.as_u8(),
                        on_response,
                    );
                }
            }
            _ => {
                if frame.cmd_type == MtCmdType::Sreq {
                    emit_rpc_error(rpc_err::COMMAND_ID_NOT_SUPPORTED, frame, on_response);
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Internal NV helpers
    // -----------------------------------------------------------------------

    #[inline]
    fn is_virtual_nv_deleted(&self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        let key = pack_key(sys_id, item_id, sub_id);
        self.deleted_virtual_nv.contains(&key)
    }

    #[inline]
    fn clear_virtual_nv_tombstone(&mut self, sys_id: u8, item_id: u16, sub_id: u16) {
        if !self.deleted_virtual_nv.is_empty() {
            let key = pack_key(sys_id, item_id, sub_id);
            if let Some(pos) = self.deleted_virtual_nv.iter().position(|&k| k == key) {
                self.deleted_virtual_nv.swap_remove(pos);
            }
        }
    }

    fn tombstone_virtual_nv(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        if nv_default_len(sys_id, item_id, sub_id).is_none() {
            return false;
        }
        let key = pack_key(sys_id, item_id, sub_id);
        if self.deleted_virtual_nv.contains(&key) {
            false
        } else {
            self.deleted_virtual_nv.push(key);
            true
        }
    }

    #[inline]
    fn nv_default_len_active(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
        if self.is_virtual_nv_deleted(sys_id, item_id, sub_id) {
            None
        } else {
            nv_default_len(sys_id, item_id, sub_id)
        }
    }

    #[inline]
    fn nv_effective_len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
        self.nv_try_effective_len(sys_id, item_id, sub_id)
            .ok()
            .flatten()
    }

    #[inline]
    fn nv_try_effective_len(
        &self,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
    ) -> Result<Option<usize>, ()> {
        match self.nv.try_len(sys_id, item_id, sub_id)? {
            Some(len) => Ok(Some(len)),
            None => Ok(self.nv_default_len_active(sys_id, item_id, sub_id)),
        }
    }

    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    fn emit_nv_read_rsp(
        &self,
        cmd1: u8,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
        offset: usize,
        max_len: Option<usize>,
        on_response: &mut dyn FnMut(MtFrameRef<'_>),
    ) {
        let mut buf = Zeroizing::new([0u8; 2 + 257]);
        let total = self.read_nv_slice_into(sys_id, item_id, sub_id, offset, max_len, &mut buf);
        on_response(MtFrameRef::srsp(MtSubsys::Sys, cmd1, &buf[..total]));
    }

    /// Slow heap-backed path for [`Self::read_nv_slice_into`] when `offset + take` exceeds
    /// the inline stack buffer.
    #[inline(never)]
    fn read_nv_slice_slow_into(
        &self,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
        offset: usize,
        max_len: Option<usize>,
        buf: &mut [u8; 2 + 257],
    ) -> usize {
        let data_opt = self.nv.get(sys_id, item_id, sub_id).or_else(|| {
            if !matches!(self.nv.try_len(sys_id, item_id, sub_id), Ok(None)) {
                return None;
            }
            let def_len = self.nv_default_len_active(sys_id, item_id, sub_id)?;
            let mut d = vec![0u8; def_len];
            fill_nv_default(sys_id, item_id, sub_id, &mut d)?;
            Some(d)
        });
        match data_opt {
            Some(mut data) => {
                if offset > data.len() {
                    data.as_mut_slice().zeroize();
                    buf[0] = ZnpStatus::InvalidParam.as_u8();
                    buf[1] = 0;
                    return 2;
                }
                let avail = &data[offset..];
                let take = max_len.map_or(avail.len(), |m| m.min(avail.len())).min(248);
                buf[0] = ZnpStatus::Success.as_u8();
                buf[1] = take as u8;
                buf[2..2 + take].copy_from_slice(&avail[..take]);
                data.as_mut_slice().zeroize();
                2 + take
            }
            None => {
                buf[0] = ZnpStatus::NvOperFailed.as_u8();
                buf[1] = 0;
                2
            }
        }
    }

    /// Read an NV item slice into `buf[2..]` and write the `[status, len]` header
    /// into `buf[0..2]`, returning the total response payload length (`2 + take`).
    #[inline(never)]
    fn read_nv_slice_into(
        &self,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
        offset: usize,
        max_len: Option<usize>,
        buf: &mut [u8; 2 + 257],
    ) -> usize {
        if offset >= buf.len() - 2 {
            return self.read_nv_slice_slow_into(sys_id, item_id, sub_id, offset, max_len, buf);
        }

        let fetched = self
            .nv
            .get_into(sys_id, item_id, sub_id, &mut buf[2..])
            .or_else(|| {
                if !matches!(self.nv.try_len(sys_id, item_id, sub_id), Ok(None)) {
                    return None;
                }
                self.nv_default_len_active(sys_id, item_id, sub_id)?;
                fill_nv_default(sys_id, item_id, sub_id, &mut buf[2..])
            });

        match fetched {
            Some(full_len) => {
                if offset > full_len {
                    buf[0] = ZnpStatus::InvalidParam.as_u8();
                    buf[1] = 0;
                    return 2;
                }
                let avail_len = full_len - offset;
                let take = max_len.map_or(avail_len, |m| m.min(avail_len)).min(248);
                if offset + take <= buf.len() - 2 {
                    if offset > 0 && take > 0 {
                        buf.copy_within(2 + offset..2 + offset + take, 2);
                    }
                    buf[0] = ZnpStatus::Success.as_u8();
                    buf[1] = take as u8;
                    2 + take
                } else {
                    self.read_nv_slice_slow_into(sys_id, item_id, sub_id, offset, max_len, buf)
                }
            }
            None => {
                buf[0] = ZnpStatus::NvOperFailed.as_u8();
                buf[1] = 0;
                2
            }
        }
    }

    #[inline(never)]
    fn set_nv_if_changed(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) -> bool {
        if value.len() <= 256 {
            let mut buf = Zeroizing::new([0u8; 257]);
            if let Some(existing_len) = self.nv.get_into(sys_id, item_id, sub_id, &mut buf[..]) {
                if existing_len == value.len() && &buf[..existing_len] == value {
                    self.clear_virtual_nv_tombstone(sys_id, item_id, sub_id);
                    return true;
                }
            }
        } else if let Some(mut existing) = self.nv.get(sys_id, item_id, sub_id) {
            let unchanged = existing.as_slice() == value;
            existing.as_mut_slice().zeroize();
            if unchanged {
                self.clear_virtual_nv_tombstone(sys_id, item_id, sub_id);
                return true;
            }
        }
        if self.nv.try_set(sys_id, item_id, sub_id, value) {
            self.clear_virtual_nv_tombstone(sys_id, item_id, sub_id);
            true
        } else {
            false
        }
    }

    #[inline]
    fn set_osal_if_changed(&mut self, item_id: u16, value: &[u8]) -> bool {
        self.set_nv_if_changed(NV_SYS_ID_OSAL, item_id, NV_OSAL_SUB_ID, value)
    }

    #[inline(never)]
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
        if end > MAX_NV_ITEM_LEN {
            return ZnpStatus::NvBadItemLen.as_u8();
        }
        let existing_len = match self.nv.try_len(sys_id, item_id, sub_id) {
            Ok(len) => len,
            Err(()) => return ZnpStatus::NvOperFailed.as_u8(),
        };
        if end <= 256 {
            let default_len = if existing_len.is_none() {
                self.nv_default_len_active(sys_id, item_id, sub_id)
            } else {
                None
            };
            let cur_len = existing_len.or(default_len).unwrap_or(0);
            if cur_len <= 256 {
                let mut stack_buf = Zeroizing::new([0u8; 256]);
                let populated_len = if existing_len.is_some() {
                    let Some(n) =
                        self.nv
                            .get_into(sys_id, item_id, sub_id, &mut stack_buf[..cur_len])
                    else {
                        return ZnpStatus::NvOperFailed.as_u8();
                    };
                    n.min(cur_len)
                } else if let Some(def_len) = default_len {
                    let _ = fill_nv_default(sys_id, item_id, sub_id, &mut stack_buf[..def_len]);
                    def_len
                } else {
                    0
                };
                if (existing_len.is_some() || default_len.is_some())
                    && end <= populated_len
                    && &stack_buf[offset..end] == chunk
                {
                    if sys_id == NV_SYS_ID_OSAL && sub_id == NV_OSAL_SUB_ID {
                        self.sync_from_osal_nv(item_id, &stack_buf[..populated_len]);
                    }
                    return ZnpStatus::Success.as_u8();
                }
                let final_len = populated_len.max(end);
                stack_buf[offset..end].copy_from_slice(chunk);
                if !self
                    .nv
                    .try_set(sys_id, item_id, sub_id, &stack_buf[..final_len])
                {
                    return ZnpStatus::NvOperFailed.as_u8();
                }
                self.clear_virtual_nv_tombstone(sys_id, item_id, sub_id);
                if sys_id == NV_SYS_ID_OSAL && sub_id == NV_OSAL_SUB_ID {
                    self.sync_from_osal_nv(item_id, &stack_buf[..final_len]);
                }
                return ZnpStatus::Success.as_u8();
            }
        }
        let existing = self.nv.get(sys_id, item_id, sub_id);
        let mut data = match existing {
            Some(mut d) => {
                if end <= d.len() && &d[offset..end] == chunk {
                    if sys_id == NV_SYS_ID_OSAL && sub_id == NV_OSAL_SUB_ID {
                        self.sync_from_osal_nv(item_id, &d);
                    }
                    d.as_mut_slice().zeroize();
                    return ZnpStatus::Success.as_u8();
                }
                d
            }
            None if existing_len.is_some() => {
                return ZnpStatus::NvOperFailed.as_u8();
            }
            None => match self.nv_default_len_active(sys_id, item_id, sub_id) {
                Some(def_len) => {
                    let mut d = vec![0u8; def_len];
                    let _ = fill_nv_default(sys_id, item_id, sub_id, &mut d);
                    if end <= d.len() && &d[offset..end] == chunk {
                        if sys_id == NV_SYS_ID_OSAL && sub_id == NV_OSAL_SUB_ID {
                            self.sync_from_osal_nv(item_id, &d);
                        }
                        d.as_mut_slice().zeroize();
                        return ZnpStatus::Success.as_u8();
                    }
                    d
                }
                None => Vec::new(),
            },
        };
        if end > data.len() {
            data.resize(end, 0);
        }
        data[offset..end].copy_from_slice(chunk);
        if !self.nv.try_set(sys_id, item_id, sub_id, &data) {
            data.as_mut_slice().zeroize();
            return ZnpStatus::NvOperFailed.as_u8();
        }
        self.clear_virtual_nv_tombstone(sys_id, item_id, sub_id);
        if sys_id == NV_SYS_ID_OSAL && sub_id == NV_OSAL_SUB_ID {
            self.sync_from_osal_nv(item_id, &data);
        }
        data.as_mut_slice().zeroize();
        ZnpStatus::Success.as_u8()
    }

    fn sync_from_osal_nv(&mut self, id: u16, data: &[u8]) {
        match id {
            NV_EXTADDR if data.len() >= 8 => {
                self.ieee_addr.copy_from_slice(&data[..8]);
            }
            NV_NIB if data.len() >= 61 => {
                let nib_pan = u16::from_le_bytes([data[33], data[34]]);
                if nib_pan != 0 && nib_pan < 0xFFFF {
                    self.pan_id = nib_pan;
                }
                let nib_mask = u32::from_le_bytes([data[36], data[37], data[38], data[39]]);
                if nib_mask != 0 {
                    self.primary_channel_mask = nib_mask;
                }
                let nib_ch = data[22];
                if (11..=26).contains(&nib_ch) {
                    self.channel = nib_ch;
                    if nib_mask == 0 {
                        self.primary_channel_mask = 1u32 << nib_ch;
                    }
                } else if nib_mask != 0 {
                    if let Some(ch) = first_channel_from_mask(nib_mask) {
                        self.channel = ch;
                    }
                }
                if data[53..61] != [0u8; 8] {
                    self.extended_pan_id.copy_from_slice(&data[53..61]);
                }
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

    fn read_configured_network_key(&self) -> Option<Zeroizing<[u8; 16]>> {
        let mut key_buf = Zeroizing::new([0u8; 16]);
        if let Some(16) = self.nv.get_into(
            NV_SYS_ID_OSAL,
            NV_PRECFGKEY,
            NV_OSAL_SUB_ID,
            &mut key_buf[..],
        ) {
            if *key_buf != [0u8; 16] {
                return Some(key_buf);
            }
        }
        let mut active_buf = Zeroizing::new([0u8; 17]);
        if let Some(len) = self.nv.get_into(
            NV_SYS_ID_OSAL,
            NV_NWK_ACTIVE_KEY_INFO,
            NV_OSAL_SUB_ID,
            &mut active_buf[..],
        ) {
            if len >= 17 {
                key_buf.copy_from_slice(&active_buf[1..17]);
                if *key_buf != [0u8; 16] {
                    return Some(key_buf);
                }
            }
        }
        None
    }

    fn build_form_network_action_ref(&self) -> ZnpActionRef<'static> {
        let network_key = self.read_configured_network_key();
        ZnpActionRef::FormNetwork {
            channel_mask: self.primary_channel_mask,
            pan_id: self.pan_id,
            extended_pan_id: self.extended_pan_id,
            network_key,
        }
    }
}

/// Normalize Z-Stack 3.x extended legacy ZNP keys `(NV_SYS_ID_ZSTACK, EX_LEGACY_ZNP, sub_id)`
/// to their canonical legacy OSAL representation `(NV_SYS_ID_OSAL, sub_id, NV_OSAL_SUB_ID)`.
#[inline]
const fn normalize_nv_key(sys_id: u8, item_id: u16, sub_id: u16) -> (u8, u16, u16) {
    if sys_id == NV_SYS_ID_ZSTACK && item_id == EX_LEGACY_ZNP {
        (NV_SYS_ID_OSAL, sub_id, NV_OSAL_SUB_ID)
    } else {
        (sys_id, item_id, sub_id)
    }
}

/// Zero-flash virtual empty-table lengths for Z-Stack 3.x.0 backup-restore tables.
///
/// Returning `None` for `sub_id >= table_cap` ensures `zigbee-herdsman`'s
/// `readTable` loop terminates cleanly on blank NVS.
#[inline]
const fn nv_default_len(sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
    match (sys_id, item_id, sub_id) {
        (NV_SYS_ID_OSAL, NV_APS_LINK_KEY_TABLE, NV_OSAL_SUB_ID) => Some(2 + 64 * 5),
        (NV_SYS_ID_ZSTACK, EX_ADDRMGR, 0..64) => Some(11),
        (NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 0..64) => Some(19),
        (NV_SYS_ID_ZSTACK, EX_APS_KEY_DATA_TABLE, 0..64) => Some(24),
        (NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0..2) => Some(12),
        _ => None,
    }
}

/// Populate `out` with the virtual empty-table default for `(sys_id, item_id, sub_id)`,
/// returning the full default byte length if a virtual default exists.
fn fill_nv_default(sys_id: u8, item_id: u16, sub_id: u16, out: &mut [u8]) -> Option<usize> {
    let len = nv_default_len(sys_id, item_id, sub_id)?;
    let n = len.min(out.len());
    if sys_id == NV_SYS_ID_OSAL && item_id == NV_APS_LINK_KEY_TABLE && sub_id == NV_OSAL_SUB_ID {
        const EMPTY_APS_LINK_KEY_ENTRY: [u8; 5] = [0xFE, 0xFF, 0xFF, 0xFF, 0x00];
        if n >= 1 {
            out[0] = 64; // 64 entries (u16 LE low byte)
        }
        if n >= 2 {
            out[1] = 0; // u16 LE high byte
        }
        if n > 2 {
            for (i, slot) in out[2..n].iter_mut().enumerate() {
                *slot = EMPTY_APS_LINK_KEY_ENTRY[i % 5];
            }
        }
    } else {
        out[..n].fill(0);
    }
    Some(len)
}

#[inline]
fn emit_status_srsp(
    subsys: MtSubsys,
    cmd1: u8,
    status: u8,
    on_response: &mut dyn FnMut(MtFrameRef<'_>),
) {
    let buf = [status];
    on_response(MtFrameRef::srsp(subsys, cmd1, &buf));
}

#[inline]
fn emit_rpc_error(err_code: u8, req: MtFrameRef<'_>, on_response: &mut dyn FnMut(MtFrameRef<'_>)) {
    let buf = [err_code, req.cmd0(), req.cmd1];
    on_response(MtFrameRef::srsp(MtSubsys::RpcError, 0x00, &buf));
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

/// Update live runtime fields in a 110-byte unaligned Z-Stack 3.x Network Information Base
/// (`NV_NIB` = `0x0021`) in-place, preserving restored fields such as `nwkUpdateId` and
/// `nwkManagerAddr`.
fn update_unaligned_nib(
    nib: &mut [u8; 110],
    short_addr: u16,
    coord_ieee: [u8; 8],
    pan_id: u16,
    extended_pan_id: [u8; 8],
    channel: u8,
    security_level: u8,
) {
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
    nib[61] = 1; // nwkKeyLoaded
}

/// Zigbee 3.0 BDB (`13-0402` §10.1.1) install code CRC-16-X25
/// (reflected polynomial `0x8408`, init `0xFFFF`, final XOR `0xFFFF`).
fn zigbee_install_code_crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in data {
        crc ^= u16::from(byte);
        for _ in 0..8 {
            if (crc & 0x0001) != 0 {
                crc = (crc >> 1) ^ 0x8408;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}
