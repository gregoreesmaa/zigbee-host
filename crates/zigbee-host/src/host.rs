//! `ZigbeeHost` Coordinator State Machine:
//! - Emits Spinel `IID 1` (`Iid::Zigbee`) configuration frames (`PhyChan`, `Mac154PanId`,
//!   `Mac154Saddr`, `Mac154Laddr`, `MaxChildren`) and `StreamRaw` MAC frames wrapped in full
//!   IEEE 802.15.4 + encrypted Zigbee PRO NWK + APS + ZCL.
//! - Ingests incoming Spinel `IID 1` `StreamRaw` frames, decrypts NWK CCM*, processes APS ACKs,
//!   ZDO `Device_annce`, ZCL `ReportAttributes`, NWK `Route Record`, and IEEE 802.15.4 Beacon
//!   Requests (replying with `end_device_capacity = false` when `max_end_device_children == 0`).

use alloc::collections::{BTreeSet, VecDeque};
use alloc::vec;
use alloc::vec::Vec;

use ieee802154_core::aes_ccm::Aes128;
use ieee802154_core::crc::ieee802154_fcs;
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameError, FrameType,
    FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelError, SpinelFrame,
    SpinelHeader, SpinelProp,
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::aps_zcl::{
    aes_mmo_hash, build_aps_ack_into, build_aps_tunnel_data, build_confirm_key_aps,
    build_transport_key_aps, build_transport_key_aps_with_cipher, build_transport_link_key_aps,
    build_transport_link_key_aps_with_cipher, build_zdo_mgmt_permit_joining_req,
    decrypt_aps_command_payload_into, decrypt_aps_command_payload_with_cipher_into,
    derive_install_code_link_key, derive_key_verify_hash, parse_active_ep_req,
    parse_match_desc_req_header, parse_mgmt_lqi_req, parse_mgmt_rtg_req, parse_node_desc_req,
    parse_power_desc_req, parse_simple_desc_req, parse_zcl_read_attributes_response,
    parse_zcl_report_attributes, scan_zcl_read_attr_rsp_on_off, scan_zcl_report_on_off,
    ActiveEpRsp, AddrRsp, ApsDeliveryMode, ApsDupTable, ApsFrameType, ApsHeader, ApsZclError,
    AttributeReport, ConfirmKeyCommand, DeviceAnnce, IeeeAddrReq, MgmtLqiNeighborEntry, MgmtLqiRsp,
    MgmtRtgEntry, MgmtRtgRsp, NodeDescRsp, NwkAddrReq, OnOffCmd, PowerDescRsp,
    ReadAttributeStatusRecord, RequestKeyCommand, SimpleDescRsp, SimpleDescriptor,
    TransportKeyCommand, TransportLinkKeyCommand, UpdateDeviceCommand, UpdateDeviceStatus,
    VerifyKeyCommand, ZclFrameType, ZclHeader, APS_CMD_REQUEST_KEY, APS_CMD_UPDATE_DEVICE,
    APS_CMD_VERIFY_KEY, APS_DUP_TTL_US, APS_STATUS_SECURITY_FAIL, APS_STATUS_SUCCESS,
    CLUSTER_ON_OFF, MGMT_LQI_MAX_ENTRIES_PER_RSP, MGMT_RTG_MAX_ENTRIES_PER_RSP, PROFILE_HA,
    PROFILE_ZDO, REQUEST_KEY_TYPE_TC_LINK_KEY, ZCL_CMD_READ_ATTRIBUTES_RESPONSE,
    ZCL_CMD_REPORT_ATTRIBUTES, ZDO_ACTIVE_EP_REQ, ZDO_ACTIVE_EP_RSP,
    ZDO_CLUSTER_MGMT_PERMIT_JOINING_REQ, ZDO_DEVICE_ANNCE, ZDO_IEEE_ADDR_REQ, ZDO_IEEE_ADDR_RSP,
    ZDO_MATCH_DESC_REQ, ZDO_MATCH_DESC_RSP, ZDO_MGMT_LQI_REQ, ZDO_MGMT_LQI_RSP, ZDO_MGMT_RTG_REQ,
    ZDO_MGMT_RTG_RSP, ZDO_NODE_DESC_REQ, ZDO_NODE_DESC_RSP, ZDO_NWK_ADDR_REQ, ZDO_NWK_ADDR_RSP,
    ZDO_POWER_DESC_REQ, ZDO_POWER_DESC_RSP, ZDO_SIMPLE_DESC_REQ, ZDO_SIMPLE_DESC_RSP,
    ZDO_STATUS_INVALID_EP, ZDO_STATUS_SUCCESS, ZIGBEE_ALLIANCE_09_KEY,
    ZIGBEE_ALLIANCE_09_KEY_LOAD_KEY, ZIGBEE_ALLIANCE_09_KEY_TRANSPORT_KEY,
};
use crate::fxhash::{insertion_sort_by_key, FxHashMap};
use crate::green_power::{parse_gp_frame, GpError};
use crate::nwk::{
    build_end_device_timeout_rsp_cmd, build_link_status_cmd, build_mtorr_cmd,
    build_network_status_cmd, build_rejoin_response_cmd, build_route_reply_cmd,
    decrypt_nwk_frame_into, encode_zigbee_beacon_payload, encrypt_nwk_frame_into,
    encrypt_nwk_frame_with_relays_parts_into, end_device_timeout_secs,
    find_link_status_entry_for_addr, is_green_power_nwk_fcf, is_interpan_nwk_fcf,
    parse_end_device_timeout_req_cmd, parse_leave_cmd, parse_network_status_cmd,
    parse_rejoin_request_cmd, parse_route_record_cmd_into, parse_route_request_cmd, DeviceType,
    EndDeviceTimeoutRspCmd, LinkStatusEntry, NeighborEntry, NeighborTable, NetworkStatusCmd,
    NwkAuxSecHeader, NwkDiscoverRoute, NwkError, NwkFrameControl, NwkFrameType, NwkHeader,
    RejoinResponseCmd, RouteReplyCmd, SourceRouteCache, SourceRouteSubframe, ZigbeeBeaconPayload,
    ZigbeeKeyType, ED_TIMEOUT_PARENT_END_DEVICE_TIMEOUT_REQ_KEEPALIVE,
    ED_TIMEOUT_PARENT_MAC_DATA_POLL_KEEPALIVE, ED_TIMEOUT_STATUS_INCORRECT_VALUE,
    ED_TIMEOUT_STATUS_SUCCESS, LINK_STATUS_MAX_ENTRIES, LINK_STATUS_MAX_MISSED,
    LINK_STATUS_PERIOD_US, MAX_END_DEVICE_CHILDREN, MAX_SOURCE_ROUTE_HOPS, NWK_BROADCAST_ALL,
    NWK_BROADCAST_ROUTERS, NWK_BROADCAST_RX_ON_IDLE, NWK_CMD_END_DEVICE_TIMEOUT_REQ, NWK_CMD_LEAVE,
    NWK_CMD_LINK_STATUS, NWK_CMD_NETWORK_STATUS, NWK_CMD_REJOIN_REQUEST, NWK_CMD_ROUTE_RECORD,
    NWK_CMD_ROUTE_REQUEST, NWK_INTERPAN_FCF, NWK_STATUS_MANY_TO_ONE_ROUTE_FAILURE,
    NWK_STATUS_NO_ROUTE_AVAILABLE, NWK_STATUS_SOURCE_ROUTE_FAILURE,
};
use crate::persist::{CoordinatorSnapshot, DeviceSnapshotEntry};
use crate::storm_shaper::{
    BroadcastTx, CoalescedZclCmd, HostScheduledTx, StormShaper, StormShaperConfig, StormShaperStats,
};

/// IEEE 802.15.4 MAC Command ID for Association Request (`0x01`).
pub const MAC_CMD_ASSOCIATION_REQUEST: u8 = 0x01;
/// IEEE 802.15.4 MAC Command ID for Association Response (`0x02`).
pub const MAC_CMD_ASSOCIATION_RESPONSE: u8 = 0x02;
/// IEEE 802.15.4 MAC Command ID for Data Request (`0x04`).
pub const MAC_CMD_DATA_REQUEST: u8 = 0x04;
/// IEEE 802.15.4 MAC Command ID for Beacon Request (`0x07`).
pub const MAC_CMD_BEACON_REQUEST: u8 = 0x07;

/// IEEE 802.15.4 MAC Association Status: Successful (`0x00`).
pub const MAC_ASSOC_STATUS_SUCCESS: u8 = 0x00;
/// IEEE 802.15.4 MAC Association Status: PAN at capacity (`0x01`).
pub const MAC_ASSOC_STATUS_PAN_AT_CAPACITY: u8 = 0x01;
/// IEEE 802.15.4 MAC Association Status: PAN access denied (`0x02`).
pub const MAC_ASSOC_STATUS_PAN_ACCESS_DENIED: u8 = 0x02;

/// IEEE 802.15.4 MAC Broadcast Short Address (`0xFFFF`).
pub const MAC_BROADCAST_ADDR: u16 = 0xFFFF;

/// Coordinator short address (`0x0000`).
pub const COORDINATOR_SHORT_ADDR: u16 = 0x0000;

/// IEEE 802.15.4 `macTransactionPersistenceTime` (7.68 s = `7_680_000` us).
///
/// Indirect TX frames unpolled past this deadline are purged and the RCP's
/// source-match entry is removed so Sleepy End Devices do not stay awake on
/// a stale Frame Pending Bit (`FPB = 1`).
pub const MAC_TRANSACTION_PERSISTENCE_TIME_US: u64 = 7_680_000;

/// Minimum cooldown between coordinator Beacon Responses when Permit-Join is closed (`100 ms`).
/// Prevents neighbor scan storms from degrading concurrent Thread traffic on the shared radio.
pub const BEACON_COOLDOWN_CLOSED_US: u64 = 100_000;

/// Minimum cooldown between coordinator Beacon Responses when Permit-Join is open (`50 ms`).
pub const BEACON_COOLDOWN_OPEN_US: u64 = 50_000;

/// Maximum buffered indirect TX PSDUs per sleepy child device (`16`).
///
/// Oldest frames are evicted when this cap is reached so a dead or unpolling sleepy child
/// cannot cause unbounded heap growth.
pub const MAX_INDIRECT_TX_PER_DEVICE: usize = 16;

/// Maximum distinct destination IEEE addresses buffered simultaneously in `indirect_tx_queue` (`32`).
pub const MAX_INDIRECT_TX_DEVICES: usize = 32;

/// Maximum distinct unknown/denied association IEEE entries allowed simultaneously in
/// `indirect_tx_queue` (`4`), preventing unauthenticated `AssociationRequest` floods from
/// exhausting heap or RCP `MacSrcMatch` slots.
pub const MAX_DENIED_ASSOC_INDIRECT_DEVICES: usize = 4;

/// Maximum temporary SED NWK Rejoin poll aliases (`old_short -> device_ieee`) tracked
/// while an indirect `Rejoin Response` is awaiting a `Data Request` poll on the old short address.
const MAX_REJOIN_POLL_ALIASES: usize = 16;

/// Maximum temporary pending sleepy-rejoin hints (`device_ieee -> timestamp_us`) tracked
/// between an unsecured TC `Rejoin Request` with `rx_on_when_idle == false` and the
/// subsequent NWK-secured `End Device Timeout Request` (`0x0B`).
const MAX_PENDING_REJOIN_SLEEPY: usize = 16;

/// TTL for pending sleepy-rejoin hints (`30 s`).
const PENDING_REJOIN_SLEEPY_TTL_US: u64 = 30_000_000;

/// Safety offset added to restored outgoing NWK/APS frame counters on [`ZigbeeHost::restore_snapshot`]
/// (Zigbee PRO §4.4.4) so frames transmitted between the last NV write and a crash can never
/// cause AES-CCM* nonce reuse or replay rejection by peers.
pub const SNAPSHOT_FC_SAFETY_JUMP: u32 = 1024;

/// Default Zigbee PRO §3.4.8 Link Status jitter bound (`±1 s` = `1_000_000` us).
pub const LINK_STATUS_JITTER_US: u64 = 1_000_000;

/// Maximum number of per-IEEE device records tracked in [`ZigbeeHost`].
pub const MAX_DEVICES: usize = 256;

/// Maximum number of staged unverified Trust Center Link Keys held simultaneously.
pub const MAX_PENDING_TCLK: usize = 64;

/// Maximum number of locally registered coordinator application endpoints.
pub const MAX_LOCAL_ENDPOINTS: usize = 32;

/// Per-IEEE cooldown for unsecured NWK `Rejoin Request` (`0x06`) frames (`5 s`).
const UNSECURED_REJOIN_PER_IEEE_COOLDOWN_US: u64 = 5_000_000;
/// Global rate-limit window for unsecured NWK `Rejoin Request` frames (`1 s`).
const UNSECURED_REJOIN_GLOBAL_WINDOW_US: u64 = 1_000_000;
/// Maximum unsecured NWK `Rejoin Request` frames accepted globally per second (`4`).
const UNSECURED_REJOIN_GLOBAL_MAX_PER_SEC: u8 = 4;
/// Maximum tracked IEEE entries in the unsecured rejoin cooldown table (`64`).
const UNSECURED_REJOIN_COOLDOWN_CAP: usize = 64;

/// Default Zigbee PRO Table 3-54 End Device Timeout duration when not explicitly negotiated
/// (index `8` = `256` minutes = `15_360` seconds).
const DEFAULT_END_DEVICE_TIMEOUT_SECS: u64 = 15_360;

/// Descriptor for a locally registered coordinator application endpoint used to answer
/// OTA ZDO `Active_EP_req`, `Simple_Desc_req`, and `Match_Desc_req`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalEndpointDesc {
    pub endpoint: u8,
    pub profile_id: u16,
    pub device_id: u16,
    pub device_version: u8,
    pub in_clusters: Vec<u16>,
    pub out_clusters: Vec<u16>,
}

/// Source route stale expiration age (`30 min` = `1_800_000_000` us).
const SOURCE_ROUTE_MAX_AGE_US: u64 = 1_800_000_000;

/// Bounded 16-entry NWK Route Discovery Table capacity & 10 s TTL (Zigbee PRO §3.6.3.5).
const ROUTE_DISCOVERY_CAP: usize = 16;
const ROUTE_DISCOVERY_TTL_US: u64 = 10_000_000;

/// APS metadata captured directly from the single-pass NWK/APS RX decryption in
/// [`ZigbeeHost::handle_mac_psdu_rx_with_meta`], avoiding duplicate NWK decryption in `zigbee-ncp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RxApsMeta {
    pub dst_endpoint: u8,
    pub group_id: u16,
    pub was_broadcast: bool,
    pub raw_zcl: Vec<u8>,
}

#[derive(Clone, Copy, Debug, Default)]
struct RouteDiscoveryEntry {
    src_addr: u16,
    route_req_id: u8,
    best_path_cost: u16,
    occupied: bool,
    updated_at_us: u64,
}

#[derive(Clone, Debug)]
struct RouteDiscoveryTable {
    entries: [RouteDiscoveryEntry; ROUTE_DISCOVERY_CAP],
}

impl Default for RouteDiscoveryTable {
    fn default() -> Self {
        Self {
            entries: [RouteDiscoveryEntry::default(); ROUTE_DISCOVERY_CAP],
        }
    }
}

impl RouteDiscoveryTable {
    /// Return `true` if `(src_addr, route_req_id)` is unseen (or expired) or arrived with a
    /// strictly lower `path_cost` than the best seen within [`ROUTE_DISCOVERY_TTL_US`] (10 s).
    fn should_reply(
        &mut self,
        src_addr: u16,
        route_req_id: u8,
        path_cost: u16,
        now_us: u64,
    ) -> bool {
        let mut first_free: Option<usize> = None;
        let mut oldest_idx = 0usize;
        let mut oldest_ts = u64::MAX;
        let mut existing_idx: Option<usize> = None;

        for (i, entry) in self.entries.iter_mut().enumerate() {
            if entry.occupied {
                if now_us.saturating_sub(entry.updated_at_us) >= ROUTE_DISCOVERY_TTL_US {
                    entry.occupied = false;
                    if first_free.is_none() {
                        first_free = Some(i);
                    }
                    continue;
                }
                if entry.src_addr == src_addr && entry.route_req_id == route_req_id {
                    existing_idx = Some(i);
                }
                if entry.updated_at_us < oldest_ts {
                    oldest_ts = entry.updated_at_us;
                    oldest_idx = i;
                }
            } else if first_free.is_none() {
                first_free = Some(i);
            }
        }

        if let Some(idx) = existing_idx {
            if path_cost < self.entries[idx].best_path_cost {
                self.entries[idx].best_path_cost = path_cost;
                self.entries[idx].updated_at_us = now_us;
                return true;
            }
            return false;
        }

        let target = first_free.unwrap_or(oldest_idx);
        self.entries[target] = RouteDiscoveryEntry {
            src_addr,
            route_req_id,
            best_path_cost: path_cost,
            occupied: true,
            updated_at_us: now_us,
        };
        true
    }
}

#[inline]
const fn lqi_to_link_cost(lqi: u8) -> u8 {
    match lqi {
        200..=255 => 1,
        160..=199 => 2,
        120..=159 => 3,
        80..=119 => 5,
        _ => 7,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct IndirectTxEntry {
    enqueued_at_us: u64,
    aps_counter: Option<u8>,
    psdu: Vec<u8>,
}

/// Errors returned by [`ZigbeeHost`] operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HostError {
    WrongIid(Iid),
    Spinel(SpinelError),
    Frame(FrameError),
    Nwk(NwkError),
    ApsZcl(ApsZclError),
    /// An APS `Request-Key` (TCLK) arrived for `device_ieee`, but no caller-supplied
    /// unique CSPRNG Trust Center Link Key was staged via [`ZigbeeHost::register_pending_tclk`].
    MissingPendingTclk(u64),
}

impl core::fmt::Display for HostError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::WrongIid(iid) => write!(f, "unexpected Spinel IID: {iid:?}"),
            Self::Spinel(e) => write!(f, "Spinel error: {e}"),
            Self::Frame(e) => write!(f, "IEEE 802.15.4 frame error: {e}"),
            Self::Nwk(e) => write!(f, "NWK error: {e}"),
            Self::ApsZcl(e) => write!(f, "APS/ZCL error: {e}"),
            Self::MissingPendingTclk(ieee) => {
                write!(
                    f,
                    "no pending CSPRNG TCLK provisioned for device 0x{ieee:016X}"
                )
            }
        }
    }
}

impl core::error::Error for HostError {
    fn source(&self) -> Option<&(dyn core::error::Error + 'static)> {
        match self {
            Self::Spinel(e) => Some(e),
            Self::Frame(e) => Some(e),
            Self::Nwk(e) => Some(e),
            Self::ApsZcl(e) => Some(e),
            Self::WrongIid(_) | Self::MissingPendingTclk(_) => None,
        }
    }
}

impl From<SpinelError> for HostError {
    fn from(e: SpinelError) -> Self {
        Self::Spinel(e)
    }
}

impl From<FrameError> for HostError {
    fn from(e: FrameError) -> Self {
        Self::Frame(e)
    }
}

impl From<NwkError> for HostError {
    fn from(e: NwkError) -> Self {
        Self::Nwk(e)
    }
}

impl From<ApsZclError> for HostError {
    fn from(e: ApsZclError) -> Self {
        Self::ApsZcl(e)
    }
}

/// Configuration for [`ZigbeeHost`].
#[derive(Clone)]
pub struct ZigbeeHostConfig {
    pub pan_id: u16,
    pub extended_pan_id: u64,
    pub ext_addr: u64,
    pub network_key: [u8; 16],
    pub network_key_seq_num: u8,
    /// Initial outgoing NWK security frame counter (load from NV storage on restart; default `1`).
    pub initial_nwk_frame_counter: u32,
    /// Initial outgoing APS security frame counter (load from NV storage on restart; default `1`).
    pub initial_aps_frame_counter: u32,
    pub channel: u8,
    /// Maximum direct end-device children (default `0` -> `end_device_capacity = false`).
    pub max_end_device_children: u8,
    pub nwk_update_id: u8,
    /// When `true`, unicasts to devices whose IEEE address is known omit the 8-byte
    /// `source_ieee` from the NWK Aux Security Header (`extended_nonce = false`), saving
    /// 8 bytes (256 us RF airtime) per frame. Default: `false`.
    // EDGE-CASE: Opt-in compact NWK aux header (extended_nonce = false) gated on
    // is_established_next_hop so newly joined or rebooted peers always receive the full
    // 8-byte extended_nonce first.
    pub compact_unicast_nonce: bool,
    /// Optional 32-byte CSPRNG seed enabling automatic per-device TCLK generation when an
    /// APS `Request-Key(TCLK = 0x04)` arrives without a pre-staged entry in `pending_tclk_keys`.
    /// Default: `None` (caller must stage keys via [`ZigbeeHost::register_pending_tclk`]).
    pub tclk_rng_seed: Option<[u8; 32]>,
    pub shaper: StormShaperConfig,
}

impl core::fmt::Debug for ZigbeeHostConfig {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("ZigbeeHostConfig")
            .field("pan_id", &self.pan_id)
            .field("extended_pan_id", &self.extended_pan_id)
            .field("ext_addr", &self.ext_addr)
            .field("network_key", &"[REDACTED]")
            .field("network_key_seq_num", &self.network_key_seq_num)
            .field("initial_nwk_frame_counter", &self.initial_nwk_frame_counter)
            .field("initial_aps_frame_counter", &self.initial_aps_frame_counter)
            .field("channel", &self.channel)
            .field("max_end_device_children", &self.max_end_device_children)
            .field("nwk_update_id", &self.nwk_update_id)
            .field("compact_unicast_nonce", &self.compact_unicast_nonce)
            .field(
                "tclk_rng_seed",
                &if self.tclk_rng_seed.is_some() {
                    "Some([REDACTED])"
                } else {
                    "None"
                },
            )
            .field("shaper", &self.shaper)
            .finish()
    }
}

impl Drop for ZigbeeHostConfig {
    fn drop(&mut self) {
        self.network_key.zeroize();
        if let Some(ref mut seed) = self.tclk_rng_seed {
            seed.zeroize();
        }
    }
}

impl ZigbeeHostConfig {
    /// Construct a coordinator config with `max_end_device_children = 0` and default storm shaper.
    pub fn new(pan_id: u16, ext_addr: u64, network_key: [u8; 16], channel: u8) -> Self {
        Self {
            pan_id,
            extended_pan_id: ext_addr,
            ext_addr,
            network_key,
            network_key_seq_num: 0,
            initial_nwk_frame_counter: 1,
            initial_aps_frame_counter: 1,
            channel,
            max_end_device_children: MAX_END_DEVICE_CHILDREN,
            nwk_update_id: 0,
            compact_unicast_nonce: false,
            tclk_rng_seed: None,
            shaper: StormShaperConfig::default(),
        }
    }
}

/// Events produced by [`ZigbeeHost::handle_spinel_rx`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HostEvent {
    /// Non-`StreamRaw` Spinel frame ignored or acknowledged.
    SpinelControl {
        cmd: SpinelCmd,
        prop: Option<SpinelProp>,
    },
    /// Replied to an IEEE 802.15.4 Beacon Request with a coordinator Beacon frame.
    BeaconRequestReplied { beacon: ZigbeeBeaconPayload },
    /// Suppressed an IEEE 802.15.4 Beacon Request due to coordinator beacon rate-limit cooldown.
    BeaconRequestThrottled,
    /// Replied to an IEEE 802.15.4 MAC Association Request (`0x01`) with Association Response (`0x02`).
    AssociationResponded {
        device_ieee: u64,
        assigned_short: u16,
        status: u8,
    },
    /// Replied to an NWK `Rejoin Request` (`0x06`) with an NWK `Rejoin Response` (`0x07`).
    RejoinResponded {
        device_ieee: u64,
        assigned_short: u16,
        status: u8,
    },
    /// Received an IEEE 802.15.4 MAC `Data Request` (`0x04`) indirect poll from `device_ieee`.
    IndirectPoll { device_ieee: u64, frame_sent: bool },
    /// Received an APS Acknowledgment matching (or unmatched against) an in-flight unicast.
    ApsAck {
        src_addr: u16,
        aps_counter: u8,
        matched_in_flight: bool,
    },
    /// Dropped a duplicate APS Data frame detected by the 8 s O(1) `(src16, aps_counter)` table.
    DuplicateApsFrame { src_addr: u16, aps_counter: u8 },
    /// Received a ZDO `Device_annce` (`0x0013`) and updated the neighbor table.
    DeviceAnnounced(DeviceAnnce),
    /// Auto-replied to an incoming ZDO request (`Node_Desc_req`, `Active_EP_req`, `Match_Desc_req`).
    ZdoRequestReplied {
        src_addr: u16,
        cluster_id: u16,
        tsn: u8,
    },
    /// Received an APS `Update-Device` (`0x06`) command from a parent router.
    UpdateDevice {
        parent_short: u16,
        cmd: UpdateDeviceCommand,
    },
    /// Received an NWK `Leave` (`0x04`) or APS `Update-Device` (`DeviceLeft`, `0x02`).
    DeviceLeft {
        short_addr: u16,
        ieee: u64,
        rejoin: bool,
    },
    /// Received an APS `Request-Key` (`0x08`) for a Trust Center Link Key and enqueued `Transport-Key`.
    TclkRequested { src_addr: u16, device_ieee: u64 },
    /// Received a valid APS `Verify-Key` (`0x0F`) and enqueued `Confirm-Key(SUCCESS)`.
    TclkVerified { device_ieee: u64 },
    /// Received an invalid APS `Verify-Key` (`0x0F`) and enqueued `Confirm-Key(SECURITY_FAIL)`.
    TclkVerifyFailed { device_ieee: u64 },
    /// Received ZCL `ReportAttributes` (`0x0A`) from a device.
    AttributeReports {
        src_addr: u16,
        src_ep: u8,
        cluster_id: u16,
        reports: Vec<AttributeReport>,
    },
    /// Received ZCL `ReadAttributesResponse` (`0x01`) from a device.
    ReadAttributesResponse {
        src_addr: u16,
        src_ep: u8,
        cluster_id: u16,
        records: Vec<ReadAttributeStatusRecord>,
    },
    /// Received an NWK command (e.g., `Route Record` `0x05`).
    NwkCommand { src_addr: u16, cmd_id: u8 },
    /// Received any other ZCL/APS data frame.
    ZclFrame {
        src_addr: u16,
        src_ep: u8,
        cluster_id: u16,
        payload: Vec<u8>,
    },
    /// Received a Zigbee Inter-PAN / Touchlink (`13-0402` §10) frame.
    InterPanFrame {
        src_pan_id: u16,
        src_ieee: Option<u64>,
        src_short: Option<u16>,
        cluster_id: u16,
        profile_id: u16,
        group_id: Option<u16>,
        was_broadcast: bool,
        payload: Vec<u8>,
    },
    /// Received a Zigbee Green Power (`14-0563`) stub-NWK GPDF frame.
    GreenPowerFrame {
        seq_num: u8,
        src_pan_id: u16,
        src_addr_mode: u8,
        src_addr: [u8; 8],
        dst_pan_id: u16,
        dst_addr_mode: u8,
        dst_addr: [u8; 8],
        gp_mpdu: Vec<u8>,
    },
    /// MAC frame type ignored by the Zigbee coordinator (e.g., ACK or Beacon).
    IgnoredMacFrame(FrameType),
}

/// Sentinel short address in [`DeviceRecord`] when no valid 16-bit address is bound.
const SHORT_ADDR_UNKNOWN: u16 = 0xFFFF;
/// [`DeviceRecord::flags`] bit indicating `incoming_nwk_fc` has been initialized.
const DEV_FLAG_HAS_NWK_FC: u8 = 1 << 0;
/// [`DeviceRecord::flags`] bit indicating `incoming_aps_fc` has been initialized.
const DEV_FLAG_HAS_APS_FC: u8 = 1 << 1;
/// [`DeviceRecord::flags`] bit indicating `0x0000` has transmitted at least one frame carrying its
/// EUI-64 (`extended_nonce = true` unicast, `AssociationResponse`, `RejoinResponse`, direct
/// `Transport-Key`) to this peer (or its `Link Status` reported `0x0000` with `outgoing_cost > 0`).
const DEV_FLAG_SENT_EXT_NONCE: u8 = 1 << 2;
/// Maximum number of expanded per-device custom TCLK AES-128 ciphers cached in SRAM.
const TCLK_CIPHER_CACHE_CAP: usize = 4;
/// Minimum interval between automatic MTORR broadcasts triggered by route failover
/// when no cached source route remains for a destination (30 seconds).
const ROUTE_FAILOVER_MTORR_COOLDOWN_US: u64 = 30_000_000;

/// Capacity of the compact TCLK / join / APS-command diagnostic ring buffer.
const TCLK_DIAG_RING_CAP: usize = 24;

/// Compact 8-byte diagnostic record for live TCLK / join / leave debugging.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct TclkDiagEvent {
    /// Event kind:
    /// 1=NodeDescReq0, 2=ReqKeyRx, 3=TxTransportTclk, 4=VerifyKeyOk,
    /// 5=VerifyKeyFail, 6=ApsCmdErr, 7=DevLeave, 8=AssocJoin, 9=ApsCmdDup.
    kind: u8,
    /// Event-specific flags or error code.
    detail: u8,
    /// Device 16-bit short address.
    short_addr: u16,
    /// Event-specific 16-bit payload (e.g. `(cmd_id << 8) | aps_counter`, `tsn`, or `ieee & 0xFFFF`).
    extra: u16,
    /// Relative millisecond timestamp (`(now_us / 1000) as u16`).
    time_ms: u16,
}

const DIAG_NODE_DESC_REQ0: u8 = 1;
const DIAG_REQ_KEY_RX: u8 = 2;
const DIAG_TX_TRANSPORT_TCLK: u8 = 3;
const DIAG_VERIFY_KEY_OK: u8 = 4;
const DIAG_VERIFY_KEY_FAIL: u8 = 5;
const DIAG_APS_CMD_ERR: u8 = 6;
const DIAG_DEV_LEAVE: u8 = 7;
const DIAG_ASSOC_JOIN: u8 = 8;
const DIAG_APS_CMD_DUP: u8 = 9;

/// Consolidated per-IEEE device state (replaces 4 separate dense `BTreeMap`s).
struct DeviceRecord {
    incoming_nwk_fc: u32,
    incoming_aps_fc: u32,
    last_seen_seq: u32,
    short_addr: u16,
    flags: u8,
    link_key: Option<[u8; 16]>,
}

impl Default for DeviceRecord {
    fn default() -> Self {
        Self {
            incoming_nwk_fc: 0,
            incoming_aps_fc: 0,
            last_seen_seq: 0,
            short_addr: SHORT_ADDR_UNKNOWN,
            flags: 0,
            link_key: None,
        }
    }
}

impl Drop for DeviceRecord {
    fn drop(&mut self) {
        if let Some(ref mut k) = self.link_key {
            k.zeroize();
        }
    }
}

impl DeviceRecord {
    #[inline]
    fn short_opt(&self) -> Option<u16> {
        (self.short_addr != SHORT_ADDR_UNKNOWN).then_some(self.short_addr)
    }

    #[inline]
    fn has_nwk_fc(&self) -> bool {
        (self.flags & DEV_FLAG_HAS_NWK_FC) != 0
    }

    #[inline]
    fn has_aps_fc(&self) -> bool {
        (self.flags & DEV_FLAG_HAS_APS_FC) != 0
    }

    #[inline]
    fn sent_ext_nonce(&self) -> bool {
        (self.flags & DEV_FLAG_SENT_EXT_NONCE) != 0
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.short_addr == SHORT_ADDR_UNKNOWN && self.flags == 0 && self.link_key.is_none()
    }
}

/// Pure-Rust Zigbee PRO Coordinator Host state machine speaking Multi-IID Spinel (`IID 1`).
pub struct ZigbeeHost {
    config: ZigbeeHostConfig,
    nwk_cipher: Aes128,
    well_known_data_cipher: Aes128,
    well_known_ktk_cipher: Aes128,
    well_known_klk_cipher: Aes128,
    shaper: StormShaper,
    neighbors: NeighborTable,
    neighbor_link_costs: FxHashMap<u16, (u8, u8)>,
    source_routes: SourceRouteCache,
    route_discovery: RouteDiscoveryTable,
    short_to_ieee: FxHashMap<u16, u64>,
    devices: FxHashMap<u64, DeviceRecord>,
    device_access_seq: u32,
    local_endpoints: Vec<LocalEndpointDesc>,
    unsecured_rejoin_last_us: FxHashMap<u64, u64>,
    unsecured_rejoin_window_start_us: u64,
    unsecured_rejoin_window_count: u8,
    addr_table_dirty: bool,
    rx_fc_dirty: bool,
    indirect_tx_queue: FxHashMap<u64, VecDeque<IndirectTxEntry>>,
    rejoin_poll_aliases: FxHashMap<u16, u64>,
    pending_rejoin_sleepy: FxHashMap<u64, u64>,
    next_indirect_tx_expiry_us: u64,
    aps_dup_table: ApsDupTable,
    end_device_timeouts: FxHashMap<u16, u8>,
    sleepy_neighbors: BTreeSet<u16>,
    install_code_keys: FxHashMap<u64, [u8; 16]>,
    pending_tclk_keys: FxHashMap<u64, (u32, [u8; 16])>,
    pending_tclk_seq: u32,
    tclk_cipher_cache: Vec<(u64, Aes128)>,
    tclk_rng_seed: Option<[u8; 32]>,
    tclk_rng_counter: u64,
    permit_join_until_us: Option<u64>,
    join_uses_install_code_key: bool,
    restored_children_need_rebase: bool,
    end_device_children: Vec<u64>,
    current_end_device_children: u8,
    next_router_short: u16,
    spinel_tid: u8,
    mac_seq: u8,
    nwk_seq: u8,
    nwk_frame_counter: u32,
    aps_frame_counter: u32,
    route_req_id: u8,
    periodic_link_status_enabled: bool,
    link_status_jitter_us: u64,
    last_link_status_tx_us: Option<u64>,
    next_link_status_due_us: Option<u64>,
    last_beacon_tx_us: Option<u64>,
    last_failover_mtorr_us: Option<u64>,
    last_tick_us: u64,
    immediate_tx: VecDeque<Vec<u8>>,
    scheduled_scratch: Vec<HostScheduledTx>,
    tclk_diag_ring: [TclkDiagEvent; TCLK_DIAG_RING_CAP],
    tclk_diag_head: u8,
    tclk_diag_count: u8,
    tclk_diag_total: u16,
}

impl Drop for ZigbeeHost {
    fn drop(&mut self) {
        for key in self
            .install_code_keys
            .values_mut()
            .chain(self.pending_tclk_keys.values_mut().map(|(_, k)| k))
        {
            key.zeroize();
        }
        if let Some(ref mut seed) = self.tclk_rng_seed {
            seed.zeroize();
        }
    }
}

impl ZigbeeHost {
    pub fn new(config: ZigbeeHostConfig) -> Self {
        let nwk_cipher = Aes128::new(&config.network_key);
        let well_known_data_cipher = Aes128::new(&ZIGBEE_ALLIANCE_09_KEY);
        let well_known_ktk_cipher = Aes128::new(&ZIGBEE_ALLIANCE_09_KEY_TRANSPORT_KEY);
        let well_known_klk_cipher = Aes128::new(&ZIGBEE_ALLIANCE_09_KEY_LOAD_KEY);
        let shaper = StormShaper::new(config.shaper);
        let initial_fc = config.initial_nwk_frame_counter;
        let initial_aps_fc = config.initial_aps_frame_counter;
        let tclk_rng_seed = config.tclk_rng_seed;
        Self {
            config,
            nwk_cipher,
            well_known_data_cipher,
            well_known_ktk_cipher,
            well_known_klk_cipher,
            shaper,
            neighbors: NeighborTable::new(),
            neighbor_link_costs: FxHashMap::default(),
            source_routes: SourceRouteCache::new(),
            route_discovery: RouteDiscoveryTable::default(),
            short_to_ieee: FxHashMap::default(),
            devices: FxHashMap::default(),
            device_access_seq: 0,
            local_endpoints: Vec::new(),
            unsecured_rejoin_last_us: FxHashMap::default(),
            unsecured_rejoin_window_start_us: 0,
            unsecured_rejoin_window_count: 0,
            addr_table_dirty: false,
            rx_fc_dirty: false,
            indirect_tx_queue: FxHashMap::default(),
            rejoin_poll_aliases: FxHashMap::default(),
            pending_rejoin_sleepy: FxHashMap::default(),
            next_indirect_tx_expiry_us: u64::MAX,
            aps_dup_table: ApsDupTable::new(APS_DUP_TTL_US),
            end_device_timeouts: FxHashMap::default(),
            sleepy_neighbors: BTreeSet::new(),
            install_code_keys: FxHashMap::default(),
            pending_tclk_keys: FxHashMap::default(),
            pending_tclk_seq: 0,
            tclk_cipher_cache: Vec::new(),
            tclk_rng_seed,
            tclk_rng_counter: 0,
            permit_join_until_us: None,
            join_uses_install_code_key: false,
            restored_children_need_rebase: false,
            end_device_children: Vec::new(),
            current_end_device_children: 0,
            next_router_short: 0x1000,
            spinel_tid: 1,
            mac_seq: 1,
            nwk_seq: 1,
            nwk_frame_counter: initial_fc,
            aps_frame_counter: initial_aps_fc,
            route_req_id: 1,
            periodic_link_status_enabled: false,
            link_status_jitter_us: 0,
            last_link_status_tx_us: None,
            next_link_status_due_us: None,
            last_beacon_tx_us: None,
            last_failover_mtorr_us: None,
            last_tick_us: 0,
            immediate_tx: VecDeque::new(),
            scheduled_scratch: Vec::new(),
            tclk_diag_ring: [TclkDiagEvent::default(); TCLK_DIAG_RING_CAP],
            tclk_diag_head: 0,
            tclk_diag_count: 0,
            tclk_diag_total: 0,
        }
    }

    #[inline]
    fn record_tclk_diag(&mut self, kind: u8, detail: u8, short_addr: u16, extra: u16, now_us: u64) {
        let idx = usize::from(self.tclk_diag_head);
        self.tclk_diag_ring[idx] = TclkDiagEvent {
            kind,
            detail,
            short_addr,
            extra,
            time_ms: (now_us / 1000) as u16,
        };
        self.tclk_diag_head = ((idx + 1) % TCLK_DIAG_RING_CAP) as u8;
        if usize::from(self.tclk_diag_count) < TCLK_DIAG_RING_CAP {
            self.tclk_diag_count += 1;
        }
        self.tclk_diag_total = self.tclk_diag_total.wrapping_add(1);
    }

    /// Encode the compact TCLK/join diagnostic ring into `out` in chronological order:
    /// `[total: u16 LE, count: u8, cap: u8, count * (kind: u8, detail: u8, short: u16 LE, extra: u16 LE, time_ms: u16 LE)]`.
    pub fn encode_tclk_diag(&self, out: &mut [u8]) -> usize {
        if out.len() < 4 {
            return 0;
        }
        let max_entries = ((out.len() - 4) / 8).min(usize::from(self.tclk_diag_count));
        out[0..2].copy_from_slice(&self.tclk_diag_total.to_le_bytes());
        out[2] = max_entries as u8;
        out[3] = TCLK_DIAG_RING_CAP as u8;
        let count = usize::from(self.tclk_diag_count);
        let oldest = if count < TCLK_DIAG_RING_CAP {
            0
        } else {
            usize::from(self.tclk_diag_head)
        };
        let skip = count.saturating_sub(max_entries);
        let mut pos = 4;
        for i in 0..max_entries {
            let ev = self.tclk_diag_ring[(oldest + skip + i) % TCLK_DIAG_RING_CAP];
            out[pos] = ev.kind;
            out[pos + 1] = ev.detail;
            out[pos + 2..pos + 4].copy_from_slice(&ev.short_addr.to_le_bytes());
            out[pos + 4..pos + 6].copy_from_slice(&ev.extra.to_le_bytes());
            out[pos + 6..pos + 8].copy_from_slice(&ev.time_ms.to_le_bytes());
            pos += 8;
        }
        pos
    }

    /// Register (or replace) a local coordinator application endpoint descriptor used to answer
    /// OTA ZDO `Active_EP_req`, `Simple_Desc_req`, and `Match_Desc_req`.
    ///
    /// Capped at [`MAX_LOCAL_ENDPOINTS`] (`32`); new endpoints beyond the cap are ignored.
    pub fn register_local_endpoint(&mut self, desc: LocalEndpointDesc) {
        if let Some(existing) = self
            .local_endpoints
            .iter_mut()
            .find(|ep| ep.endpoint == desc.endpoint)
        {
            *existing = desc;
            return;
        }
        if self.local_endpoints.len() >= MAX_LOCAL_ENDPOINTS {
            return;
        }
        let pos = self
            .local_endpoints
            .partition_point(|ep| ep.endpoint < desc.endpoint);
        self.local_endpoints.insert(pos, desc);
    }

    /// Unregister a locally registered coordinator application endpoint by endpoint ID.
    /// Returns `true` if an endpoint was removed.
    pub fn unregister_local_endpoint(&mut self, endpoint: u8) -> bool {
        if let Some(pos) = self
            .local_endpoints
            .iter()
            .position(|ep| ep.endpoint == endpoint)
        {
            self.local_endpoints.remove(pos);
            true
        } else {
            false
        }
    }

    /// Borrow all locally registered coordinator application endpoints (sorted by endpoint ID).
    pub fn local_endpoints(&self) -> &[LocalEndpointDesc] {
        &self.local_endpoints
    }

    /// Look up or insert a [`DeviceRecord`] for `ieee`, enforcing the [`MAX_DEVICES`] (`256`) cap.
    ///
    /// When full, evicts the oldest entry that has neither a short-address binding nor a custom
    /// TCLK. If all `MAX_DEVICES` entries have bindings or custom TCLKs, returns `None` without
    /// inserting so untrusted `aux.source_ieee` frames cannot grow the table unboundedly.
    fn ensure_device_entry_mut(&mut self, ieee: u64) -> Option<&mut DeviceRecord> {
        self.device_access_seq = self.device_access_seq.wrapping_add(1);
        let seq = self.device_access_seq;
        if self.devices.contains_key(&ieee) {
            let rec = self.devices.get_mut(&ieee)?;
            rec.last_seen_seq = seq;
            return Some(rec);
        }
        if self.devices.len() >= MAX_DEVICES {
            let evict_ieee = self
                .devices
                .iter()
                .filter(|(_, rec)| rec.short_addr == SHORT_ADDR_UNKNOWN && rec.link_key.is_none())
                .min_by_key(|(_, rec)| rec.last_seen_seq)
                .map(|(&k, _)| k);
            let evict_ieee = evict_ieee?;
            self.devices.remove(&evict_ieee);
            if let Some((_, ref mut key)) = self.pending_tclk_keys.get_mut(&evict_ieee) {
                key.zeroize();
            }
            self.pending_tclk_keys.remove(&evict_ieee);
        }
        let rec = self.devices.entry(ieee).or_default();
        rec.last_seen_seq = seq;
        Some(rec)
    }

    fn ensure_trusted_device_entry_mut(&mut self, ieee: u64) -> &mut DeviceRecord {
        self.device_access_seq = self.device_access_seq.wrapping_add(1);
        let rec = self.devices.entry(ieee).or_default();
        rec.last_seen_seq = self.device_access_seq;
        rec
    }

    /// Import a device's short<->IEEE binding and optional verified custom TCLK (e.g. from a
    /// Z-Stack / coordinator NV backup restore).
    pub fn import_backup_device(&mut self, short_addr: u16, ieee: u64, mut tclk: Option<[u8; 16]>) {
        if short_addr != COORDINATOR_SHORT_ADDR && short_addr < 0xFFF8 {
            self.bind_short_to_ieee_inner(short_addr, ieee, true);
        }
        if let Some(key) = tclk {
            let rec = self.ensure_trusted_device_entry_mut(ieee);
            if let Some(ref mut old) = rec.link_key {
                old.zeroize();
            }
            rec.link_key = Some(key);
            self.invalidate_tclk_cipher_cache(ieee);
        }
        if let Some(ref mut k) = tclk {
            k.zeroize();
        }
    }

    /// Mark a previously imported backup device (`short_addr` already present in `short_to_ieee`)
    /// as a direct end-device child with the given `rx_on_when_idle` capability (e.g. from
    /// Z-Stack `EX_DEVICE_LIST` during a cold backup restore).
    pub fn mark_backup_end_device(&mut self, short_addr: u16, rx_on_when_idle: bool) -> bool {
        if short_addr == COORDINATOR_SHORT_ADDR || short_addr >= 0xFFF8 {
            return false;
        }
        let Some(&ieee) = self.short_to_ieee.get(&short_addr) else {
            return false;
        };
        let mut child_state_changed = self.add_end_device_child(ieee);
        self.source_routes.remove(short_addr);
        child_state_changed |= self.set_neighbor_rx_on_when_idle(short_addr, rx_on_when_idle);
        if child_state_changed {
            self.addr_table_dirty = true;
        }
        if self
            .neighbors
            .get(short_addr)
            .is_none_or(|n| n.device_type != DeviceType::EndDevice)
        {
            self.upsert_neighbor(NeighborEntry {
                short_addr,
                ext_addr: Some(ieee),
                device_type: DeviceType::EndDevice,
                incoming_cost: 1,
                outgoing_cost: 1,
                age: 0,
                lqi: 255,
                last_seen_us: self.last_tick_us,
            });
        }
        self.restored_children_need_rebase = true;
        true
    }

    /// Iterate over all known `(short_addr, ieee, verified_tclk)` device entries for backup
    /// export (e.g., Z-Stack `EX_ADDRMGR` / `EX_TCLK_TABLE` overlay).
    pub fn export_device_entries(
        &self,
    ) -> impl Iterator<Item = (u16, u64, Option<&[u8; 16]>)> + '_ {
        self.devices
            .iter()
            .filter(|(_, rec)| rec.short_opt().is_some() || rec.link_key.is_some())
            .map(|(&ieee, rec)| (rec.short_addr, ieee, rec.link_key.as_ref()))
    }

    /// Borrow the pre-expanded AES-128 NWK key cipher.
    pub fn nwk_cipher(&self) -> &Aes128 {
        &self.nwk_cipher
    }

    fn add_end_device_child(&mut self, device_ieee: u64) -> bool {
        let inserted = if !self.end_device_children.contains(&device_ieee) {
            self.end_device_children.push(device_ieee);
            true
        } else {
            false
        };
        self.current_end_device_children =
            self.end_device_children.len().min(u8::MAX as usize) as u8;
        inserted
    }

    fn remove_end_device_child(&mut self, device_ieee: u64) -> bool {
        if let Some(pos) = self
            .end_device_children
            .iter()
            .position(|&x| x == device_ieee)
        {
            self.end_device_children.swap_remove(pos);
            self.current_end_device_children =
                self.end_device_children.len().min(u8::MAX as usize) as u8;
            true
        } else {
            false
        }
    }

    /// Open or close Zigbee Permit-Join (`0` closes, `1..=254` opens for `duration_secs` seconds;
    /// `255` is clamped to `254` per Zigbee 3.0 / BDB `13-0402` §8.3). Defaults to closed (`None`).
    pub fn permit_join(&mut self, duration_secs: u8, now_us: u64) {
        let clamped = duration_secs.min(254);
        let was_open = self.is_permit_join_open(now_us);
        self.permit_join_until_us = match clamped {
            0 => None,
            secs => Some(now_us.saturating_add(u64::from(secs) * 1_000_000)),
        };
        if clamped > 0 && !was_open {
            self.unsecured_rejoin_last_us.clear();
        }
    }

    /// Open or close Zigbee Permit-Join AND build an NWK-broadcast (`0xFFFC`) Spinel frame
    /// carrying ZDO `Mgmt_Permit_Joining_req` (`0x0036`) so all routers in the mesh open/close
    /// their joining windows in sync with the coordinator.
    ///
    /// Per Zigbee 3.0 / BDB `13-0402` §8.3, `duration_secs` is clamped to `254` (`0xFE`).
    pub fn permit_join_with_broadcast(
        &mut self,
        duration_secs: u8,
        now_us: u64,
    ) -> Result<Vec<u8>, HostError> {
        let clamped = duration_secs.min(254);
        self.permit_join(clamped, now_us);
        let tsn = self.shaper.alloc_zcl_tsn();
        let aps_cnt = self.shaper.alloc_aps_counter();
        let mut zdo_aps = ApsHeader::zdo(
            ApsDeliveryMode::Broadcast,
            ZDO_CLUSTER_MGMT_PERMIT_JOINING_REQ,
            aps_cnt,
            false,
        )
        .encode();
        zdo_aps.extend_from_slice(&build_zdo_mgmt_permit_joining_req(tsn, clamped, true));
        self.build_encrypted_nwk_data_spinel(NWK_BROADCAST_ROUTERS, false, &zdo_aps)
    }

    /// Enqueue an IEEE 802.15.4 PSDU for indirect transmission to `dst_ieee` when it polls
    /// via MAC `Data Request` (`0x04`), stamped with `now_us` for IEEE 802.15.4
    /// `macTransactionPersistenceTime` expiration.
    pub fn enqueue_indirect_tx_at(&mut self, dst_ieee: u64, psdu: Vec<u8>, now_us: u64) {
        let _ = self.enqueue_indirect_tx_inner(dst_ieee, psdu, now_us, None);
    }

    fn enqueue_indirect_tx_inner(
        &mut self,
        dst_ieee: u64,
        psdu: Vec<u8>,
        now_us: u64,
        aps_counter: Option<u8>,
    ) -> bool {
        if !self.indirect_tx_queue.contains_key(&dst_ieee)
            && self.indirect_tx_queue.len() >= MAX_INDIRECT_TX_DEVICES
        {
            return false;
        }
        let queue = self.indirect_tx_queue.entry(dst_ieee).or_default();
        // EDGE-CASE: Cap dead sleepy child indirect queue at MAX_INDIRECT_TX_PER_DEVICE (16)
        // with oldest-entry eviction so an offline SED cannot cause unbounded memory growth.
        while queue.len() >= MAX_INDIRECT_TX_PER_DEVICE {
            queue.pop_front();
        }
        queue.push_back(IndirectTxEntry {
            enqueued_at_us: now_us,
            aps_counter,
            psdu,
        });
        let expiry = now_us.saturating_add(MAC_TRANSACTION_PERSISTENCE_TIME_US);
        self.next_indirect_tx_expiry_us = self.next_indirect_tx_expiry_us.min(expiry);
        true
    }

    fn enqueue_indirect_spinel_for_ieee(
        &mut self,
        device_ieee: u64,
        spinel_frame: Vec<u8>,
        now_us: u64,
    ) {
        if spinel_frame.len() > 3 {
            let was_empty = self.indirect_tx_len(device_ieee) == 0;
            if self.enqueue_indirect_tx_inner(device_ieee, spinel_frame[3..].to_vec(), now_us, None)
                && was_empty
            {
                for frame in self.build_src_match_insert_frames(device_ieee) {
                    self.immediate_tx.push_back(frame);
                }
            }
        } else {
            self.immediate_tx.push_back(spinel_frame);
        }
    }

    /// Route a protocol reply Spinel frame (`StreamRaw`) through `indirect_tx_queue` +
    /// `MacSrcMatch` when `dst_short` is a direct sleepy end-device neighbor (`!rx_on_when_idle`),
    /// or push directly to `immediate_tx` otherwise.
    fn enqueue_reply_spinel(&mut self, dst_short: u16, spinel_frame: Vec<u8>, now_us: u64) {
        if self.is_sleepy_direct_neighbor(dst_short) && spinel_frame.len() > 3 {
            if let Some(dst_ieee) = self.short_to_ieee.get(&dst_short).copied() {
                self.enqueue_indirect_spinel_for_ieee(dst_ieee, spinel_frame, now_us);
                return;
            }
        }
        self.immediate_tx.push_back(spinel_frame);
    }

    /// Queue a Spinel `StreamRaw` frame behind any pending indirect TX (e.g. an unpolled MAC
    /// `Association Response`) or for a sleepy direct neighbor, falling back to `immediate_tx`
    /// for awake devices with an empty indirect queue.
    pub fn enqueue_indirect_or_immediate_for_ieee(
        &mut self,
        device_ieee: u64,
        short_addr: u16,
        spinel_frame: Vec<u8>,
        now_us: u64,
    ) {
        let is_sleepy = self.is_sleepy_direct_neighbor(short_addr);
        let mut emptied = false;
        let has_pending = if let Some(queue) = self.indirect_tx_queue.get_mut(&device_ieee) {
            let had_entries = !queue.is_empty();
            queue.retain(|e| {
                now_us.saturating_sub(e.enqueued_at_us) < MAC_TRANSACTION_PERSISTENCE_TIME_US
            });
            if queue.is_empty() {
                emptied = had_entries;
                false
            } else {
                true
            }
        } else {
            false
        };
        if !has_pending && self.indirect_tx_queue.remove(&device_ieee).is_some() {
            if self.indirect_tx_queue.is_empty() {
                self.next_indirect_tx_expiry_us = u64::MAX;
            }
            if emptied && !is_sleepy {
                for frame in self.build_src_match_remove_frames(device_ieee) {
                    self.immediate_tx.push_back(frame);
                }
            }
        }
        if (has_pending || is_sleepy) && spinel_frame.len() > 3 {
            self.enqueue_indirect_spinel_for_ieee(device_ieee, spinel_frame, now_us);
            return;
        }
        self.immediate_tx.push_back(spinel_frame);
    }

    fn record_pending_rejoin_sleepy(&mut self, device_ieee: u64, now_us: u64) {
        if !self.pending_rejoin_sleepy.contains_key(&device_ieee)
            && self.pending_rejoin_sleepy.len() >= MAX_PENDING_REJOIN_SLEEPY
        {
            self.pending_rejoin_sleepy
                .retain(|_, &mut ts| now_us.saturating_sub(ts) <= PENDING_REJOIN_SLEEPY_TTL_US);
            if self.pending_rejoin_sleepy.len() >= MAX_PENDING_REJOIN_SLEEPY {
                if let Some((&oldest_ieee, _)) = self
                    .pending_rejoin_sleepy
                    .iter()
                    .min_by_key(|&(&ieee, &ts)| (ts, ieee))
                {
                    self.pending_rejoin_sleepy.remove(&oldest_ieee);
                }
            }
        }
        self.pending_rejoin_sleepy.insert(device_ieee, now_us);
    }

    fn has_unexpired_indirect_aps_counter(
        &self,
        dst_ieee: u64,
        aps_counter: u8,
        now_us: u64,
    ) -> bool {
        self.indirect_tx_queue.get(&dst_ieee).is_some_and(|queue| {
            queue.iter().any(|e| {
                e.aps_counter == Some(aps_counter)
                    && now_us.saturating_sub(e.enqueued_at_us) < MAC_TRANSACTION_PERSISTENCE_TIME_US
            })
        })
    }

    /// Return the number of buffered indirect TX frames currently queued for `dst_ieee`.
    pub fn indirect_tx_len(&self, dst_ieee: u64) -> usize {
        self.indirect_tx_queue
            .get(&dst_ieee)
            .map_or(0, VecDeque::len)
    }

    /// Enqueue an IEEE 802.15.4 PSDU for indirect transmission to `dst_ieee` when it polls
    /// via MAC `Data Request` (`0x04`), stamped with the host's latest observed timestamp
    /// (`last_tick_us`).
    pub fn enqueue_indirect_tx(&mut self, dst_ieee: u64, psdu: Vec<u8>) {
        let now_us = self.last_tick_us;
        self.enqueue_indirect_tx_at(dst_ieee, psdu, now_us);
    }

    /// Purge any indirect TX entries whose age at `now_us` has reached or exceeded
    /// [`MAC_TRANSACTION_PERSISTENCE_TIME_US`].
    ///
    /// Whenever a child's indirect TX queue becomes empty due to expiration, emits Spinel
    /// `PropValueRemove` frames for `MacSrcMatchShortEntries` (when the child's short address
    /// is known) and `MacSrcMatchExtEntries` so the RCP clears `FPB = 1`.
    #[inline(never)]
    pub fn expire_indirect_tx(&mut self, now_us: u64) -> Vec<Vec<u8>> {
        let mut emptied_children = Vec::new();
        let mut next_expiry = u64::MAX;
        self.indirect_tx_queue.retain(|&dst_ieee, queue| {
            let had_entries = !queue.is_empty();
            queue.retain(|entry| {
                let keep = now_us.saturating_sub(entry.enqueued_at_us)
                    < MAC_TRANSACTION_PERSISTENCE_TIME_US;
                if keep {
                    next_expiry = next_expiry.min(
                        entry
                            .enqueued_at_us
                            .saturating_add(MAC_TRANSACTION_PERSISTENCE_TIME_US),
                    );
                }
                keep
            });
            if had_entries && queue.is_empty() {
                emptied_children.push(dst_ieee);
                false
            } else {
                !queue.is_empty()
            }
        });
        self.next_indirect_tx_expiry_us = next_expiry;
        insertion_sort_by_key(&mut emptied_children, |&x| x);
        let mut frames = Vec::new();
        for dst_ieee in emptied_children {
            frames.extend(self.build_src_match_remove_frames(dst_ieee));
        }
        frames
    }

    fn register_rejoin_poll_alias(&mut self, old_short: u16, device_ieee: u64) {
        if old_short == COORDINATOR_SHORT_ADDR
            || old_short >= 0xFFF8
            || self.short_to_ieee.contains_key(&old_short)
        {
            return;
        }
        if !self.rejoin_poll_aliases.contains_key(&old_short)
            && self.rejoin_poll_aliases.len() >= MAX_REJOIN_POLL_ALIASES
        {
            return;
        }
        if self
            .rejoin_poll_aliases
            .insert(old_short, device_ieee)
            .is_none()
        {
            let frame = self.encode_spinel_insert(
                SpinelProp::MacSrcMatchShortEntries,
                &old_short.to_le_bytes(),
            );
            self.immediate_tx.push_back(frame);
        }
    }

    fn remove_rejoin_poll_aliases_for_ieee(&mut self, device_ieee: u64) -> Vec<Vec<u8>> {
        if self.rejoin_poll_aliases.is_empty() {
            return Vec::new();
        }
        let mut old_shorts = Vec::new();
        self.rejoin_poll_aliases.retain(|&s, &mut ieee| {
            if ieee == device_ieee {
                old_shorts.push(s);
                false
            } else {
                true
            }
        });
        let mut frames = Vec::with_capacity(old_shorts.len());
        for s in old_shorts {
            frames.push(
                self.encode_spinel_remove(SpinelProp::MacSrcMatchShortEntries, &s.to_le_bytes()),
            );
        }
        frames
    }

    fn build_src_match_remove_frames(&mut self, dst_ieee: u64) -> Vec<Vec<u8>> {
        let short_opt = self.ieee_to_short(dst_ieee);
        let mut frames = Vec::with_capacity(usize::from(short_opt.is_some()) + 1);
        if let Some(short_addr) = short_opt {
            frames.push(self.encode_spinel_remove(
                SpinelProp::MacSrcMatchShortEntries,
                &short_addr.to_le_bytes(),
            ));
        }
        frames.push(
            self.encode_spinel_remove(SpinelProp::MacSrcMatchExtEntries, &dst_ieee.to_be_bytes()),
        );
        frames.extend(self.remove_rejoin_poll_aliases_for_ieee(dst_ieee));
        frames
    }

    fn build_src_match_insert_frames(&mut self, dst_ieee: u64) -> Vec<Vec<u8>> {
        let short_opt = self.ieee_to_short(dst_ieee);
        let mut frames = Vec::with_capacity(usize::from(short_opt.is_some()) + 1);
        if let Some(short_addr) = short_opt {
            frames.push(self.encode_spinel_insert(
                SpinelProp::MacSrcMatchShortEntries,
                &short_addr.to_le_bytes(),
            ));
        }
        frames.push(
            self.encode_spinel_insert(SpinelProp::MacSrcMatchExtEntries, &dst_ieee.to_be_bytes()),
        );
        frames
    }

    /// Return `true` if Permit-Join is currently open at `now_us`.
    pub fn is_permit_join_open(&self, now_us: u64) -> bool {
        match self.permit_join_until_us {
            None => false,
            Some(u64::MAX) => true,
            Some(until) => now_us < until,
        }
    }

    /// Export all per-device incoming NWK security frame counters `(source_ieee, frame_counter)`
    /// for NV persistence across coordinator restarts (sorted by IEEE address).
    pub fn export_incoming_frame_counters(&self) -> Vec<(u64, u32)> {
        self.devices
            .iter()
            .filter(|(_, rec)| rec.has_nwk_fc())
            .map(|(&ieee, rec)| (ieee, rec.incoming_nwk_fc))
            .collect()
    }

    /// Restore per-device incoming NWK security frame counters from NV storage so anti-replay
    /// protection survives coordinator restarts. Never regresses an already-higher counter.
    pub fn restore_incoming_frame_counters(&mut self, entries: &[(u64, u32)]) {
        for &(ieee, fc) in entries {
            if let Some(rec) = self.ensure_device_entry_mut(ieee) {
                if !rec.has_nwk_fc() || fc > rec.incoming_nwk_fc {
                    rec.incoming_nwk_fc = fc;
                    rec.flags |= DEV_FLAG_HAS_NWK_FC;
                }
            }
        }
    }

    /// Export all per-device incoming APS security frame counters `(source_ieee, frame_counter)`
    /// for NV persistence across coordinator restarts (sorted by IEEE address).
    pub fn export_incoming_aps_frame_counters(&self) -> Vec<(u64, u32)> {
        self.devices
            .iter()
            .filter(|(_, rec)| rec.has_aps_fc())
            .map(|(&ieee, rec)| (ieee, rec.incoming_aps_fc))
            .collect()
    }

    /// Restore per-device incoming APS security frame counters from NV storage so APS anti-replay
    /// protection survives coordinator restarts. Never regresses an already-higher counter.
    pub fn restore_incoming_aps_frame_counters(&mut self, entries: &[(u64, u32)]) {
        for &(ieee, fc) in entries {
            if let Some(rec) = self.ensure_device_entry_mut(ieee) {
                if !rec.has_aps_fc() || fc > rec.incoming_aps_fc {
                    rec.incoming_aps_fc = fc;
                    rec.flags |= DEV_FLAG_HAS_APS_FC;
                }
            }
        }
    }

    /// Validate a Zigbee 3.0 Install Code (with 2-byte CRC-16) and register its derived
    /// 16-byte preconfigured Trust Center Link Key for `device_ieee`.
    pub fn register_install_code(
        &mut self,
        device_ieee: u64,
        install_code_with_crc: &[u8],
    ) -> Result<[u8; 16], ApsZclError> {
        let link_key = derive_install_code_link_key(install_code_with_crc)?;
        self.register_install_code_key(device_ieee, link_key);
        Ok(link_key)
    }

    /// Register a pre-derived 16-byte install-code Trust Center Link Key directly for `device_ieee`
    /// (e.g. ZNP `APP_CNF_BDB_ADD_INSTALLCODE` with `format == 0x02`).
    pub fn register_install_code_key(&mut self, device_ieee: u64, key: [u8; 16]) {
        if let Some(mut old_key) = self.install_code_keys.insert(device_ieee, key) {
            old_key.zeroize();
        }
        self.invalidate_tclk_cipher_cache(device_ieee);
    }

    /// Enable or disable Zigbee 3.0 BDB `bdbJoinUsesInstallCodeKey` policy.
    ///
    /// When enabled, joining devices without a pre-registered install-code link key in
    /// `install_code_keys` are refused during MAC Association and APS `Update-Device`
    /// (`StandardUnsecuredJoin`).
    pub fn set_join_uses_install_code_key(&mut self, enabled: bool) {
        self.join_uses_install_code_key = enabled;
    }

    /// Return whether Zigbee 3.0 BDB `bdbJoinUsesInstallCodeKey` enforcement is active.
    pub fn join_uses_install_code_key(&self) -> bool {
        self.join_uses_install_code_key
    }

    fn stage_pending_tclk(&mut self, device_ieee: u64, mut new_tclk: [u8; 16]) {
        self.pending_tclk_seq = self.pending_tclk_seq.wrapping_add(1);
        let seq = self.pending_tclk_seq;
        if let Some((slot_seq, old_key)) = self.pending_tclk_keys.get_mut(&device_ieee) {
            old_key.zeroize();
            *slot_seq = seq;
            *old_key = new_tclk;
            new_tclk.zeroize();
            return;
        }
        if self.pending_tclk_keys.len() >= MAX_PENDING_TCLK {
            if let Some(oldest_ieee) = self
                .pending_tclk_keys
                .iter()
                .min_by_key(|(_, (s, _))| *s)
                .map(|(&k, _)| k)
            {
                if let Some((_, ref mut old_key)) = self.pending_tclk_keys.get_mut(&oldest_ieee) {
                    old_key.zeroize();
                }
                self.pending_tclk_keys.remove(&oldest_ieee);
            }
        }
        self.pending_tclk_keys.insert(device_ieee, (seq, new_tclk));
        new_tclk.zeroize();
    }

    /// Stage a caller-supplied unique CSPRNG Trust Center Link Key for `device_ieee`.
    ///
    /// Must be called before the joining device sends APS `Request-Key` (`0x08`).
    /// The staged key is NOT promoted to `device_link_keys` until `Verify-Key` (`0x0F`)
    /// succeeds with a valid `HMAC-AES-MMO(TCLK, 0x03)` hash.
    pub fn register_pending_tclk(&mut self, device_ieee: u64, new_tclk: [u8; 16]) {
        self.stage_pending_tclk(device_ieee, new_tclk);
    }

    /// Configure a 32-byte CSPRNG seed for automatic per-device TCLK generation when an APS
    /// `Request-Key(TCLK = 0x04)` arrives without a pre-staged entry in `pending_tclk_keys`.
    pub fn set_tclk_rng_seed(&mut self, mut seed: [u8; 32]) {
        if let Some(ref mut old) = self.tclk_rng_seed {
            old.zeroize();
        }
        self.tclk_rng_seed = Some(seed);
        seed.zeroize();
    }

    fn generate_tclk(&mut self, device_ieee: u64) -> Option<[u8; 16]> {
        const DOMAIN: &[u8; 14] = b"ZIGBEE_TCLK_V1";
        let seed = self.tclk_rng_seed.as_ref()?;
        self.tclk_rng_counter = self.tclk_rng_counter.wrapping_add(1);
        let mut material = [0u8; 14 + 52];
        material[0..14].copy_from_slice(DOMAIN);
        material[14..46].copy_from_slice(seed);
        material[46..54].copy_from_slice(&device_ieee.to_le_bytes());
        material[54..62].copy_from_slice(&self.tclk_rng_counter.to_le_bytes());
        material[62..66].copy_from_slice(&self.aps_frame_counter.to_le_bytes());
        let key = aes_mmo_hash(&material);
        material.zeroize();
        Some(key)
    }

    /// Enable or disable automatic periodic 15 s Top-20 FFD Link Status broadcasts in [`Self::tick`].
    pub fn set_periodic_link_status(&mut self, enabled: bool) {
        self.periodic_link_status_enabled = enabled;
    }

    /// Configure deterministic `±max_jitter_us` jitter applied to [`LINK_STATUS_PERIOD_US`]
    /// in [`Self::tick_link_status`] (e.g., [`LINK_STATUS_JITTER_US`] = `1_000_000` us for ±1 s
    /// per Zigbee PRO §3.4.8). Defaults to `0` (exact 15 s period).
    pub fn set_link_status_jitter_us(&mut self, max_jitter_us: u64) {
        self.link_status_jitter_us = max_jitter_us;
        if let Some(last) = self.last_link_status_tx_us {
            self.next_link_status_due_us = Some(self.compute_next_link_status_due(last));
        }
    }

    fn compute_next_link_status_due(&self, now_us: u64) -> u64 {
        if self.link_status_jitter_us == 0 {
            return now_us.saturating_add(LINK_STATUS_PERIOD_US);
        }
        let seed = (u64::from(self.nwk_seq) << 8)
            ^ u64::from(self.mac_seq)
            ^ (self.config.ext_addr.wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 32);
        let mix = seed.wrapping_mul(0x517C_C1B7_2722_0A95) ^ (seed >> 17);
        let span = self
            .link_status_jitter_us
            .saturating_mul(2)
            .saturating_add(1);
        let offset = mix % span;
        now_us
            .saturating_add(LINK_STATUS_PERIOD_US)
            .saturating_add(offset)
            .saturating_sub(self.link_status_jitter_us)
    }

    fn rebase_restored_children(&mut self, now_us: u64) {
        if !self.restored_children_need_rebase {
            return;
        }
        self.restored_children_need_rebase = false;
        for i in 0..self.end_device_children.len() {
            let child_ieee = self.end_device_children[i];
            if let Some(short_addr) = self.ieee_to_short(child_ieee) {
                self.neighbors.touch_with_lqi(short_addr, now_us, None);
            }
        }
    }

    /// Advance the 15 s periodic Link Status timer: ages FFD routers, evicts stale routers after
    /// [`LINK_STATUS_MAX_MISSED`] (`3`) misses, expires stale source routes (> 30 min), and
    /// enqueues a Top-20 ascending FFD Link Status broadcast when due. Returns `true` if a Link
    /// Status broadcast was enqueued.
    // EDGE-CASE: Filter RFDs, evict stale routers after 3 misses, cap to Top-20 sorted ascending by short addr per PRO §3.4.8.
    #[inline(never)]
    pub fn tick_link_status(&mut self, now_us: u64) -> bool {
        self.rebase_restored_children(now_us);
        if let Some(due_us) = self.next_link_status_due_us {
            if now_us < due_us {
                return false;
            }
        }
        self.last_link_status_tx_us = Some(now_us);
        self.next_link_status_due_us = Some(self.compute_next_link_status_due(now_us));
        self.source_routes
            .expire_stale(now_us, SOURCE_ROUTE_MAX_AGE_US);
        let evicted = self
            .neighbors
            .age_and_evict_stale_routers(LINK_STATUS_MAX_MISSED);
        for short_addr in evicted {
            self.neighbor_link_costs.remove(&short_addr);
        }
        // Age out direct end-device children whose last_seen_us exceeded their negotiated
        // End Device Timeout (Zigbee PRO §3.6.11).
        if !self.end_device_children.is_empty() {
            let mut expired_children: Vec<(u64, Option<u16>)> = Vec::new();
            for &child_ieee in &self.end_device_children {
                let short_opt = self.ieee_to_short(child_ieee);
                let Some(last_seen_us) = short_opt
                    .and_then(|s| self.neighbors.get(s))
                    .map(|n| n.last_seen_us)
                else {
                    expired_children.push((child_ieee, short_opt));
                    continue;
                };
                let timeout_secs = short_opt
                    .and_then(|s| self.end_device_timeout_secs(s))
                    .unwrap_or(DEFAULT_END_DEVICE_TIMEOUT_SECS);
                let timeout_us = timeout_secs.saturating_mul(1_000_000);
                if now_us.saturating_sub(last_seen_us) > timeout_us {
                    expired_children.push((child_ieee, short_opt));
                }
            }
            for (child_ieee, short_opt) in expired_children {
                let mut child_state_changed = self.remove_end_device_child(child_ieee);
                self.indirect_tx_queue.remove(&child_ieee);
                for frame in self.build_src_match_remove_frames(child_ieee) {
                    self.immediate_tx.push_back(frame);
                }
                if let Some(short_addr) = short_opt {
                    self.neighbors.remove(short_addr);
                    child_state_changed |= self.sleepy_neighbors.remove(&short_addr);
                    child_state_changed |= self.end_device_timeouts.remove(&short_addr).is_some();
                    self.neighbor_link_costs.remove(&short_addr);
                }
                if child_state_changed {
                    self.addr_table_dirty = true;
                }
            }
        }
        self.enqueue_link_status()
    }

    /// Return the negotiated Zigbee PRO Table 3-54 End Device Timeout index (`0..=14`) for `short_addr`.
    pub fn end_device_timeout(&self, short_addr: u16) -> Option<u8> {
        self.end_device_timeouts.get(&short_addr).copied()
    }

    /// Return the negotiated End Device Timeout duration in seconds for `short_addr`.
    pub fn end_device_timeout_secs(&self, short_addr: u16) -> Option<u64> {
        self.end_device_timeout(short_addr)
            .and_then(end_device_timeout_secs)
    }

    /// Record whether direct neighbor `short_addr` keeps its receiver on when idle.
    /// Returns `true` iff `sleepy_neighbors` membership actually changed.
    pub fn set_neighbor_rx_on_when_idle(&mut self, short_addr: u16, rx_on_when_idle: bool) -> bool {
        if rx_on_when_idle {
            self.sleepy_neighbors.remove(&short_addr)
        } else {
            self.sleepy_neighbors.insert(short_addr)
        }
    }

    /// Return `true` iff `short_addr` is a direct `EndDevice` neighbor with
    /// `rx_on_when_idle == false` (no multi-hop source route), eligible for automatic indirect TX
    /// buffering.
    pub fn is_sleepy_direct_neighbor(&self, short_addr: u16) -> bool {
        self.neighbors
            .get(short_addr)
            .is_some_and(|n| n.device_type == DeviceType::EndDevice)
            && self.sleepy_neighbors.contains(&short_addr)
            && self.source_routes.get_relays(short_addr).is_none()
    }

    /// Export a versioned [`CoordinatorSnapshot`] of all persistent coordinator state and device
    /// table entries (sorted by IEEE address) for NV storage.
    pub fn export_snapshot(&self) -> CoordinatorSnapshot {
        let devices = self
            .devices
            .iter()
            .map(|(&ieee_addr, rec)| {
                let short_opt = rec.short_opt();
                DeviceSnapshotEntry {
                    ieee_addr,
                    short_addr: rec.short_addr,
                    incoming_nwk_fc: if rec.has_nwk_fc() {
                        rec.incoming_nwk_fc
                    } else {
                        0
                    },
                    incoming_aps_fc: if rec.has_aps_fc() {
                        rec.incoming_aps_fc
                    } else {
                        0
                    },
                    link_key: rec.link_key,
                    has_nwk_fc: rec.has_nwk_fc(),
                    has_aps_fc: rec.has_aps_fc(),
                    is_end_device: self.end_device_children.contains(&ieee_addr),
                    rx_on_when_idle: short_opt.is_none_or(|s| !self.sleepy_neighbors.contains(&s)),
                    end_device_timeout_idx: short_opt
                        .and_then(|s| self.end_device_timeouts.get(&s).copied()),
                }
            })
            .collect();

        CoordinatorSnapshot {
            pan_id: self.config.pan_id,
            extended_pan_id: self.config.extended_pan_id,
            ext_addr: self.config.ext_addr,
            channel: self.config.channel,
            nwk_update_id: self.config.nwk_update_id,
            network_key: self.config.network_key,
            network_key_seq_num: self.config.network_key_seq_num,
            outgoing_nwk_fc: self.nwk_frame_counter,
            tc_link_key: ZIGBEE_ALLIANCE_09_KEY,
            outgoing_aps_fc: self.aps_frame_counter,
            devices,
            gp_keys: Vec::new(),
            gp_replay: Vec::new(),
        }
    }

    /// Restore coordinator network configuration, AES-128 NWK cipher, device mappings, link keys,
    /// and security frame counters from a [`CoordinatorSnapshot`].
    ///
    /// Applies a [`SNAPSHOT_FC_SAFETY_JUMP`] (`+1024`) offset to restored outgoing NWK/APS frame
    /// counters to prevent AES-CCM* nonce reuse after a crash, and never regresses any counter.
    pub fn restore_snapshot(&mut self, snap: &CoordinatorSnapshot) {
        self.config.pan_id = snap.pan_id;
        self.config.extended_pan_id = snap.extended_pan_id;
        self.config.ext_addr = snap.ext_addr;
        self.config.channel = snap.channel;
        self.config.nwk_update_id = snap.nwk_update_id;
        self.config.network_key = snap.network_key;
        self.config.network_key_seq_num = snap.network_key_seq_num;
        self.nwk_cipher = Aes128::new(&self.config.network_key);

        let safe_nwk_fc = snap.outgoing_nwk_fc.saturating_add(SNAPSHOT_FC_SAFETY_JUMP);
        let safe_aps_fc = snap.outgoing_aps_fc.saturating_add(SNAPSHOT_FC_SAFETY_JUMP);
        self.nwk_frame_counter = self.nwk_frame_counter.max(safe_nwk_fc);
        self.aps_frame_counter = self.aps_frame_counter.max(safe_aps_fc);
        for dev in &snap.devices {
            let has_valid_short =
                dev.short_addr != COORDINATOR_SHORT_ADDR && dev.short_addr < 0xFFF8;
            if has_valid_short {
                self.bind_short_to_ieee_inner(dev.short_addr, dev.ieee_addr, true);
            }
            let dev_has_nwk_fc = dev.has_nwk_fc || dev.incoming_nwk_fc > 0;
            let dev_has_aps_fc = dev.has_aps_fc || dev.incoming_aps_fc > 0;
            if dev_has_nwk_fc
                || dev_has_aps_fc
                || dev.link_key.is_some()
                || has_valid_short
                || dev.is_end_device
            {
                let rec = self.ensure_trusted_device_entry_mut(dev.ieee_addr);
                if dev_has_nwk_fc
                    && (!rec.has_nwk_fc() || dev.incoming_nwk_fc > rec.incoming_nwk_fc)
                {
                    rec.incoming_nwk_fc = dev.incoming_nwk_fc;
                    rec.flags |= DEV_FLAG_HAS_NWK_FC;
                }
                if dev_has_nwk_fc || has_valid_short {
                    rec.flags |= DEV_FLAG_SENT_EXT_NONCE;
                }
                if dev_has_aps_fc
                    && (!rec.has_aps_fc() || dev.incoming_aps_fc > rec.incoming_aps_fc)
                {
                    rec.incoming_aps_fc = dev.incoming_aps_fc;
                    rec.flags |= DEV_FLAG_HAS_APS_FC;
                }
                if let Some(key) = dev.link_key {
                    if let Some(ref mut old) = rec.link_key {
                        old.zeroize();
                    }
                    rec.link_key = Some(key);
                    self.invalidate_tclk_cipher_cache(dev.ieee_addr);
                }
            }
            if dev.is_end_device {
                self.add_end_device_child(dev.ieee_addr);
                if has_valid_short {
                    self.set_neighbor_rx_on_when_idle(dev.short_addr, dev.rx_on_when_idle);
                    if self
                        .neighbors
                        .get(dev.short_addr)
                        .is_none_or(|n| n.device_type != DeviceType::EndDevice)
                    {
                        self.upsert_neighbor(NeighborEntry {
                            short_addr: dev.short_addr,
                            ext_addr: Some(dev.ieee_addr),
                            device_type: DeviceType::EndDevice,
                            incoming_cost: 1,
                            outgoing_cost: 1,
                            age: 0,
                            lqi: 255,
                            last_seen_us: self.last_tick_us,
                        });
                    }
                    self.restored_children_need_rebase = true;
                    if let Some(idx) = dev.end_device_timeout_idx {
                        self.end_device_timeouts.insert(dev.short_addr, idx);
                    }
                }
            }
        }
    }

    #[inline]
    fn invalidate_tclk_cipher_cache(&mut self, device_ieee: u64) {
        if !self.tclk_cipher_cache.is_empty() {
            self.tclk_cipher_cache
                .retain(|(ieee, _)| *ieee != device_ieee);
        }
    }

    fn device_custom_link_key_ref(&self, device_ieee: u64) -> Option<&[u8; 16]> {
        self.devices
            .get(&device_ieee)
            .and_then(|d| d.link_key.as_ref())
            .or_else(|| self.install_code_keys.get(&device_ieee))
    }

    fn device_link_key_ref(&self, device_ieee: u64) -> &[u8; 16] {
        self.device_custom_link_key_ref(device_ieee)
            .unwrap_or(&ZIGBEE_ALLIANCE_09_KEY)
    }

    fn upsert_neighbor(&mut self, entry: NeighborEntry) {
        if let Some(evicted) = self.neighbors.upsert(entry) {
            self.neighbor_link_costs.remove(&evicted);
        }
    }

    /// Decrypt an APS command/data payload using a device's custom link key if provisioned
    /// (with 4-slot expanded AES-128 cipher cache for `DataKey` and constant-time key verification),
    /// or the pre-expanded well-known `ZigBeeAlliance09` cipher otherwise.
    ///
    /// Callers must have already parsed and validated `NwkAuxSecHeader` (`key_type == DataKey`).
    fn decrypt_aps_with_device_key(
        &mut self,
        full_aps_frame: &[u8],
        aps_hdr_len: usize,
        device_ieee: u64,
        out_plaintext: &mut [u8],
    ) -> Result<(u32, usize), ApsZclError> {
        if aps_hdr_len > full_aps_frame.len() {
            return Err(ApsZclError::TooShort);
        }
        if let Some(custom_key) = self.device_custom_link_key_ref(device_ieee).copied() {
            let custom_key = Zeroizing::new(custom_key);
            let idx = if let Some(pos) = self
                .tclk_cipher_cache
                .iter()
                .position(|(ieee, _)| *ieee == device_ieee)
            {
                if !self.tclk_cipher_cache[pos].1.matches_key(&custom_key) {
                    self.tclk_cipher_cache[pos].1 = Aes128::new(&custom_key);
                }
                pos
            } else {
                if self.tclk_cipher_cache.len() >= TCLK_CIPHER_CACHE_CAP {
                    self.tclk_cipher_cache.remove(0);
                }
                self.tclk_cipher_cache
                    .push((device_ieee, Aes128::new(&custom_key)));
                self.tclk_cipher_cache.len() - 1
            };
            decrypt_aps_command_payload_with_cipher_into(
                full_aps_frame,
                aps_hdr_len,
                &self.tclk_cipher_cache[idx].1,
                Some(device_ieee),
                out_plaintext,
            )
        } else {
            decrypt_aps_command_payload_with_cipher_into(
                full_aps_frame,
                aps_hdr_len,
                &self.well_known_data_cipher,
                Some(device_ieee),
                out_plaintext,
            )
        }
    }

    /// Return the active Trust Center Link Key for `device_ieee` (verified TCLK,
    /// registered install-code key, or fallback [`ZIGBEE_ALLIANCE_09_KEY`]).
    ///
    /// Unverified keys staged in `pending_tclk_keys` are intentionally excluded until
    /// `Verify-Key` succeeds.
    pub fn device_link_key(&self, device_ieee: u64) -> [u8; 16] {
        *self.device_link_key_ref(device_ieee)
    }

    #[inline(never)]
    fn wrap_transport_key_via_router_spinel(
        &mut self,
        router_short: u16,
        dst_ieee: u64,
        inner_aps_bytes: &[u8],
    ) -> Result<Vec<u8>, HostError> {
        let tunnel_payload = build_aps_tunnel_data(dst_ieee, inner_aps_bytes);
        let outer_aps_cnt = self.shaper.alloc_aps_counter();
        let mut outer_aps = ApsHeader::command(outer_aps_cnt, false, true).encode();
        outer_aps.extend_from_slice(&tunnel_payload);
        self.build_encrypted_nwk_data_spinel(router_short, true, &outer_aps)
    }

    /// Build a Spinel `IID 1` `StreamRaw` frame carrying an NWK-encrypted APS `Tunnel-Data`
    /// (`0x0E`) command addressed to `router_short`, wrapping the APS-encrypted `Transport-Key`
    /// (Standard Network Key) for `dst_ieee` during a router-mediated join or rejoin.
    pub fn build_transport_key_via_router_spinel(
        &mut self,
        router_short: u16,
        dst_ieee: u64,
        aps_frame_counter: u32,
        tc_link_key: &[u8; 16],
    ) -> Result<Vec<u8>, HostError> {
        let cmd = TransportKeyCommand {
            network_key: self.config.network_key,
            key_seq_num: self.config.network_key_seq_num,
            dst_ieee,
            src_ieee: self.config.ext_addr,
        };
        let inner_aps_cnt = self.shaper.alloc_aps_counter();
        let inner_aps_bytes =
            build_transport_key_aps(&cmd, inner_aps_cnt, aps_frame_counter, tc_link_key)?;
        self.wrap_transport_key_via_router_spinel(router_short, dst_ieee, &inner_aps_bytes)
    }

    /// Handle a Zigbee 3.0 TCLK `Request-Key` (`0x08`) using an explicit caller-supplied
    /// unique CSPRNG `new_tclk`.
    ///
    /// Stages `new_tclk` in `pending_tclk_keys` without overwriting `device_link_keys[device_ieee]`
    /// until `Verify-Key` (`0x0F`) succeeds, and returns the NWK+APS-encrypted `Transport-Key`
    /// (`0x04` TCLK) Spinel frame.
    #[inline(never)]
    pub fn handle_tclk_request_key_with_new_key(
        &mut self,
        src_short: u16,
        device_ieee: u64,
        mut new_tclk: [u8; 16],
    ) -> Result<Vec<u8>, HostError> {
        let res = (|| {
            let cmd = TransportLinkKeyCommand {
                link_key: new_tclk,
                dst_ieee: device_ieee,
                src_ieee: self.config.ext_addr,
            };
            let aps_cnt = self.shaper.alloc_aps_counter();
            let aps_fc = self.alloc_aps_frame_counter()?;
            let aps_bytes = if let Some(custom_key) = self.device_custom_link_key_ref(device_ieee) {
                build_transport_link_key_aps(&cmd, aps_cnt, aps_fc, custom_key)?
            } else {
                build_transport_link_key_aps_with_cipher(
                    &cmd,
                    aps_cnt,
                    aps_fc,
                    &self.well_known_klk_cipher,
                )?
            };
            self.stage_pending_tclk(device_ieee, new_tclk);
            self.build_encrypted_nwk_data_spinel(src_short, true, &aps_bytes)
        })();
        new_tclk.zeroize();
        res
    }

    /// Handle a Zigbee 3.0 TCLK `Verify-Key` (`0x0F`) by checking `HMAC-AES-MMO(TCLK, 0x03)`
    /// against the staged pending TCLK (or existing active link key) and returning
    /// `(verified, confirm_key_spinel_frame)`.
    ///
    /// A staged key in `pending_tclk_keys` is promoted to `device_link_keys` ONLY when
    /// verification succeeds.
    #[inline(never)]
    pub fn handle_tclk_verify_key(
        &mut self,
        src_short: u16,
        cmd: &VerifyKeyCommand,
    ) -> Result<(bool, Vec<u8>), HostError> {
        let (mut verified, promote_pending) = if cmd.key_type == REQUEST_KEY_TYPE_TC_LINK_KEY {
            let (candidate, is_pending) =
                if let Some((_, pending)) = self.pending_tclk_keys.get(&cmd.src_ieee) {
                    (Some(pending), true)
                } else {
                    (self.device_custom_link_key_ref(cmd.src_ieee), false)
                };
            if let Some(tclk) = candidate {
                let expected = Zeroizing::new(derive_key_verify_hash(tclk));
                let ok = bool::from(expected.ct_eq(&cmd.initiator_hash));
                (ok, ok && is_pending)
            } else {
                (false, false)
            }
        } else {
            (false, false)
        };

        if promote_pending {
            if let Some(promoted) =
                self.pending_tclk_keys
                    .get_mut(&cmd.src_ieee)
                    .map(|(_, slot)| {
                        let copy = Zeroizing::new(*slot);
                        slot.zeroize();
                        copy
                    })
            {
                self.pending_tclk_keys.remove(&cmd.src_ieee);
                if let Some(rec) = self.ensure_device_entry_mut(cmd.src_ieee) {
                    if let Some(ref mut old_slot) = rec.link_key {
                        old_slot.zeroize();
                    }
                    rec.link_key = Some(*promoted);
                    rec.incoming_aps_fc = 0;
                    rec.flags &= !DEV_FLAG_HAS_APS_FC;
                    self.invalidate_tclk_cipher_cache(cmd.src_ieee);
                } else {
                    verified = false;
                }
            }
        }

        let confirm = ConfirmKeyCommand {
            status: if verified {
                APS_STATUS_SUCCESS
            } else {
                APS_STATUS_SECURITY_FAIL
            },
            key_type: cmd.key_type,
            dst_ieee: cmd.src_ieee,
        };
        let aps_cnt = self.shaper.alloc_aps_counter();
        let frame = if verified {
            if let Some(&tclk) = self.device_custom_link_key_ref(cmd.src_ieee) {
                let tclk = Zeroizing::new(tclk);
                let aps_fc = self.alloc_aps_frame_counter()?;
                let aps_bytes =
                    build_confirm_key_aps(&confirm, aps_cnt, aps_fc, self.config.ext_addr, &tclk)?;
                self.build_encrypted_nwk_data_spinel_with_ieee(
                    src_short,
                    Some(cmd.src_ieee),
                    Some(self.config.ext_addr),
                    true,
                    &aps_bytes,
                )?
            } else {
                let mut aps_buf = [0u8; 16];
                let hdr_len =
                    ApsHeader::command(aps_cnt, false, true).try_encode_into(&mut aps_buf)?;
                let confirm_bytes = confirm.encode();
                aps_buf[hdr_len..hdr_len + confirm_bytes.len()].copy_from_slice(&confirm_bytes);
                self.build_encrypted_nwk_data_spinel_with_ieee(
                    src_short,
                    Some(cmd.src_ieee),
                    Some(self.config.ext_addr),
                    true,
                    &aps_buf[..hdr_len + confirm_bytes.len()],
                )?
            }
        } else {
            let mut aps_buf = [0u8; 16];
            let hdr_len = ApsHeader::command(aps_cnt, false, true).try_encode_into(&mut aps_buf)?;
            let confirm_bytes = confirm.encode();
            aps_buf[hdr_len..hdr_len + confirm_bytes.len()].copy_from_slice(&confirm_bytes);
            self.build_encrypted_nwk_data_spinel_with_ieee(
                src_short,
                Some(cmd.src_ieee),
                Some(self.config.ext_addr),
                true,
                &aps_buf[..hdr_len + confirm_bytes.len()],
            )?
        };
        Ok((verified, frame))
    }

    pub fn config(&self) -> &ZigbeeHostConfig {
        &self.config
    }

    /// Return the next outgoing NWK security frame counter for NV persistence across restarts.
    pub fn nwk_frame_counter(&self) -> u32 {
        self.nwk_frame_counter
    }

    /// Return the next outgoing APS security frame counter for NV persistence across restarts.
    pub fn aps_frame_counter(&self) -> u32 {
        self.aps_frame_counter
    }

    /// Advance the outgoing APS security frame counter to at least `min_fc` without ever
    /// regressing it (e.g., when restoring persisted TCLK frame counters after `ZigbeeHost::new`).
    pub fn raise_aps_frame_counter(&mut self, min_fc: u32) {
        self.aps_frame_counter = self.aps_frame_counter.max(min_fc);
    }

    /// Allocate and advance the outgoing NWK security frame counter so callers (e.g. `zigbee-ncp`)
    /// share the coordinator's single monotonic counter without conflicting sequences.
    pub fn next_nwk_frame_counter(&mut self) -> Result<u32, HostError> {
        Ok(self.alloc_nwk_frame_counter()?)
    }

    /// Allocate and advance the outgoing APS security frame counter so callers (e.g. `zigbee-ncp`)
    /// share the coordinator's single monotonic counter without conflicting sequences.
    pub fn next_aps_frame_counter(&mut self) -> Result<u32, HostError> {
        Ok(self.alloc_aps_frame_counter()?)
    }

    pub fn shaper_stats(&self) -> StormShaperStats {
        self.shaper.stats()
    }

    pub fn neighbors(&self) -> &NeighborTable {
        &self.neighbors
    }

    #[cfg(test)]
    pub(crate) fn neighbors_mut(&mut self) -> &mut NeighborTable {
        &mut self.neighbors
    }

    /// Return the latest `(incoming_cost, outgoing_cost)` reported for `short_addr`
    /// via incoming NWK `Link Status` (`0x08`) frames.
    pub fn neighbor_link_cost(&self, short_addr: u16) -> Option<(u8, u8)> {
        self.neighbor_link_costs.get(&short_addr).copied()
    }

    /// Look up the known IEEE extended address for a device's 16-bit short address.
    pub fn short_to_ieee(&self, short_addr: u16) -> Option<u64> {
        self.short_to_ieee.get(&short_addr).copied()
    }

    /// Look up the known 16-bit short address for a device's IEEE extended address.
    pub fn ieee_to_short(&self, ieee: u64) -> Option<u16> {
        self.devices.get(&ieee).and_then(DeviceRecord::short_opt)
    }

    /// Return and clear whether the short<->IEEE address table changed since the last call.
    pub fn take_addr_table_dirty(&mut self) -> bool {
        core::mem::replace(&mut self.addr_table_dirty, false)
    }

    /// Return and clear whether per-device incoming NWK/APS frame counters crossed a persistence
    /// boundary since the last call (every 64 incoming NWK frames or on any incoming APS FC advance).
    pub fn take_rx_fc_dirty(&mut self) -> bool {
        core::mem::replace(&mut self.rx_fc_dirty, false)
    }

    /// Allocate the next monotonic 8-bit APS counter from the single unified coordinator APS counter
    /// (shared across unicast, broadcast, groupcast, and command frames per Zigbee PRO §2.2.8.4.2).
    pub fn alloc_aps_counter(&mut self) -> u8 {
        self.shaper.alloc_aps_counter()
    }

    /// Return `true` iff `mac_dst` has a known IEEE binding, we have received at least one
    /// NWK-secured frame from it (`DEV_FLAG_HAS_NWK_FC`), AND `0x0000` has already proven that
    /// `mac_dst` knows the coordinator's EUI-64 (`DEV_FLAG_SENT_EXT_NONCE`), so compact NWK
    /// nonces (`extended_nonce = false`) are safe to emit.
    pub fn is_established_next_hop(&self, mac_dst: u16) -> bool {
        self.short_to_ieee
            .get(&mac_dst)
            .and_then(|ieee| self.devices.get(ieee))
            .is_some_and(|rec| rec.has_nwk_fc() && rec.sent_ext_nonce())
    }

    #[inline]
    fn mark_sent_ext_nonce_short(&mut self, short_addr: u16) {
        if let Some(&ieee) = self.short_to_ieee.get(&short_addr) {
            if let Some(rec) = self.devices.get_mut(&ieee) {
                rec.flags |= DEV_FLAG_SENT_EXT_NONCE;
            }
        }
    }

    #[inline]
    fn mark_sent_ext_nonce_ieee(&mut self, device_ieee: u64) {
        if let Some(rec) = self.devices.get_mut(&device_ieee) {
            rec.flags |= DEV_FLAG_SENT_EXT_NONCE;
        }
    }

    fn bind_short_to_ieee(&mut self, short_addr: u16, device_ieee: u64) -> bool {
        self.bind_short_to_ieee_inner(short_addr, device_ieee, false)
    }

    fn bind_short_to_ieee_inner(
        &mut self,
        short_addr: u16,
        device_ieee: u64,
        trusted: bool,
    ) -> bool {
        if self.short_to_ieee.get(&short_addr) == Some(&device_ieee) {
            return true;
        }
        let rec = if trusted {
            self.ensure_trusted_device_entry_mut(device_ieee)
        } else {
            let Some(rec) = self.ensure_device_entry_mut(device_ieee) else {
                return false;
            };
            rec
        };
        let evicted_short = rec.short_opt().filter(|&s| s != short_addr);
        rec.short_addr = short_addr;
        self.addr_table_dirty = true;
        if let Some(old_short) = evicted_short {
            self.short_to_ieee.remove(&old_short);
        }
        if self.rejoin_poll_aliases.remove(&short_addr).is_some()
            && !self.indirect_tx_queue.contains_key(&device_ieee)
        {
            let frame = self.encode_spinel_remove(
                SpinelProp::MacSrcMatchShortEntries,
                &short_addr.to_le_bytes(),
            );
            self.immediate_tx.push_back(frame);
        }
        let displaced_ieee = self.short_to_ieee.insert(short_addr, device_ieee);
        if let Some(old_ieee) = displaced_ieee {
            if old_ieee != device_ieee {
                let mut remove_old_rec = false;
                if let Some(old_rec) = self.devices.get_mut(&old_ieee) {
                    if old_rec.short_addr == short_addr {
                        old_rec.short_addr = SHORT_ADDR_UNKNOWN;
                        remove_old_rec = old_rec.is_empty();
                    }
                }
                if remove_old_rec {
                    self.devices.remove(&old_ieee);
                }
                self.neighbors.remove(short_addr);
                self.source_routes.remove(short_addr);
                self.neighbor_link_costs.remove(&short_addr);
                self.end_device_timeouts.remove(&short_addr);
                self.sleepy_neighbors.remove(&short_addr);
                self.remove_end_device_child(old_ieee);
                self.aps_dup_table.remove_src(short_addr);
                self.shaper.purge_device(short_addr);
                if self.indirect_tx_queue.contains_key(&old_ieee) {
                    let frame = self.encode_spinel_remove(
                        SpinelProp::MacSrcMatchShortEntries,
                        &short_addr.to_le_bytes(),
                    );
                    self.immediate_tx.push_back(frame);
                }
            }
        }
        if let Some(old_short) = evicted_short {
            self.neighbors.remove(old_short);
            self.source_routes.remove(old_short);
            self.neighbor_link_costs.remove(&old_short);
            self.end_device_timeouts.remove(&old_short);
            self.sleepy_neighbors.remove(&old_short);
            self.aps_dup_table.remove_src(old_short);
            self.shaper.purge_device(old_short);
            if self.indirect_tx_queue.remove(&device_ieee).is_some() {
                if self.indirect_tx_queue.is_empty() {
                    self.next_indirect_tx_expiry_us = u64::MAX;
                }
                let rm_short = self.encode_spinel_remove(
                    SpinelProp::MacSrcMatchShortEntries,
                    &old_short.to_le_bytes(),
                );
                let rm_ext = self.encode_spinel_remove(
                    SpinelProp::MacSrcMatchExtEntries,
                    &device_ieee.to_be_bytes(),
                );
                self.immediate_tx.push_back(rm_short);
                self.immediate_tx.push_back(rm_ext);
                for frame in self.remove_rejoin_poll_aliases_for_ieee(device_ieee) {
                    self.immediate_tx.push_back(frame);
                }
            }
        }
        true
    }

    pub fn source_routes(&self) -> &SourceRouteCache {
        &self.source_routes
    }

    /// Upsert a caller-provided source route for `dst_short` into the source route cache.
    pub fn seed_source_route(&mut self, dst_short: u16, relays: &[u16], now_us: u64) {
        if dst_short != COORDINATOR_SHORT_ADDR && dst_short < 0xFFF8 {
            self.source_routes.insert_slice(dst_short, relays, now_us);
        }
    }

    /// Return `true` if `short_addr` belongs to at least one registered Zigbee group.
    pub fn is_in_registered_group(&self, short_addr: u16) -> bool {
        self.shaper.is_in_registered_group(short_addr)
    }

    pub fn in_flight_count(&self) -> usize {
        self.shaper.in_flight_count()
    }

    /// Emit Spinel `IID 1` (`Iid::Zigbee`) configuration frames for initializing the RCP:
    /// `PhyChan`, `Mac154PanId`, `Mac154Saddr`, `Mac154Laddr`, `MaxChildren`, and
    /// `MacSrcMatchEnabled` (`[1]`).
    pub fn init_spinel_frames(&mut self) -> Vec<Vec<u8>> {
        let pan = self.config.pan_id.to_le_bytes();
        let saddr = COORDINATOR_SHORT_ADDR.to_le_bytes();
        let laddr = self.config.ext_addr.to_be_bytes();
        let chan = [self.config.channel];
        let max_children = [self.config.max_end_device_children];
        let src_match_enabled = [1u8];

        vec![
            self.encode_spinel_set(SpinelProp::PhyChan, &chan),
            self.encode_spinel_set(SpinelProp::Mac154PanId, &pan),
            self.encode_spinel_set(SpinelProp::Mac154Saddr, &saddr),
            self.encode_spinel_set(SpinelProp::Mac154Laddr, &laddr),
            self.encode_spinel_set(SpinelProp::MaxChildren, &max_children),
            self.encode_spinel_set(SpinelProp::MacSrcMatchEnabled, &src_match_enabled),
        ]
    }

    /// Register a Zigbee Group and its member short addresses for automatic burst coalescing.
    pub fn register_group(&mut self, group_id: u16, members: impl IntoIterator<Item = u16>) {
        self.shaper.register_group(group_id, members);
    }

    /// Record a light's known On/Off state for redundant command deduplication.
    pub fn update_light_state(&mut self, short_addr: u16, on: bool) {
        self.shaper.update_light_state(short_addr, on);
    }

    /// Record a light's known On/Off state with an explicit timestamp for TTL-bounded dedup.
    pub fn update_light_state_at(&mut self, short_addr: u16, on: bool, now_us: u64) {
        self.shaper.update_light_state_at(short_addr, on, now_us);
    }

    /// Evict a light's cached On/Off state so the next command is never deduplicated.
    pub fn invalidate_light_state(&mut self, short_addr: u16) {
        self.shaper.invalidate_light_state(short_addr);
    }

    /// Configure the deduplication state cache TTL in microseconds (`0` disables dedup).
    pub fn set_state_ttl_us(&mut self, ttl_us: u64) {
        self.shaper.set_state_ttl_us(ttl_us);
    }

    /// Enable or disable the optional post-Groupcast staggered unicast verification sweep.
    pub fn set_verification_sweep(&mut self, enabled: bool, delay_us: u64, stagger_us: u64) {
        self.shaper
            .set_verification_sweep(enabled, delay_us, stagger_us);
    }

    /// Return the number of unconfirmed post-Groupcast verification probes tracked by the shaper.
    pub fn pending_verifications(&self) -> usize {
        self.shaper.pending_verifications()
    }

    /// Report an observed On/Off state for `short_addr`, resolving any pending Groupcast
    /// verification (or enqueuing a corrective unicast retry on mismatch).
    pub fn confirm_light_state(&mut self, short_addr: u16, actual_on: bool, now_us: u64) {
        self.shaper
            .confirm_light_state(short_addr, actual_on, now_us);
    }

    /// High-level API: command a light's `OnOff` state through the storm shaper & coalescer.
    pub fn command_light_on_off(&mut self, short_addr: u16, on: bool, now_us: u64) -> bool {
        self.shaper.enqueue_light_on_off(short_addr, on, now_us)
    }

    /// High-level API: command a light's Level (`0x0008`) or Color (`0x0300`) cluster through
    /// the StormShaper full-group coalescer.
    pub fn command_light_zcl(
        &mut self,
        short_addr: u16,
        src_ep: u8,
        cmd: CoalescedZclCmd,
        now_us: u64,
    ) -> bool {
        self.shaper
            .enqueue_light_zcl(short_addr, src_ep, cmd, now_us)
    }

    /// Enqueue an arbitrary APS unicast frame through the paced unicast queue (with ZDO
    /// dedup exemption and backpressure returning `false` when full).
    pub fn enqueue_unicast(
        &mut self,
        dst_addr: u16,
        dst_ep: u8,
        src_ep: u8,
        cluster_id: u16,
        profile_id: u16,
        payload: Vec<u8>,
    ) -> bool {
        self.shaper
            .enqueue_unicast(dst_addr, dst_ep, src_ep, cluster_id, profile_id, payload)
    }

    /// Enqueue an arbitrary ZCL unicast command through the paced unicast queue.
    pub fn command_unicast_zcl(
        &mut self,
        dst_addr: u16,
        dst_ep: u8,
        cluster_id: u16,
        zcl_payload: Vec<u8>,
    ) {
        let _ = self.enqueue_unicast(dst_addr, dst_ep, 1, cluster_id, PROFILE_HA, zcl_payload);
    }

    /// Enqueue an APS data broadcast frame through the StormShaper broadcast token bucket.
    pub fn enqueue_aps_broadcast(
        &mut self,
        dst_addr: u16,
        radius: u8,
        aps_payload: Vec<u8>,
    ) -> bool {
        self.shaper.enqueue_broadcast(BroadcastTx {
            dst_addr,
            is_nwk_command: false,
            radius,
            payload: aps_payload,
        })
    }

    /// Open or close Zigbee Permit-Join AND enqueue a rate-limited NWK broadcast (`0xFFFC`)
    /// carrying ZDO `Mgmt_Permit_Joining_req` (`0x0036`) through the StormShaper.
    ///
    /// Per Zigbee 3.0 / BDB `13-0402` §8.3, `duration_secs` is clamped to `254` (`0xFE`).
    pub fn enqueue_permit_join_broadcast(&mut self, duration_secs: u8, now_us: u64) -> bool {
        let clamped = duration_secs.min(254);
        self.permit_join(clamped, now_us);
        let tsn = self.shaper.alloc_zcl_tsn();
        let aps_cnt = self.shaper.alloc_aps_counter();
        let mut zdo_aps = ApsHeader::zdo(
            ApsDeliveryMode::Broadcast,
            ZDO_CLUSTER_MGMT_PERMIT_JOINING_REQ,
            aps_cnt,
            false,
        )
        .encode();
        zdo_aps.extend_from_slice(&build_zdo_mgmt_permit_joining_req(tsn, clamped, true));
        self.enqueue_aps_broadcast(NWK_BROADCAST_ROUTERS, 30, zdo_aps)
    }

    /// Enqueue a Zigbee PRO Many-to-One Route Request (`MTORR`) through the broadcast rate limiter.
    pub fn enqueue_mtorr(&mut self, with_route_record_table: bool) -> bool {
        let req_id = self.route_req_id;
        self.route_req_id = self.route_req_id.wrapping_add(1);
        let payload = build_mtorr_cmd(req_id, with_route_record_table);
        self.shaper.enqueue_broadcast(BroadcastTx {
            dst_addr: NWK_BROADCAST_ROUTERS,
            is_nwk_command: true,
            radius: 30,
            payload,
        })
    }

    /// Enqueue a Many-to-One Route Request (`MTORR`) for route failover/recovery,
    /// rate-limited by `ROUTE_FAILOVER_MTORR_COOLDOWN_US`.
    fn maybe_enqueue_failover_mtorr(&mut self, now_us: u64) {
        let cooldown_elapsed = self
            .last_failover_mtorr_us
            .is_none_or(|last| now_us.saturating_sub(last) >= ROUTE_FAILOVER_MTORR_COOLDOWN_US);
        if cooldown_elapsed && self.enqueue_mtorr(true) {
            self.last_failover_mtorr_us = Some(now_us);
        }
    }

    /// Enqueue a Zigbee PRO `Link Status` (`0x08`) broadcast built from the Top-20 FFD router table
    /// sorted ascending by short address (Zigbee PRO §3.4.8).
    pub fn enqueue_link_status(&mut self) -> bool {
        let mut entries = [LinkStatusEntry {
            neighbor_addr: 0,
            incoming_cost: 0,
            outgoing_cost: 0,
        }; LINK_STATUS_MAX_ENTRIES];
        let count = self.neighbors.fill_link_status_entries(&mut entries);
        let payload = build_link_status_cmd(&entries[..count], true, true);
        // Zigbee PRO spec 3.4.8: Link Status (0x08) MUST be transmitted with NWK radius = 1 (single-hop).
        self.shaper.enqueue_broadcast(BroadcastTx {
            dst_addr: NWK_BROADCAST_ROUTERS,
            is_nwk_command: true,
            radius: 1,
            payload,
        })
    }

    #[inline(never)]
    fn wrap_transport_key_spinel(
        &mut self,
        dst_short: u16,
        dst_ieee: u64,
        aps_bytes: &[u8],
    ) -> Result<Vec<u8>, HostError> {
        // Initial Transport-Key is sent with NWK security disabled (APS layer is encrypted with TC link key).
        let mut nwk_fcf = NwkFrameControl::data_secured();
        nwk_fcf.security = false;
        nwk_fcf.dst_ieee = true;
        nwk_fcf.src_ieee = true;
        let nwk_hdr = NwkHeader {
            frame_ctrl: nwk_fcf,
            dst_addr: dst_short,
            src_addr: COORDINATOR_SHORT_ADDR,
            radius: 1,
            seq_num: self.alloc_nwk_seq(),
            dst_ieee: Some(dst_ieee),
            src_ieee: Some(self.config.ext_addr),
            multicast_ctrl: None,
            source_route: None,
        };
        let mut nwk_buf = [0u8; MAX_PSDU_LEN];
        let hdr_len = nwk_hdr.encoded_len();
        let total_nwk = hdr_len + aps_bytes.len();
        if total_nwk > MAX_PSDU_LEN {
            return Err(HostError::Frame(FrameError::BufferTooSmall));
        }
        nwk_hdr.try_encode_into(&mut nwk_buf[..hdr_len])?;
        nwk_buf[hdr_len..total_nwk].copy_from_slice(aps_bytes);

        let frame = self.wrap_mac_data_spinel(dst_short, true, &nwk_buf[..total_nwk])?;
        self.mark_sent_ext_nonce_ieee(dst_ieee);
        self.mark_sent_ext_nonce_short(dst_short);
        Ok(frame)
    }

    /// Build a full Spinel `IID 1` `StreamRaw` frame carrying an APS-encrypted `Transport-Key`
    /// command (encrypted under the Trust Center Link Key, e.g., `ZIGBEE_ALLIANCE_09_KEY`).
    pub fn build_transport_key_spinel(
        &mut self,
        dst_short: u16,
        dst_ieee: u64,
        aps_frame_counter: u32,
        tc_link_key: &[u8; 16],
    ) -> Result<Vec<u8>, HostError> {
        let cmd = TransportKeyCommand {
            network_key: self.config.network_key,
            key_seq_num: self.config.network_key_seq_num,
            dst_ieee,
            src_ieee: self.config.ext_addr,
        };
        let aps_cnt = self.shaper.alloc_aps_counter();
        let aps_bytes = build_transport_key_aps(&cmd, aps_cnt, aps_frame_counter, tc_link_key)?;
        self.wrap_transport_key_spinel(dst_short, dst_ieee, &aps_bytes)
    }

    /// Advance the host state machine to `now_us` and emit all ready Spinel `IID 1` frames
    /// to `emit`, using a stack `[u8; 3 + MAX_PSDU_LEN]` buffer to avoid per-frame heap
    /// allocations on scheduled TX paths.
    pub fn tick_with(&mut self, now_us: u64, mut emit: impl FnMut(&[u8])) {
        self.last_tick_us = self.last_tick_us.max(now_us);
        self.rebase_restored_children(now_us);
        if self.periodic_link_status_enabled {
            self.tick_link_status(now_us);
        }
        let mut scheduled = core::mem::take(&mut self.scheduled_scratch);
        scheduled.clear();
        self.shaper.tick_host_into(now_us, &mut scheduled);
        let expired_src_match =
            if !self.indirect_tx_queue.is_empty() && now_us >= self.next_indirect_tx_expiry_us {
                self.expire_indirect_tx(now_us)
            } else {
                Vec::new()
            };

        while let Some(imm) = self.immediate_tx.pop_front() {
            emit(&imm);
        }
        for frame in expired_src_match {
            emit(&frame);
        }

        let mut spinel_buf = [0u8; 3 + MAX_PSDU_LEN];
        for item in scheduled.drain(..) {
            match item {
                HostScheduledTx::GroupcastOnOff { group_id, on } => {
                    if let Ok(len) =
                        self.build_groupcast_on_off_spinel_into(group_id, on, &mut spinel_buf)
                    {
                        emit(&spinel_buf[..len]);
                    }
                }
                HostScheduledTx::GroupcastZcl {
                    group_id,
                    src_ep,
                    cmd,
                } => {
                    if let Ok(len) = self.build_groupcast_zcl_spinel_into(
                        group_id,
                        src_ep,
                        &cmd,
                        &mut spinel_buf,
                    ) {
                        emit(&spinel_buf[..len]);
                    }
                }
                HostScheduledTx::RouteFailover(dst_addr) => {
                    let has_backup = self.source_routes.failover(dst_addr);
                    if !has_backup && !self.is_sleepy_direct_neighbor(dst_addr) {
                        self.maybe_enqueue_failover_mtorr(now_us);
                    }
                }
                HostScheduledTx::InFlightUnicast {
                    dst_addr,
                    aps_counter,
                } => {
                    let sleepy_ieee = if self.is_sleepy_direct_neighbor(dst_addr) {
                        self.short_to_ieee.get(&dst_addr).copied()
                    } else {
                        None
                    };
                    if let Some(dst_ieee) = sleepy_ieee {
                        if self.has_unexpired_indirect_aps_counter(dst_ieee, aps_counter, now_us) {
                            self.shaper
                                .defer_in_flight_retry(dst_addr, aps_counter, now_us);
                            continue;
                        }
                    }
                    if let Ok(len) = self.build_in_flight_unicast_spinel_into(
                        dst_addr,
                        aps_counter,
                        &mut spinel_buf,
                    ) {
                        // Automatic indirect routing ONLY for direct neighbors with !rx_on_when_idle.
                        if let Some(dst_ieee) = sleepy_ieee {
                            if len > 3 {
                                let was_empty = self.indirect_tx_len(dst_ieee) == 0;
                                if self.enqueue_indirect_tx_inner(
                                    dst_ieee,
                                    spinel_buf[3..len].to_vec(),
                                    now_us,
                                    Some(aps_counter),
                                ) && was_empty
                                {
                                    for frame in self.build_src_match_insert_frames(dst_ieee) {
                                        emit(&frame);
                                    }
                                }
                                continue;
                            }
                        }
                        emit(&spinel_buf[..len]);
                    }
                }
                HostScheduledTx::Broadcast(bcast) => {
                    if let Ok(len) = self.build_broadcast_spinel_into(&bcast, &mut spinel_buf) {
                        emit(&spinel_buf[..len]);
                    }
                }
            }
        }
        self.scheduled_scratch = scheduled;
    }

    /// Advance the host state machine to `now_us` and return all Spinel `IID 1` frames
    /// ready to transmit to the RCP / bridge.
    pub fn tick(&mut self, now_us: u64) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        self.tick_with(now_us, |frame| frames.push(frame.to_vec()));
        frames
    }

    /// Ingest an incoming Spinel `IID 1` frame from the RCP / bridge.
    pub fn handle_spinel_rx(
        &mut self,
        raw_spinel: &[u8],
        now_us: u64,
    ) -> Result<HostEvent, HostError> {
        self.last_tick_us = self.last_tick_us.max(now_us);
        let sp = decode_spinel_frame(raw_spinel)?;
        if sp.header.iid != Iid::Zigbee {
            return Err(HostError::WrongIid(sp.header.iid));
        }
        if sp.prop != Some(SpinelProp::StreamRaw) {
            return Ok(HostEvent::SpinelControl {
                cmd: sp.cmd,
                prop: sp.prop,
            });
        }
        self.handle_mac_psdu_rx_inner(sp.payload, None, now_us, false, false)
            .map(|(ev, _)| ev)
    }

    /// Ingest an incoming IEEE 802.15.4 MAC PSDU (with optional radio `rx_lqi`) in a single
    /// NWK/APS decryption pass, returning both the [`HostEvent`] and (for ZCL data frames)
    /// [`RxApsMeta`] so callers like `zigbee-ncp` never need to re-decrypt.
    pub fn handle_mac_psdu_rx_with_meta(
        &mut self,
        psdu: &[u8],
        rx_lqi: Option<u8>,
        now_us: u64,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        self.handle_mac_psdu_rx_inner(psdu, rx_lqi, now_us, true, false)
    }

    /// Zero-alloc ZCL raw RX path for transparent NCP callers: runs zero-allocation OnOff
    /// state scanners (`scan_zcl_report_on_off` / `scan_zcl_read_attr_rsp_on_off`) to keep
    /// `StormShaper` in sync without allocating `Vec<AttributeReport>` /
    /// `Vec<ReadAttributeStatusRecord>`, and returns raw ZCL bytes once in `HostEvent::ZclFrame`
    /// without double-allocating `RxApsMeta::raw_zcl`.
    pub fn handle_mac_psdu_rx_raw(
        &mut self,
        psdu: &[u8],
        rx_lqi: Option<u8>,
        now_us: u64,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        self.handle_mac_psdu_rx_inner(psdu, rx_lqi, now_us, true, true)
    }

    fn handle_mac_psdu_rx_inner(
        &mut self,
        psdu: &[u8],
        rx_lqi: Option<u8>,
        now_us: u64,
        capture_meta: bool,
        raw_zcl_only: bool,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        self.last_tick_us = self.last_tick_us.max(now_us);
        let (incoming_cost, lqi) = match rx_lqi {
            Some(l) => (lqi_to_link_cost(l), l),
            None => (1, 255),
        };
        let mac = parse_frame(psdu)?;
        match mac.prefix.fcf.frame_type {
            FrameType::MacCommand => {
                if mac.payload.first() == Some(&MAC_CMD_BEACON_REQUEST) {
                    // EDGE-CASE: Dual-rate Beacon Request cooldown (50 ms while Permit-Join is open
                    // for fast commissioning vs 100 ms when closed) prevents scan-storm radio
                    // starvation on MultiPAN.
                    let cooldown_us = if self.is_permit_join_open(now_us) {
                        BEACON_COOLDOWN_OPEN_US
                    } else {
                        BEACON_COOLDOWN_CLOSED_US
                    };
                    if let Some(last) = self.last_beacon_tx_us {
                        if now_us.saturating_sub(last) < cooldown_us {
                            return Ok((HostEvent::BeaconRequestThrottled, None));
                        }
                    }
                    self.last_beacon_tx_us = Some(now_us);
                    let beacon = ZigbeeBeaconPayload::for_coordinator(
                        self.config.extended_pan_id,
                        self.config.nwk_update_id,
                        self.config.max_end_device_children,
                        self.current_end_device_children,
                    );
                    let beacon_spinel = self.build_beacon_spinel(&beacon, now_us)?;
                    self.immediate_tx.push_back(beacon_spinel);
                    return Ok((HostEvent::BeaconRequestReplied { beacon }, None));
                }
                if mac.payload.first() == Some(&MAC_CMD_ASSOCIATION_REQUEST)
                    && mac.payload.len() >= 2
                    && mac.prefix.dst_pan_id == Some(self.config.pan_id)
                    && (matches!(mac.prefix.dst_addr, Addr::Short(COORDINATOR_SHORT_ADDR))
                        || mac.prefix.dst_addr == Addr::Extended(self.config.ext_addr))
                {
                    if let Addr::Extended(device_ieee) = mac.prefix.src_addr {
                        if device_ieee == self.config.ext_addr
                            || device_ieee == 0
                            || device_ieee == u64::MAX
                        {
                            return Ok((HostEvent::IgnoredMacFrame(FrameType::MacCommand), None));
                        }
                        let (assigned_short, status) = if !self.is_permit_join_open(now_us)
                            || (self.join_uses_install_code_key
                                && !self.install_code_keys.contains_key(&device_ieee))
                        {
                            (MAC_BROADCAST_ADDR, MAC_ASSOC_STATUS_PAN_ACCESS_DENIED)
                        } else {
                            let capability = mac.payload[1];
                            let is_ffd = (capability & (1 << 1)) != 0;
                            let existing_short = self
                                .ieee_to_short(device_ieee)
                                .filter(|&s| s != COORDINATOR_SHORT_ADDR && s < 0xFFF8);
                            let already_end_device_child =
                                self.end_device_children.contains(&device_ieee);
                            let needs_indirect_slot =
                                !self.indirect_tx_queue.contains_key(&device_ieee)
                                    && self.indirect_tx_queue.len() >= MAX_INDIRECT_TX_DEVICES;
                            let evict_denied_ieee = if needs_indirect_slot {
                                self.indirect_tx_queue
                                    .keys()
                                    .copied()
                                    .find(|&ieee| self.ieee_to_short(ieee).is_none())
                            } else {
                                None
                            };
                            if (!is_ffd
                                && !already_end_device_child
                                && self.end_device_children.len()
                                    >= usize::from(self.config.max_end_device_children))
                                || (needs_indirect_slot && evict_denied_ieee.is_none())
                            {
                                (MAC_BROADCAST_ADDR, MAC_ASSOC_STATUS_PAN_AT_CAPACITY)
                            } else if let Some(short_addr) =
                                existing_short.or_else(|| self.alloc_router_short_addr())
                            {
                                if !self.bind_short_to_ieee(short_addr, device_ieee) {
                                    (MAC_BROADCAST_ADDR, MAC_ASSOC_STATUS_PAN_AT_CAPACITY)
                                } else {
                                    if let Some(evict_ieee) = evict_denied_ieee {
                                        if self.indirect_tx_queue.remove(&evict_ieee).is_some() {
                                            if self.indirect_tx_queue.is_empty() {
                                                self.next_indirect_tx_expiry_us = u64::MAX;
                                            }
                                            for frame in
                                                self.build_src_match_remove_frames(evict_ieee)
                                            {
                                                self.immediate_tx.push_back(frame);
                                            }
                                        }
                                    }
                                    self.source_routes.remove(short_addr);
                                    self.aps_dup_table.remove_src(short_addr);
                                    self.shaper.purge_device(short_addr);
                                    if let Some(rec) = self.devices.get_mut(&device_ieee) {
                                        if let Some(ref mut k) = rec.link_key {
                                            k.zeroize();
                                        }
                                        rec.link_key = None;
                                        rec.incoming_nwk_fc = 0;
                                        rec.incoming_aps_fc = 0;
                                        rec.flags &= !(DEV_FLAG_HAS_NWK_FC | DEV_FLAG_HAS_APS_FC);
                                    }
                                    self.invalidate_tclk_cipher_cache(device_ieee);
                                    self.pending_tclk_keys.remove(&device_ieee);
                                    let rx_on_when_idle = (capability & (1 << 3)) != 0;
                                    let mut child_state_changed = false;
                                    if !is_ffd {
                                        child_state_changed |=
                                            self.add_end_device_child(device_ieee);
                                        child_state_changed |= self.set_neighbor_rx_on_when_idle(
                                            short_addr,
                                            rx_on_when_idle,
                                        );
                                        self.upsert_neighbor(NeighborEntry {
                                            short_addr,
                                            ext_addr: Some(device_ieee),
                                            device_type: DeviceType::EndDevice,
                                            incoming_cost,
                                            outgoing_cost: 1,
                                            age: 0,
                                            lqi,
                                            last_seen_us: now_us,
                                        });
                                    } else {
                                        child_state_changed |=
                                            self.remove_end_device_child(device_ieee);
                                        child_state_changed |=
                                            self.sleepy_neighbors.remove(&short_addr);
                                        child_state_changed |=
                                            self.end_device_timeouts.remove(&short_addr).is_some();
                                    }
                                    if child_state_changed {
                                        self.addr_table_dirty = true;
                                    }
                                    (short_addr, MAC_ASSOC_STATUS_SUCCESS)
                                }
                            } else {
                                (MAC_BROADCAST_ADDR, MAC_ASSOC_STATUS_PAN_AT_CAPACITY)
                            }
                        };
                        let should_enqueue = if status == MAC_ASSOC_STATUS_SUCCESS {
                            true
                        } else {
                            self.indirect_tx_queue.contains_key(&device_ieee)
                                || (self.indirect_tx_queue.len() < MAX_INDIRECT_TX_DEVICES
                                    && self
                                        .indirect_tx_queue
                                        .keys()
                                        .filter(|&&ieee| self.ieee_to_short(ieee).is_none())
                                        .count()
                                        < MAX_DENIED_ASSOC_INDIRECT_DEVICES)
                        };
                        if should_enqueue {
                            let rsp_spinel = self.build_association_response_spinel(
                                device_ieee,
                                assigned_short,
                                status,
                            )?;
                            if status == MAC_ASSOC_STATUS_SUCCESS {
                                self.mark_sent_ext_nonce_ieee(device_ieee);
                                if self.indirect_tx_queue.remove(&device_ieee).is_some()
                                    && self.indirect_tx_queue.is_empty()
                                {
                                    self.next_indirect_tx_expiry_us = u64::MAX;
                                }
                                for frame in self.remove_rejoin_poll_aliases_for_ieee(device_ieee) {
                                    self.immediate_tx.push_back(frame);
                                }
                            }
                            if rsp_spinel.len() > 3 {
                                let was_empty = self.indirect_tx_len(device_ieee) == 0;
                                if self.enqueue_indirect_tx_inner(
                                    device_ieee,
                                    rsp_spinel[3..].to_vec(),
                                    now_us,
                                    None,
                                ) && was_empty
                                {
                                    for frame in self.build_src_match_insert_frames(device_ieee) {
                                        self.immediate_tx.push_back(frame);
                                    }
                                }
                            }
                        }
                        return Ok((
                            HostEvent::AssociationResponded {
                                device_ieee,
                                assigned_short,
                                status,
                            },
                            None,
                        ));
                    }
                }
                let is_coord_data_req = (mac.prefix.dst_pan_id == Some(self.config.pan_id)
                    && (matches!(mac.prefix.dst_addr, Addr::Short(COORDINATOR_SHORT_ADDR))
                        || mac.prefix.dst_addr == Addr::Extended(self.config.ext_addr)))
                    || (matches!(mac.prefix.dst_addr, Addr::None)
                        && mac.prefix.src_pan_id == Some(self.config.pan_id));
                if mac.payload.first() == Some(&MAC_CMD_DATA_REQUEST) && is_coord_data_req {
                    let polling_ieee = match mac.prefix.src_addr {
                        Addr::Extended(ieee) => Some(ieee),
                        Addr::Short(short) => self
                            .short_to_ieee
                            .get(&short)
                            .or_else(|| self.rejoin_poll_aliases.get(&short))
                            .copied(),
                        Addr::None => None,
                    };
                    if let Some(device_ieee) = polling_ieee {
                        if let Some(short_addr) = self.ieee_to_short(device_ieee) {
                            if self
                                .neighbors
                                .get(short_addr)
                                .is_some_and(|n| n.device_type == DeviceType::EndDevice)
                            {
                                self.neighbors.touch_with_lqi(
                                    short_addr,
                                    now_us,
                                    rx_lqi.map(|l| (lqi_to_link_cost(l), l)),
                                );
                            }
                        }
                        let mut queue_emptied = false;
                        let mut more_pending = false;
                        let next_psdu = match self.indirect_tx_queue.get_mut(&device_ieee) {
                            Some(queue) => {
                                let mut popped = None;
                                while let Some(entry) = queue.pop_front() {
                                    if now_us.saturating_sub(entry.enqueued_at_us)
                                        >= MAC_TRANSACTION_PERSISTENCE_TIME_US
                                    {
                                        continue;
                                    }
                                    popped = Some(entry.psdu);
                                    break;
                                }
                                while let Some(front) = queue.front() {
                                    if now_us.saturating_sub(front.enqueued_at_us)
                                        >= MAC_TRANSACTION_PERSISTENCE_TIME_US
                                    {
                                        queue.pop_front();
                                    } else {
                                        break;
                                    }
                                }
                                if queue.is_empty() {
                                    self.indirect_tx_queue.remove(&device_ieee);
                                    if self.indirect_tx_queue.is_empty() {
                                        self.next_indirect_tx_expiry_us = u64::MAX;
                                    }
                                    queue_emptied = true;
                                } else {
                                    more_pending = true;
                                }
                                popped
                            }
                            None => None,
                        };
                        let frame_sent = if let Some(mut psdu) = next_psdu {
                            if psdu.len() >= 5 && matches!(psdu[0] & 0x07, 0x01 | 0x03) {
                                let desired_b0 = if more_pending {
                                    psdu[0] | (1 << 4)
                                } else {
                                    psdu[0] & !(1 << 4)
                                };
                                if desired_b0 != psdu[0] {
                                    let body_len = psdu.len() - 2;
                                    psdu[0] = desired_b0;
                                    let fcs = ieee802154_fcs(&psdu[..body_len]);
                                    psdu[body_len..].copy_from_slice(&fcs.to_le_bytes());
                                }
                            }
                            let spinel = self.encode_spinel_set(SpinelProp::StreamRaw, &psdu);
                            self.immediate_tx.push_back(spinel);
                            true
                        } else {
                            false
                        };
                        if queue_emptied {
                            for frame in self.build_src_match_remove_frames(device_ieee) {
                                self.immediate_tx.push_back(frame);
                            }
                        }
                        return Ok((
                            HostEvent::IndirectPoll {
                                device_ieee,
                                frame_sent,
                            },
                            None,
                        ));
                    }
                }
                Ok((HostEvent::IgnoredMacFrame(FrameType::MacCommand), None))
            }
            FrameType::Data => {
                // Inter-PAN / Touchlink (13-0402 §10) and Zigbee Green Power (14-0563) frames
                // carry unencrypted stub NWK headers and may arrive on broadcast PAN 0xFFFF or
                // the coordinator's own PAN. Handle them before normal NWK echo/decrypt paths.
                if mac.prefix.dst_pan_id == Some(MAC_BROADCAST_ADDR)
                    || mac.prefix.dst_pan_id == Some(self.config.pan_id)
                {
                    if is_interpan_nwk_fcf(mac.payload) {
                        let (aps, aps_len) = ApsHeader::parse(&mac.payload[2..])?;
                        if aps.frame_type != ApsFrameType::InterPan {
                            return Err(HostError::ApsZcl(ApsZclError::InvalidFrameType(
                                aps.frame_type as u8,
                            )));
                        }
                        let src_pan_id = mac
                            .prefix
                            .src_pan_id
                            .or(mac.prefix.dst_pan_id)
                            .unwrap_or(MAC_BROADCAST_ADDR);
                        let (src_ieee, src_short) = match mac.prefix.src_addr {
                            Addr::Extended(e) => (Some(e), None),
                            Addr::Short(s) => (None, Some(s)),
                            Addr::None => (None, None),
                        };
                        let was_broadcast =
                            matches!(mac.prefix.dst_addr, Addr::Short(MAC_BROADCAST_ADDR))
                                || matches!(
                                    aps.delivery_mode,
                                    ApsDeliveryMode::Broadcast | ApsDeliveryMode::Group
                                );
                        return Ok((
                            HostEvent::InterPanFrame {
                                src_pan_id,
                                src_ieee,
                                src_short,
                                cluster_id: aps.cluster_id.unwrap_or(0),
                                profile_id: aps.profile_id.unwrap_or(0),
                                group_id: aps.group_id,
                                was_broadcast,
                                payload: mac.payload[2 + aps_len..].to_vec(),
                            },
                            None,
                        ));
                    }
                    if is_green_power_nwk_fcf(mac.payload) {
                        let mac_src_ieee = match mac.prefix.src_addr {
                            Addr::Extended(e) => Some(e),
                            _ => None,
                        };
                        parse_gp_frame(mac.payload, mac_src_ieee).map_err(|e| match e {
                            GpError::TooShort => HostError::Nwk(NwkError::TooShort),
                            GpError::MissingMacSrcIeee => {
                                HostError::Nwk(NwkError::MissingSourceIeee)
                            }
                            _ => HostError::Nwk(NwkError::InvalidFrameType(
                                mac.payload.first().copied().unwrap_or(0),
                            )),
                        })?;
                        let (src_addr_mode, src_addr) = match mac.prefix.src_addr {
                            Addr::None => (0x00, [0u8; 8]),
                            Addr::Short(s) => {
                                let mut a = [0u8; 8];
                                a[..2].copy_from_slice(&s.to_le_bytes());
                                (0x02, a)
                            }
                            Addr::Extended(e) => (0x03, e.to_le_bytes()),
                        };
                        let (dst_addr_mode, dst_addr) = match mac.prefix.dst_addr {
                            Addr::None => (0x00, [0u8; 8]),
                            Addr::Short(s) => {
                                let mut a = [0u8; 8];
                                a[..2].copy_from_slice(&s.to_le_bytes());
                                (0x02, a)
                            }
                            Addr::Extended(e) => (0x03, e.to_le_bytes()),
                        };
                        let dst_pan_id = mac.prefix.dst_pan_id.unwrap_or(MAC_BROADCAST_ADDR);
                        let src_pan_id = mac.prefix.src_pan_id.unwrap_or(dst_pan_id);
                        return Ok((
                            HostEvent::GreenPowerFrame {
                                seq_num: mac.prefix.seq_num.unwrap_or(0),
                                src_pan_id,
                                src_addr_mode,
                                src_addr,
                                dst_pan_id,
                                dst_addr_mode,
                                dst_addr,
                                gp_mpdu: mac.payload.to_vec(),
                            },
                            None,
                        ));
                    }
                }
                if mac.prefix.dst_pan_id != Some(self.config.pan_id) {
                    return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                }
                if !matches!(
                    mac.prefix.dst_addr,
                    Addr::Short(COORDINATOR_SHORT_ADDR) | Addr::Short(MAC_BROADCAST_ADDR)
                ) && mac.prefix.dst_addr != Addr::Extended(self.config.ext_addr)
                {
                    return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                }
                // Fast pre-decrypt drop of echoed coordinator NWK broadcasts/frames:
                // NWK FCF bit 9 = security enabled, bytes 4..6 = nwk_src_addr.
                if mac.payload.len() >= 8 {
                    let nwk_fcf = u16::from_le_bytes([mac.payload[0], mac.payload[1]]);
                    let nwk_src = u16::from_le_bytes([mac.payload[4], mac.payload[5]]);
                    if (nwk_fcf & (1 << 9)) != 0 && nwk_src == COORDINATOR_SHORT_ADDR {
                        return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                    }
                }
                let fallback_ieee = match mac.prefix.src_addr {
                    Addr::Extended(e) => Some(e),
                    Addr::Short(s) => self.short_to_ieee.get(&s).copied(),
                    Addr::None => None,
                };
                let mut plaintext = [0u8; MAX_PSDU_LEN];
                let (nwk_header, aux_sec, payload_len) = decrypt_nwk_frame_into(
                    mac.payload,
                    &self.nwk_cipher,
                    fallback_ieee,
                    &mut plaintext,
                )?;
                let nwk_payload = &plaintext[..payload_len];
                if !nwk_header.frame_ctrl.security {
                    // EDGE-CASE: COTS Trust Center Rejoin sends unsecured NWK Rejoin Request
                    // (0x06) without NWK-layer security so a device that lost or rotated its
                    // NWK key can recover it via APS-encrypted Transport-Key. Reject every other
                    // unsecured NWK frame immediately with SecurityNotEnabled.
                    if nwk_header.frame_ctrl.frame_type == NwkFrameType::Command
                        && nwk_payload.first() == Some(&NWK_CMD_REJOIN_REQUEST)
                    {
                        let req = parse_rejoin_request_cmd(nwk_payload)?;
                        let src_addr = nwk_header.src_addr;
                        let device_ieee = nwk_header
                            .src_ieee
                            .or(fallback_ieee)
                            .ok_or(HostError::Nwk(NwkError::MissingSourceIeee))?;
                        if device_ieee == self.config.ext_addr
                            || device_ieee == 0
                            || device_ieee == u64::MAX
                        {
                            return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                        }
                        // Per-IEEE 5 s cooldown and global 4/s rate limit on unsecured NWK Rejoin
                        // Requests BEFORE allocating aps_frame_counter or transmitting responses.
                        if let Some(&last_us) = self.unsecured_rejoin_last_us.get(&device_ieee) {
                            if now_us.saturating_sub(last_us)
                                < UNSECURED_REJOIN_PER_IEEE_COOLDOWN_US
                            {
                                return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                            }
                        }
                        if self.unsecured_rejoin_window_count > 0
                            && now_us.saturating_sub(self.unsecured_rejoin_window_start_us)
                                < UNSECURED_REJOIN_GLOBAL_WINDOW_US
                        {
                            if self.unsecured_rejoin_window_count
                                >= UNSECURED_REJOIN_GLOBAL_MAX_PER_SEC
                            {
                                return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                            }
                        } else {
                            self.unsecured_rejoin_window_start_us = now_us;
                            self.unsecured_rejoin_window_count = 0;
                        }
                        if !self.unsecured_rejoin_last_us.contains_key(&device_ieee)
                            && self.unsecured_rejoin_last_us.len() >= UNSECURED_REJOIN_COOLDOWN_CAP
                        {
                            self.unsecured_rejoin_last_us.retain(|_, &mut ts| {
                                now_us.saturating_sub(ts) < UNSECURED_REJOIN_PER_IEEE_COOLDOWN_US
                            });
                            if self.unsecured_rejoin_last_us.len() >= UNSECURED_REJOIN_COOLDOWN_CAP
                            {
                                if let Some(oldest_ieee) = self
                                    .unsecured_rejoin_last_us
                                    .iter()
                                    .min_by_key(|(_, &ts)| ts)
                                    .map(|(&k, _)| k)
                                {
                                    self.unsecured_rejoin_last_us.remove(&oldest_ieee);
                                }
                            }
                        }
                        self.unsecured_rejoin_last_us.insert(device_ieee, now_us);
                        self.unsecured_rejoin_window_count =
                            self.unsecured_rejoin_window_count.saturating_add(1);

                        let is_known = self.device_custom_link_key_ref(device_ieee).is_some();
                        let permit_open = self.is_permit_join_open(now_us);
                        let (assigned_short, status) = if !is_known
                            && (!permit_open || self.join_uses_install_code_key)
                        {
                            // Unknown device (or device without a unique link key) with
                            // Permit-Join closed or install-code-only mode active: deny
                            // without poisoning tables or leaking the Network Key under
                            // public ZigBeeAlliance09.
                            (MAC_BROADCAST_ADDR, MAC_ASSOC_STATUS_PAN_ACCESS_DENIED)
                        } else {
                            let is_ffd = req.is_ffd();
                            let already_end_device_child =
                                self.end_device_children.contains(&device_ieee);
                            if !is_ffd
                                && !already_end_device_child
                                && self.end_device_children.len()
                                    >= usize::from(self.config.max_end_device_children)
                            {
                                (MAC_BROADCAST_ADDR, MAC_ASSOC_STATUS_PAN_AT_CAPACITY)
                            } else {
                                let candidate = self
                                    .ieee_to_short(device_ieee)
                                    .filter(|&s| s != COORDINATOR_SHORT_ADDR && s < 0xFFF8)
                                    .or_else(|| {
                                        (src_addr != COORDINATOR_SHORT_ADDR
                                            && src_addr < 0xFFF8
                                            && self
                                                .short_to_ieee
                                                .get(&src_addr)
                                                .is_none_or(|&i| i == device_ieee))
                                        .then_some(src_addr)
                                    })
                                    .or_else(|| self.alloc_router_short_addr());
                                if let Some(short_addr) = candidate {
                                    // Unauthenticated Rejoin Request: do NOT wipe incoming_frame_counters,
                                    // source_routes, aps_dup_table, or overwrite neighbors!
                                    if !self.bind_short_to_ieee(short_addr, device_ieee) {
                                        (MAC_BROADCAST_ADDR, MAC_ASSOC_STATUS_PAN_AT_CAPACITY)
                                    } else {
                                        if let Some(rec) = self.devices.get_mut(&device_ieee) {
                                            rec.flags &= !DEV_FLAG_SENT_EXT_NONCE;
                                        }
                                        // Do NOT mutate end_device_children or sleepy_neighbors for
                                        // already-known devices; only record child/sleepy state for
                                        // brand-new joins when Permit-Join is open.
                                        if !is_known && permit_open {
                                            let rx_on_when_idle = (req.capability & (1 << 3)) != 0;
                                            let mut child_state_changed = false;
                                            if is_ffd {
                                                child_state_changed |=
                                                    self.remove_end_device_child(device_ieee);
                                                child_state_changed |=
                                                    self.sleepy_neighbors.remove(&short_addr);
                                                child_state_changed |= self
                                                    .end_device_timeouts
                                                    .remove(&short_addr)
                                                    .is_some();
                                            } else {
                                                child_state_changed |=
                                                    self.add_end_device_child(device_ieee);
                                                child_state_changed |= self
                                                    .set_neighbor_rx_on_when_idle(
                                                        short_addr,
                                                        rx_on_when_idle,
                                                    );
                                                self.upsert_neighbor(NeighborEntry {
                                                    short_addr,
                                                    ext_addr: Some(device_ieee),
                                                    device_type: DeviceType::EndDevice,
                                                    incoming_cost,
                                                    outgoing_cost: 1,
                                                    age: 0,
                                                    lqi,
                                                    last_seen_us: now_us,
                                                });
                                            }
                                            if child_state_changed {
                                                self.addr_table_dirty = true;
                                            }
                                        }
                                        (short_addr, MAC_ASSOC_STATUS_SUCCESS)
                                    }
                                } else {
                                    (MAC_BROADCAST_ADDR, MAC_ASSOC_STATUS_PAN_AT_CAPACITY)
                                }
                            }
                        };
                        let rsp_bytes = build_rejoin_response_cmd(&RejoinResponseCmd {
                            network_addr: assigned_short,
                            status,
                        });
                        let nwk_dst = if src_addr != COORDINATOR_SHORT_ADDR && src_addr < 0xFFF8 {
                            src_addr
                        } else {
                            assigned_short
                        };
                        let mac_dst = match mac.prefix.src_addr {
                            Addr::Short(s) => s,
                            _ => nwk_dst,
                        };
                        let sleepy_rejoin =
                            status == MAC_ASSOC_STATUS_SUCCESS && (req.capability & (1 << 3)) == 0;
                        if sleepy_rejoin {
                            if !self.end_device_children.contains(&device_ieee)
                                && !self
                                    .neighbors
                                    .get(assigned_short)
                                    .is_some_and(|n| n.device_type == DeviceType::Router)
                            {
                                self.record_pending_rejoin_sleepy(device_ieee, now_us);
                            }
                        } else if status == MAC_ASSOC_STATUS_SUCCESS {
                            self.pending_rejoin_sleepy.remove(&device_ieee);
                        }
                        if mac_dst != COORDINATOR_SHORT_ADDR && mac_dst < 0xFFF8 {
                            if let Ok(frame) = self.build_unsecured_nwk_rejoin_response_spinel(
                                nwk_dst,
                                mac_dst,
                                device_ieee,
                                &rsp_bytes,
                            ) {
                                if status == MAC_ASSOC_STATUS_SUCCESS {
                                    self.mark_sent_ext_nonce_ieee(device_ieee);
                                    let removed_indirect =
                                        self.indirect_tx_queue.remove(&device_ieee).is_some();
                                    if removed_indirect && self.indirect_tx_queue.is_empty() {
                                        self.next_indirect_tx_expiry_us = u64::MAX;
                                    }
                                    if removed_indirect
                                        && !sleepy_rejoin
                                        && !self.is_sleepy_direct_neighbor(assigned_short)
                                    {
                                        for frame in self.build_src_match_remove_frames(device_ieee)
                                        {
                                            self.immediate_tx.push_back(frame);
                                        }
                                    }
                                    for frame in
                                        self.remove_rejoin_poll_aliases_for_ieee(device_ieee)
                                    {
                                        self.immediate_tx.push_back(frame);
                                    }
                                }
                                if sleepy_rejoin {
                                    self.enqueue_indirect_spinel_for_ieee(
                                        device_ieee,
                                        frame,
                                        now_us,
                                    );
                                    if mac_dst != assigned_short
                                        && self.indirect_tx_len(device_ieee) > 0
                                    {
                                        self.register_rejoin_poll_alias(mac_dst, device_ieee);
                                    }
                                } else {
                                    let reply_dst = if status == MAC_ASSOC_STATUS_SUCCESS {
                                        assigned_short
                                    } else {
                                        mac_dst
                                    };
                                    self.enqueue_reply_spinel(reply_dst, frame, now_us);
                                    if status == MAC_ASSOC_STATUS_SUCCESS
                                        && mac_dst != assigned_short
                                        && self.indirect_tx_len(device_ieee) > 0
                                    {
                                        self.register_rejoin_poll_alias(mac_dst, device_ieee);
                                    }
                                }
                            }
                        }
                        if status == MAC_ASSOC_STATUS_SUCCESS {
                            let aps_fc = self.alloc_aps_frame_counter()?;
                            let cmd = TransportKeyCommand {
                                network_key: self.config.network_key,
                                key_seq_num: self.config.network_key_seq_num,
                                dst_ieee: device_ieee,
                                src_ieee: self.config.ext_addr,
                            };
                            let aps_cnt = self.shaper.alloc_aps_counter();
                            let aps_res = if let Some(custom_key) =
                                self.device_custom_link_key_ref(device_ieee)
                            {
                                build_transport_key_aps(&cmd, aps_cnt, aps_fc, custom_key)
                            } else {
                                build_transport_key_aps_with_cipher(
                                    &cmd,
                                    aps_cnt,
                                    aps_fc,
                                    &self.well_known_ktk_cipher,
                                )
                            };
                            if let Ok(aps_bytes) = aps_res {
                                if let Ok(tk_frame) = self.wrap_transport_key_spinel(
                                    assigned_short,
                                    device_ieee,
                                    &aps_bytes,
                                ) {
                                    if sleepy_rejoin {
                                        self.enqueue_indirect_or_immediate_for_ieee(
                                            device_ieee,
                                            assigned_short,
                                            tk_frame,
                                            now_us,
                                        );
                                    } else {
                                        self.enqueue_reply_spinel(assigned_short, tk_frame, now_us);
                                    }
                                }
                            }
                        }
                        return Ok((
                            HostEvent::RejoinResponded {
                                device_ieee,
                                assigned_short,
                                status,
                            },
                            None,
                        ));
                    }
                    return Err(HostError::Nwk(NwkError::SecurityNotEnabled));
                }
                let aux = aux_sec.ok_or(HostError::Nwk(NwkError::SecurityNotEnabled))?;
                if aux.key_type != ZigbeeKeyType::NetworkKey {
                    return Err(HostError::Nwk(NwkError::InvalidKeyType(aux.key_type as u8)));
                }
                if aux.key_seq_num != Some(self.config.network_key_seq_num) {
                    return Err(HostError::Nwk(NwkError::InvalidKeySeqNum(
                        aux.key_seq_num.unwrap_or(0),
                    )));
                }
                let auth_src_ieee = aux
                    .source_ieee
                    .or(fallback_ieee)
                    .or(nwk_header.src_ieee)
                    .ok_or(HostError::Nwk(NwkError::MissingSourceIeee))?;
                if auth_src_ieee == self.config.ext_addr {
                    return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                }
                let Some(rec) = self.ensure_device_entry_mut(auth_src_ieee) else {
                    return Err(HostError::Nwk(NwkError::ReplayDetected));
                };
                let had_fc = rec.has_nwk_fc();
                let prev_fc = rec.incoming_nwk_fc;
                if had_fc && aux.frame_counter <= prev_fc {
                    // Zigbee PRO §4.3.1.2 & AES-CCM* nonce uniqueness: enforce strict
                    // monotonicity under the same key sequence number (reject u32::MAX -> 0 wrap).
                    return Err(HostError::Nwk(NwkError::ReplayDetected));
                }
                rec.incoming_nwk_fc = aux.frame_counter;
                rec.flags |= DEV_FLAG_HAS_NWK_FC;
                if !had_fc || (aux.frame_counter >> 6) != (prev_fc >> 6) {
                    self.rx_fc_dirty = true;
                }

                let src_addr = nwk_header.src_addr;
                if nwk_header.dst_addr != COORDINATOR_SHORT_ADDR && nwk_header.dst_addr < 0xFFF8 {
                    if nwk_header.radius > 1 {
                        let fwd_target: Option<(u16, Option<SourceRouteSubframe>)> =
                            if self.neighbors.get(nwk_header.dst_addr).is_some() {
                                Some((nwk_header.dst_addr, None))
                            } else if let Some(sr) = nwk_header.source_route.as_ref().filter(|sr| {
                                !sr.relays.is_empty()
                                    && usize::from(sr.relay_index) < sr.relays.len()
                            }) {
                                if sr.relay_index == 0 {
                                    Some((nwk_header.dst_addr, None))
                                } else {
                                    let mut sr = sr.clone();
                                    sr.relay_index -= 1;
                                    let mac_dst = sr.relays[usize::from(sr.relay_index)];
                                    Some((mac_dst, Some(sr)))
                                }
                            } else if let Some(relays) = self
                                .source_routes
                                .get_relays(nwk_header.dst_addr)
                                .filter(|r| !r.is_empty())
                            {
                                let mac_dst = relays[relays.len() - 1];
                                let sr = SourceRouteSubframe {
                                    relay_index: (relays.len() - 1) as u8,
                                    relays: relays.to_vec(),
                                };
                                Some((mac_dst, Some(sr)))
                            } else {
                                None
                            };
                        let fwd_target = fwd_target.filter(|&(mac_dst, _)| {
                            mac_dst != COORDINATOR_SHORT_ADDR && mac_dst < 0xFFF8
                        });
                        if let Some((mac_dst, fwd_sr)) = fwd_target {
                            let nwk_fc = self.alloc_nwk_frame_counter()?;
                            let mut fwd_hdr = nwk_header;
                            fwd_hdr.radius -= 1;
                            fwd_hdr.frame_ctrl.source_route = fwd_sr.is_some();
                            if fwd_hdr.frame_ctrl.source_route {
                                fwd_hdr.frame_ctrl.discover_route = NwkDiscoverRoute::Suppress;
                            }
                            fwd_hdr.source_route = fwd_sr;
                            let fwd_aux = NwkAuxSecHeader::network_key(
                                nwk_fc,
                                self.config.ext_addr,
                                self.config.network_key_seq_num,
                            );
                            let mut nwk_buf = [0u8; MAX_PSDU_LEN];
                            if let Ok(nwk_len) = encrypt_nwk_frame_into(
                                &fwd_hdr,
                                &fwd_aux,
                                nwk_payload,
                                &self.nwk_cipher,
                                &mut nwk_buf,
                            ) {
                                if let Ok(frame) =
                                    self.wrap_mac_data_spinel(mac_dst, true, &nwk_buf[..nwk_len])
                                {
                                    self.mark_sent_ext_nonce_short(mac_dst);
                                    self.enqueue_reply_spinel(mac_dst, frame, now_us);
                                }
                            }
                            return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                        }
                    }
                    let is_net_status = nwk_header.frame_ctrl.frame_type == NwkFrameType::Command
                        && nwk_payload.first() == Some(&NWK_CMD_NETWORK_STATUS);
                    if !is_net_status
                        && nwk_header.radius > 1
                        && src_addr != COORDINATOR_SHORT_ADDR
                        && src_addr < 0xFFF8
                    {
                        let status_bytes = build_network_status_cmd(&NetworkStatusCmd {
                            status_code: NWK_STATUS_NO_ROUTE_AVAILABLE,
                            target_addr: nwk_header.dst_addr,
                        });
                        let mac_dst = match mac.prefix.src_addr {
                            Addr::Short(s) => s,
                            _ => src_addr,
                        };
                        if mac_dst != COORDINATOR_SHORT_ADDR && mac_dst < 0xFFF8 {
                            if let Ok(frame) = self.build_encrypted_nwk_command_spinel(
                                src_addr,
                                mac_dst,
                                &status_bytes,
                            ) {
                                self.enqueue_reply_spinel(mac_dst, frame, now_us);
                            }
                        }
                    }
                    return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                }
                if let (Addr::Short(mac_src), Some(aux_ieee)) =
                    (mac.prefix.src_addr, aux.source_ieee)
                {
                    if mac_src == src_addr
                        && mac_src != COORDINATOR_SHORT_ADDR
                        && mac_src < 0xFFF8
                        && fallback_ieee != Some(aux_ieee)
                    {
                        self.bind_short_to_ieee(mac_src, aux_ieee);
                    }
                }
                if src_addr != COORDINATOR_SHORT_ADDR && src_addr < 0xFFF8 {
                    if let Some(nwk_ieee) = nwk_header.src_ieee {
                        if mac.prefix.src_addr != Addr::Short(src_addr) || nwk_ieee == auth_src_ieee
                        {
                            self.bind_short_to_ieee(src_addr, nwk_ieee);
                        }
                    }
                    if mac.prefix.src_addr == Addr::Short(src_addr)
                        && self.neighbors.get(src_addr).is_some()
                    {
                        self.neighbors.touch_with_lqi(
                            src_addr,
                            now_us,
                            rx_lqi.map(|l| (lqi_to_link_cost(l), l)),
                        );
                    }
                    // EDGE-CASE: Fallback source-route seeding from mac.src_short on routed
                    // incoming frames when no explicit Route Record has been received yet.
                    // Skip for NWK_CMD_ROUTE_RECORD so we don't pollute the backup route cache
                    // with a 1-hop stub right before inserting the explicit full relay path.
                    let is_route_record = nwk_header.frame_ctrl.frame_type == NwkFrameType::Command
                        && nwk_payload.first() == Some(&NWK_CMD_ROUTE_RECORD);
                    if !is_route_record && nwk_header.dst_addr == COORDINATOR_SHORT_ADDR {
                        if let Addr::Short(mac_src) = mac.prefix.src_addr {
                            if mac_src != src_addr
                                && mac_src != COORDINATOR_SHORT_ADDR
                                && mac_src < 0xFFF8
                                && self.neighbors.get(src_addr).is_none()
                                && self.source_routes.get_relays(src_addr).is_none()
                            {
                                self.source_routes
                                    .insert_slice(src_addr, &[mac_src], now_us);
                            }
                        }
                    }
                }

                if nwk_header.frame_ctrl.frame_type == NwkFrameType::Command {
                    let cmd_id = *nwk_payload.first().ok_or(NwkError::TooShort)?;
                    match cmd_id {
                        NWK_CMD_ROUTE_RECORD => {
                            let mut relays = [0u16; MAX_SOURCE_ROUTE_HOPS];
                            let count = parse_route_record_cmd_into(nwk_payload, &mut relays)?;
                            if src_addr != COORDINATOR_SHORT_ADDR
                                && src_addr < 0xFFF8
                                && relays[..count].iter().all(|&r| {
                                    r != COORDINATOR_SHORT_ADDR && r < 0xFFF8 && r != src_addr
                                })
                                && (0..count).all(|i| !relays[i + 1..count].contains(&relays[i]))
                            {
                                self.source_routes
                                    .insert_slice(src_addr, &relays[..count], now_us);
                            }
                        }
                        NWK_CMD_ROUTE_REQUEST => {
                            let req = parse_route_request_cmd(nwk_payload)?;
                            if req.dst_addr == COORDINATOR_SHORT_ADDR {
                                let total_cost =
                                    u16::from(req.path_cost) + u16::from(incoming_cost);
                                if self.route_discovery.should_reply(
                                    src_addr,
                                    req.route_req_id,
                                    total_cost,
                                    now_us,
                                ) {
                                    let reply = RouteReplyCmd {
                                        options: 0,
                                        route_req_id: req.route_req_id,
                                        originator_addr: src_addr,
                                        responder_addr: COORDINATOR_SHORT_ADDR,
                                        path_cost: 0,
                                        originator_ieee: None,
                                        responder_ieee: req.dst_ieee.map(|_| self.config.ext_addr),
                                    };
                                    let reply_bytes = build_route_reply_cmd(&reply);
                                    let mac_dst = match mac.prefix.src_addr {
                                        Addr::Short(s) => s,
                                        _ => src_addr,
                                    };
                                    if mac_dst != COORDINATOR_SHORT_ADDR && mac_dst < 0xFFF8 {
                                        if let Ok(frame) = self.build_encrypted_nwk_command_spinel(
                                            mac_dst,
                                            mac_dst,
                                            &reply_bytes,
                                        ) {
                                            self.enqueue_reply_spinel(mac_dst, frame, now_us);
                                        }
                                    }
                                }
                            }
                        }
                        NWK_CMD_NETWORK_STATUS => {
                            let status = parse_network_status_cmd(nwk_payload)?;
                            if matches!(
                                status.status_code,
                                NWK_STATUS_NO_ROUTE_AVAILABLE
                                    | NWK_STATUS_SOURCE_ROUTE_FAILURE
                                    | NWK_STATUS_MANY_TO_ONE_ROUTE_FAILURE
                            ) {
                                let has_backup = self.source_routes.failover(status.target_addr);
                                if status.status_code == NWK_STATUS_MANY_TO_ONE_ROUTE_FAILURE
                                    || !has_backup
                                {
                                    self.maybe_enqueue_failover_mtorr(now_us);
                                }
                            }
                        }
                        NWK_CMD_LINK_STATUS => {
                            let coord_entry = find_link_status_entry_for_addr(
                                nwk_payload,
                                COORDINATOR_SHORT_ADDR,
                            )?;
                            let first_frame = (nwk_payload[1] & (1 << 5)) != 0;
                            if mac.prefix.src_addr == Addr::Short(src_addr)
                                && src_addr != COORDINATOR_SHORT_ADDR
                                && src_addr < 0xFFF8
                            {
                                if self.neighbors.get(src_addr).is_none() {
                                    self.upsert_neighbor(NeighborEntry {
                                        short_addr: src_addr,
                                        ext_addr: self.short_to_ieee.get(&src_addr).copied(),
                                        device_type: DeviceType::Router,
                                        incoming_cost,
                                        outgoing_cost: 0,
                                        age: 0,
                                        lqi,
                                        last_seen_us: now_us,
                                    });
                                } else {
                                    self.neighbors.touch_with_lqi(
                                        src_addr,
                                        now_us,
                                        rx_lqi.map(|l| (lqi_to_link_cost(l), l)),
                                    );
                                }
                                if let Some(entry) = coord_entry {
                                    // Per Zigbee PRO §3.4.8, the neighbor's reported
                                    // incoming_cost for the coordinator is our outgoing_cost
                                    // to that neighbor. Ignore entries for third-party routers.
                                    self.neighbors
                                        .set_outgoing_cost(src_addr, entry.incoming_cost);
                                    self.neighbor_link_costs.insert(
                                        src_addr,
                                        (entry.incoming_cost, entry.outgoing_cost),
                                    );
                                    if entry.outgoing_cost > 0 {
                                        self.mark_sent_ext_nonce_short(src_addr);
                                    }
                                } else if first_frame {
                                    self.neighbors.set_outgoing_cost(src_addr, 0);
                                    if let Some(costs) = self.neighbor_link_costs.get_mut(&src_addr)
                                    {
                                        costs.0 = 0;
                                        costs.1 = 0;
                                    }
                                }
                            }
                        }
                        NWK_CMD_END_DEVICE_TIMEOUT_REQ => {
                            let req = parse_end_device_timeout_req_cmd(nwk_payload)?;
                            let is_direct_hop = mac.prefix.src_addr == Addr::Short(src_addr);
                            let child_ieee = nwk_header
                                .src_ieee
                                .or_else(|| self.short_to_ieee.get(&src_addr).copied())
                                .or(aux.source_ieee);
                            if !is_direct_hop || child_ieee != Some(auth_src_ieee) {
                                return Ok((HostEvent::NwkCommand { src_addr, cmd_id }, None));
                            }
                            let ieee = auth_src_ieee;
                            let valid_req =
                                req.requested_timeout <= 14 && req.end_device_config == 0;
                            let is_known_router = self
                                .neighbors
                                .get(src_addr)
                                .is_some_and(|n| n.device_type == DeviceType::Router);
                            if valid_req
                                && !is_known_router
                                && src_addr != COORDINATOR_SHORT_ADDR
                                && src_addr < 0xFFF8
                            {
                                let already = self.end_device_children.contains(&ieee);
                                if self.config.max_end_device_children > 0
                                    && (already
                                        || self.end_device_children.len()
                                            < usize::from(self.config.max_end_device_children))
                                {
                                    self.add_end_device_child(ieee);
                                    if self.neighbors.get(src_addr).is_none() {
                                        self.upsert_neighbor(NeighborEntry {
                                            short_addr: src_addr,
                                            ext_addr: Some(ieee),
                                            device_type: DeviceType::EndDevice,
                                            incoming_cost,
                                            outgoing_cost: 1,
                                            age: 0,
                                            lqi,
                                            last_seen_us: now_us,
                                        });
                                    }
                                }
                                if self.end_device_children.contains(&ieee) {
                                    let mut child_state_changed = false;
                                    if let Some(hint_us) = self.pending_rejoin_sleepy.remove(&ieee)
                                    {
                                        if !already
                                            && now_us.saturating_sub(hint_us)
                                                <= PENDING_REJOIN_SLEEPY_TTL_US
                                        {
                                            child_state_changed |=
                                                self.set_neighbor_rx_on_when_idle(src_addr, false);
                                        }
                                    }
                                    let prev = self
                                        .end_device_timeouts
                                        .insert(src_addr, req.requested_timeout);
                                    self.source_routes.remove(src_addr);
                                    if !already
                                        || prev != Some(req.requested_timeout)
                                        || child_state_changed
                                    {
                                        self.addr_table_dirty = true;
                                    }
                                    self.neighbors.touch_with_lqi(
                                        src_addr,
                                        now_us,
                                        rx_lqi.map(|l| (lqi_to_link_cost(l), l)),
                                    );
                                }
                            }
                            let rsp = if valid_req
                                && !is_known_router
                                && self.end_device_children.contains(&ieee)
                            {
                                EndDeviceTimeoutRspCmd {
                                    status: ED_TIMEOUT_STATUS_SUCCESS,
                                    parent_info: ED_TIMEOUT_PARENT_MAC_DATA_POLL_KEEPALIVE
                                        | ED_TIMEOUT_PARENT_END_DEVICE_TIMEOUT_REQ_KEEPALIVE,
                                }
                            } else {
                                EndDeviceTimeoutRspCmd {
                                    status: ED_TIMEOUT_STATUS_INCORRECT_VALUE,
                                    parent_info: 0,
                                }
                            };
                            let rsp_bytes = build_end_device_timeout_rsp_cmd(&rsp);
                            let mac_dst = match mac.prefix.src_addr {
                                Addr::Short(s) => s,
                                _ => src_addr,
                            };
                            if mac_dst != COORDINATOR_SHORT_ADDR && mac_dst < 0xFFF8 {
                                if let Ok(frame) = self.build_encrypted_nwk_command_spinel(
                                    src_addr, mac_dst, &rsp_bytes,
                                ) {
                                    self.enqueue_reply_spinel(src_addr, frame, now_us);
                                }
                            }
                        }
                        NWK_CMD_REJOIN_REQUEST => {
                            let req = parse_rejoin_request_cmd(nwk_payload)?;
                            let device_ieee = nwk_header
                                .src_ieee
                                .or(aux.source_ieee)
                                .or_else(|| self.short_to_ieee.get(&src_addr).copied())
                                .unwrap_or(auth_src_ieee);
                            let is_direct_hop = mac.prefix.src_addr == Addr::Short(src_addr)
                                || mac.prefix.src_addr == Addr::Extended(device_ieee);
                            if !is_direct_hop || device_ieee != auth_src_ieee {
                                return Ok((HostEvent::NwkCommand { src_addr, cmd_id }, None));
                            }
                            let is_ffd = req.is_ffd();
                            let already_end_device_child =
                                self.end_device_children.contains(&device_ieee);
                            let (assigned_short, status) = if !is_ffd
                                && !already_end_device_child
                                && self.end_device_children.len()
                                    >= usize::from(self.config.max_end_device_children)
                            {
                                (MAC_BROADCAST_ADDR, MAC_ASSOC_STATUS_PAN_AT_CAPACITY)
                            } else {
                                let candidate = self
                                    .ieee_to_short(device_ieee)
                                    .filter(|&s| s != COORDINATOR_SHORT_ADDR && s < 0xFFF8)
                                    .or_else(|| {
                                        (src_addr != COORDINATOR_SHORT_ADDR
                                            && src_addr < 0xFFF8
                                            && self
                                                .short_to_ieee
                                                .get(&src_addr)
                                                .is_none_or(|&i| i == device_ieee))
                                        .then_some(src_addr)
                                    })
                                    .or_else(|| self.alloc_router_short_addr());
                                if let Some(short_addr) = candidate {
                                    if !self.bind_short_to_ieee(short_addr, device_ieee) {
                                        (MAC_BROADCAST_ADDR, MAC_ASSOC_STATUS_PAN_AT_CAPACITY)
                                    } else {
                                        self.pending_rejoin_sleepy.remove(&device_ieee);
                                        self.source_routes.remove(short_addr);
                                        let rx_on_when_idle = (req.capability & (1 << 3)) != 0;
                                        let mut child_state_changed = false;
                                        let dev_type = if is_ffd {
                                            child_state_changed |=
                                                self.remove_end_device_child(device_ieee);
                                            child_state_changed |=
                                                self.sleepy_neighbors.remove(&short_addr);
                                            child_state_changed |= self
                                                .end_device_timeouts
                                                .remove(&short_addr)
                                                .is_some();
                                            DeviceType::Router
                                        } else {
                                            child_state_changed |=
                                                self.add_end_device_child(device_ieee);
                                            child_state_changed |= self
                                                .set_neighbor_rx_on_when_idle(
                                                    short_addr,
                                                    rx_on_when_idle,
                                                );
                                            DeviceType::EndDevice
                                        };
                                        if child_state_changed {
                                            self.addr_table_dirty = true;
                                        }
                                        self.upsert_neighbor(NeighborEntry {
                                            short_addr,
                                            ext_addr: Some(device_ieee),
                                            device_type: dev_type,
                                            incoming_cost,
                                            outgoing_cost: 1,
                                            age: 0,
                                            lqi,
                                            last_seen_us: now_us,
                                        });
                                        (short_addr, MAC_ASSOC_STATUS_SUCCESS)
                                    }
                                } else {
                                    (MAC_BROADCAST_ADDR, MAC_ASSOC_STATUS_PAN_AT_CAPACITY)
                                }
                            };
                            let rsp_bytes = build_rejoin_response_cmd(&RejoinResponseCmd {
                                network_addr: assigned_short,
                                status,
                            });
                            let nwk_dst = if src_addr != COORDINATOR_SHORT_ADDR && src_addr < 0xFFF8
                            {
                                src_addr
                            } else {
                                assigned_short
                            };
                            let mac_dst = match mac.prefix.src_addr {
                                Addr::Short(s) => s,
                                _ => nwk_dst,
                            };
                            if mac_dst != COORDINATOR_SHORT_ADDR && mac_dst < 0xFFF8 {
                                if let Ok(frame) = self.build_encrypted_nwk_rejoin_response_spinel(
                                    nwk_dst,
                                    mac_dst,
                                    device_ieee,
                                    &rsp_bytes,
                                ) {
                                    if status == MAC_ASSOC_STATUS_SUCCESS {
                                        self.mark_sent_ext_nonce_ieee(device_ieee);
                                        let removed_indirect =
                                            self.indirect_tx_queue.remove(&device_ieee).is_some();
                                        if removed_indirect && self.indirect_tx_queue.is_empty() {
                                            self.next_indirect_tx_expiry_us = u64::MAX;
                                        }
                                        if removed_indirect
                                            && !self.is_sleepy_direct_neighbor(assigned_short)
                                        {
                                            for frame in
                                                self.build_src_match_remove_frames(device_ieee)
                                            {
                                                self.immediate_tx.push_back(frame);
                                            }
                                        }
                                        for frame in
                                            self.remove_rejoin_poll_aliases_for_ieee(device_ieee)
                                        {
                                            self.immediate_tx.push_back(frame);
                                        }
                                    }
                                    let reply_dst = if status == MAC_ASSOC_STATUS_SUCCESS {
                                        assigned_short
                                    } else {
                                        mac_dst
                                    };
                                    self.enqueue_reply_spinel(reply_dst, frame, now_us);
                                    if status == MAC_ASSOC_STATUS_SUCCESS
                                        && mac_dst != assigned_short
                                        && self.indirect_tx_len(device_ieee) > 0
                                    {
                                        self.register_rejoin_poll_alias(mac_dst, device_ieee);
                                    }
                                }
                            }
                            return Ok((
                                HostEvent::RejoinResponded {
                                    device_ieee,
                                    assigned_short,
                                    status,
                                },
                                None,
                            ));
                        }
                        NWK_CMD_LEAVE => {
                            let leave = parse_leave_cmd(nwk_payload)?;
                            if leave.request {
                                return Ok((HostEvent::NwkCommand { src_addr, cmd_id }, None));
                            }
                            let device_ieee = nwk_header
                                .src_ieee
                                .or_else(|| self.short_to_ieee.get(&src_addr).copied())
                                .or(aux.source_ieee)
                                .unwrap_or(auth_src_ieee);
                            let is_direct_hop = mac.prefix.src_addr == Addr::Short(src_addr)
                                || mac.prefix.src_addr == Addr::Extended(device_ieee);
                            if !is_direct_hop || device_ieee != auth_src_ieee {
                                return Ok((HostEvent::NwkCommand { src_addr, cmd_id }, None));
                            }
                            if !leave.rejoin {
                                self.purge_device_state(src_addr, device_ieee);
                            } else {
                                self.source_routes.remove(src_addr);
                            }
                            self.record_tclk_diag(
                                DIAG_DEV_LEAVE,
                                u8::from(leave.rejoin),
                                src_addr,
                                (device_ieee & 0xFFFF) as u16,
                                now_us,
                            );
                            return Ok((
                                HostEvent::DeviceLeft {
                                    short_addr: src_addr,
                                    ieee: device_ieee,
                                    rejoin: leave.rejoin,
                                },
                                None,
                            ));
                        }
                        _ => {}
                    }
                    return Ok((HostEvent::NwkCommand { src_addr, cmd_id }, None));
                }

                let (aps, aps_len) = ApsHeader::parse(nwk_payload)?;

                if aps.frame_type == ApsFrameType::Ack {
                    let matched = self.shaper.on_aps_ack_at(src_addr, aps.aps_counter, now_us);
                    return Ok((
                        HostEvent::ApsAck {
                            src_addr,
                            aps_counter: aps.aps_counter,
                            matched_in_flight: matched,
                        },
                        None,
                    ));
                }

                if aps.frame_type != ApsFrameType::Command && aps.frame_type != ApsFrameType::Data {
                    return Err(HostError::ApsZcl(ApsZclError::InvalidFrameType(
                        aps.frame_type as u8,
                    )));
                }

                // In multi-hop Zigbee frames, `aux.source_ieee` is the 1-hop relaying router's
                // IEEE, NOT the APS originator's IEEE. Resolve the APS originator from the NWK
                // header `src_ieee`, `short_to_ieee[nwk.src_addr]`, or APS aux `source_ieee`
                // before falling back to the 1-hop relay `aux.source_ieee`.
                let aps_aux_source_ieee = if aps.security {
                    let (aps_aux, _) = match NwkAuxSecHeader::parse(&nwk_payload[aps_len..]) {
                        Ok(parsed) => parsed,
                        Err(err) => {
                            if aps.frame_type == ApsFrameType::Command {
                                self.record_tclk_diag(
                                    DIAG_APS_CMD_ERR,
                                    0x80 | 1,
                                    src_addr,
                                    u16::from(aps.aps_counter),
                                    now_us,
                                );
                            }
                            return Err(err.into());
                        }
                    };
                    if aps_aux.key_type != ZigbeeKeyType::DataKey {
                        if aps.frame_type == ApsFrameType::Command {
                            self.record_tclk_diag(
                                DIAG_APS_CMD_ERR,
                                0x80 | 2,
                                src_addr,
                                (u16::from(aps_aux.key_type as u8) << 8)
                                    | u16::from(aps.aps_counter),
                                now_us,
                            );
                        }
                        return Err(HostError::ApsZcl(ApsZclError::Nwk(
                            NwkError::InvalidKeyType(aps_aux.key_type as u8),
                        )));
                    }
                    aps_aux.source_ieee
                } else {
                    None
                };
                let aps_originator_ieee = nwk_header
                    .src_ieee
                    .or_else(|| self.short_to_ieee.get(&src_addr).copied())
                    .or(aps_aux_source_ieee)
                    .or(aux.source_ieee)
                    .unwrap_or(auth_src_ieee);

                if aps.frame_type == ApsFrameType::Command {
                    return self.handle_aps_command_rx(
                        &nwk_header,
                        &aps,
                        aps_len,
                        nwk_payload,
                        aps_originator_ieee,
                        now_us,
                    );
                }

                if aps.security {
                    return self.handle_aps_encrypted_data_rx(
                        &nwk_header,
                        mac.prefix.src_addr,
                        &aps,
                        aps_len,
                        nwk_payload,
                        aps_originator_ieee,
                        now_us,
                        incoming_cost,
                        lqi,
                        capture_meta,
                        raw_zcl_only,
                    );
                }
                // O(1) APS duplicate rejection BEFORE dispatching ZCL/ZDO.
                // Per Zigbee PRO §2.2.8.4.2, when a duplicate APS Data frame requests an
                // APS ACK we MUST still send the APS ACK so the sender stops retrying,
                // while suppressing duplicate ZCL/ZDO application dispatch.
                if (aps.ack_request || aps.delivery_mode != ApsDeliveryMode::Unicast)
                    && self
                        .aps_dup_table
                        .check_and_insert(src_addr, aps.aps_counter, now_us)
                {
                    self.maybe_enqueue_aps_ack(src_addr, &aps, now_us);
                    return Ok((
                        HostEvent::DuplicateApsFrame {
                            src_addr,
                            aps_counter: aps.aps_counter,
                        },
                        None,
                    ));
                }
                self.maybe_enqueue_aps_ack(src_addr, &aps, now_us);

                self.dispatch_aps_data_payload(
                    &nwk_header,
                    mac.prefix.src_addr,
                    &aps,
                    &nwk_payload[aps_len..],
                    now_us,
                    incoming_cost,
                    lqi,
                    capture_meta,
                    raw_zcl_only,
                )
            }
            other => Ok((HostEvent::IgnoredMacFrame(other), None)),
        }
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn handle_aps_encrypted_data_rx(
        &mut self,
        nwk_header: &NwkHeader,
        mac_src: Addr,
        aps: &ApsHeader,
        aps_len: usize,
        nwk_payload: &[u8],
        aps_originator_ieee: u64,
        now_us: u64,
        incoming_cost: u8,
        lqi: u8,
        capture_meta: bool,
        raw_zcl_only: bool,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        let src_addr = nwk_header.src_addr;
        let mut aps_dec_buf = [0u8; MAX_PSDU_LEN];
        let (aps_fc, dec_len) = self.decrypt_aps_with_device_key(
            nwk_payload,
            aps_len,
            aps_originator_ieee,
            &mut aps_dec_buf,
        )?;
        let Some(rec) = self.ensure_device_entry_mut(aps_originator_ieee) else {
            return Err(HostError::ApsZcl(ApsZclError::ReplayDetected));
        };
        if rec.has_aps_fc() && aps_fc <= rec.incoming_aps_fc {
            if aps_fc == rec.incoming_aps_fc
                && aps.ack_request
                && self
                    .aps_dup_table
                    .contains(src_addr, aps.aps_counter, now_us)
            {
                self.maybe_enqueue_aps_ack(src_addr, aps, now_us);
                return Ok((
                    HostEvent::DuplicateApsFrame {
                        src_addr,
                        aps_counter: aps.aps_counter,
                    },
                    None,
                ));
            }
            return Err(HostError::ApsZcl(ApsZclError::ReplayDetected));
        }
        rec.incoming_aps_fc = aps_fc;
        rec.flags |= DEV_FLAG_HAS_APS_FC;
        self.rx_fc_dirty = true;
        if (aps.ack_request || aps.delivery_mode != ApsDeliveryMode::Unicast)
            && self
                .aps_dup_table
                .check_and_insert(src_addr, aps.aps_counter, now_us)
        {
            self.maybe_enqueue_aps_ack(src_addr, aps, now_us);
            return Ok((
                HostEvent::DuplicateApsFrame {
                    src_addr,
                    aps_counter: aps.aps_counter,
                },
                None,
            ));
        }
        self.maybe_enqueue_aps_ack(src_addr, aps, now_us);
        self.dispatch_aps_data_payload(
            nwk_header,
            mac_src,
            aps,
            &aps_dec_buf[..dec_len],
            now_us,
            incoming_cost,
            lqi,
            capture_meta,
            raw_zcl_only,
        )
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn handle_aps_command_rx(
        &mut self,
        nwk_header: &NwkHeader,
        aps: &ApsHeader,
        aps_len: usize,
        nwk_payload: &[u8],
        aps_originator_ieee: u64,
        now_us: u64,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        let src_addr = nwk_header.src_addr;
        let check_dup = aps.ack_request || aps.delivery_mode != ApsDeliveryMode::Unicast;
        let mut verified_pending_aps_fc: Option<u32> = None;
        if aps.security {
            let mut aps_dec_buf = [0u8; MAX_PSDU_LEN];
            let (aps_fc, dec_len, used_pending_key) = match self.decrypt_aps_with_device_key(
                nwk_payload,
                aps_len,
                aps_originator_ieee,
                &mut aps_dec_buf,
            ) {
                Ok((fc, len)) => (fc, len, false),
                Err(err) => {
                    if let Some((_, pending_key)) = self.pending_tclk_keys.get(&aps_originator_ieee)
                    {
                        match decrypt_aps_command_payload_into(
                            nwk_payload,
                            aps_len,
                            pending_key,
                            Some(aps_originator_ieee),
                            &mut aps_dec_buf,
                        ) {
                            Ok((fc, len)) => (fc, len, true),
                            Err(pend_err) => {
                                let has_custom = self
                                    .device_custom_link_key_ref(aps_originator_ieee)
                                    .is_some();
                                self.record_tclk_diag(
                                    DIAG_APS_CMD_ERR,
                                    0x80 | 3 | 0x10 | (u8::from(has_custom) << 5),
                                    src_addr,
                                    u16::from(aps.aps_counter),
                                    now_us,
                                );
                                return Err(pend_err.into());
                            }
                        }
                    } else {
                        let has_custom = self
                            .device_custom_link_key_ref(aps_originator_ieee)
                            .is_some();
                        self.record_tclk_diag(
                            DIAG_APS_CMD_ERR,
                            0x80 | 3 | (u8::from(has_custom) << 5),
                            src_addr,
                            u16::from(aps.aps_counter),
                            now_us,
                        );
                        return Err(err.into());
                    }
                }
            };
            let cmd_id = aps_dec_buf[..dec_len].first().copied().unwrap_or(0xFF);
            let is_tclk_cmd = matches!(cmd_id, APS_CMD_REQUEST_KEY | APS_CMD_VERIFY_KEY);
            let mut aps_fc_rollback: Option<(u32, bool, bool)> = None;
            if used_pending_key {
                verified_pending_aps_fc = Some(aps_fc);
            } else {
                let prev_rx_fc_dirty = self.rx_fc_dirty;
                let Some(rec) = self.ensure_device_entry_mut(aps_originator_ieee) else {
                    self.record_tclk_diag(
                        DIAG_APS_CMD_ERR,
                        0x80 | 4,
                        src_addr,
                        (u16::from(cmd_id) << 8) | u16::from(aps.aps_counter),
                        now_us,
                    );
                    return Err(HostError::ApsZcl(ApsZclError::ReplayDetected));
                };
                if rec.has_aps_fc() && aps_fc <= rec.incoming_aps_fc {
                    if aps_fc == rec.incoming_aps_fc
                        && aps.ack_request
                        && self
                            .aps_dup_table
                            .contains(src_addr, aps.aps_counter, now_us)
                    {
                        // Never suppress Request-Key / Verify-Key retries: re-dispatch so
                        // Transport-Key(TCLK) or Confirm-Key(SUCCESS) is re-transmitted.
                        if !is_tclk_cmd {
                            self.record_tclk_diag(
                                DIAG_APS_CMD_DUP,
                                0x03,
                                src_addr,
                                (u16::from(cmd_id) << 8) | u16::from(aps.aps_counter),
                                now_us,
                            );
                            self.maybe_enqueue_aps_ack(src_addr, aps, now_us);
                            return Ok((
                                HostEvent::DuplicateApsFrame {
                                    src_addr,
                                    aps_counter: aps.aps_counter,
                                },
                                None,
                            ));
                        }
                    } else {
                        self.record_tclk_diag(
                            DIAG_APS_CMD_ERR,
                            0x80 | 5,
                            src_addr,
                            (u16::from(cmd_id) << 8) | u16::from(aps.aps_counter),
                            now_us,
                        );
                        return Err(HostError::ApsZcl(ApsZclError::ReplayDetected));
                    }
                } else {
                    aps_fc_rollback =
                        Some((rec.incoming_aps_fc, rec.has_aps_fc(), prev_rx_fc_dirty));
                    rec.incoming_aps_fc = aps_fc;
                    rec.flags |= DEV_FLAG_HAS_APS_FC;
                    self.rx_fc_dirty = true;
                }
            }
            if check_dup
                && !is_tclk_cmd
                && self
                    .aps_dup_table
                    .contains(src_addr, aps.aps_counter, now_us)
            {
                self.record_tclk_diag(
                    DIAG_APS_CMD_DUP,
                    0x01,
                    src_addr,
                    (u16::from(cmd_id) << 8) | u16::from(aps.aps_counter),
                    now_us,
                );
                self.maybe_enqueue_aps_ack(src_addr, aps, now_us);
                return Ok((
                    HostEvent::DuplicateApsFrame {
                        src_addr,
                        aps_counter: aps.aps_counter,
                    },
                    None,
                ));
            }
            let res = match self.dispatch_aps_command_payload(
                nwk_header,
                aps,
                &aps_dec_buf[..dec_len],
                aps_originator_ieee,
                verified_pending_aps_fc,
                now_us,
            ) {
                Ok(res) => res,
                Err(err @ HostError::MissingPendingTclk(_)) => {
                    self.record_tclk_diag(
                        DIAG_APS_CMD_ERR,
                        0x80 | 10,
                        src_addr,
                        (u16::from(cmd_id) << 8) | u16::from(aps.aps_counter),
                        now_us,
                    );
                    if let Some((prev_aps_fc, prev_has_aps_fc, prev_rx_fc_dirty)) = aps_fc_rollback
                    {
                        if let Some(rec) = self.devices.get_mut(&aps_originator_ieee) {
                            rec.incoming_aps_fc = prev_aps_fc;
                            if prev_has_aps_fc {
                                rec.flags |= DEV_FLAG_HAS_APS_FC;
                            } else {
                                rec.flags &= !DEV_FLAG_HAS_APS_FC;
                            }
                        }
                        self.rx_fc_dirty = prev_rx_fc_dirty;
                    }
                    return Err(err);
                }
                Err(err) => {
                    if cmd_id != APS_CMD_UPDATE_DEVICE {
                        let code = Self::aps_cmd_err_code(&err);
                        self.record_tclk_diag(
                            DIAG_APS_CMD_ERR,
                            0x80 | code,
                            src_addr,
                            (u16::from(cmd_id) << 8) | u16::from(aps.aps_counter),
                            now_us,
                        );
                    }
                    return Err(err);
                }
            };
            if check_dup {
                self.aps_dup_table
                    .check_and_insert(src_addr, aps.aps_counter, now_us);
            }
            Ok(res)
        } else {
            let cmd_id = nwk_payload[aps_len..].first().copied().unwrap_or(0xFF);
            let is_tclk_cmd = matches!(cmd_id, APS_CMD_REQUEST_KEY | APS_CMD_VERIFY_KEY);
            if check_dup
                && !is_tclk_cmd
                && self
                    .aps_dup_table
                    .contains(src_addr, aps.aps_counter, now_us)
            {
                self.record_tclk_diag(
                    DIAG_APS_CMD_DUP,
                    0x00,
                    src_addr,
                    (u16::from(cmd_id) << 8) | u16::from(aps.aps_counter),
                    now_us,
                );
                self.maybe_enqueue_aps_ack(src_addr, aps, now_us);
                return Ok((
                    HostEvent::DuplicateApsFrame {
                        src_addr,
                        aps_counter: aps.aps_counter,
                    },
                    None,
                ));
            }
            let res = match self.dispatch_aps_command_payload(
                nwk_header,
                aps,
                &nwk_payload[aps_len..],
                aps_originator_ieee,
                verified_pending_aps_fc,
                now_us,
            ) {
                Ok(res) => res,
                Err(err) => {
                    if cmd_id != APS_CMD_UPDATE_DEVICE {
                        let code = Self::aps_cmd_err_code(&err);
                        self.record_tclk_diag(
                            DIAG_APS_CMD_ERR,
                            code,
                            src_addr,
                            (u16::from(cmd_id) << 8) | u16::from(aps.aps_counter),
                            now_us,
                        );
                    }
                    return Err(err);
                }
            };
            if check_dup && !is_tclk_cmd {
                self.aps_dup_table
                    .check_and_insert(src_addr, aps.aps_counter, now_us);
            }
            Ok(res)
        }
    }

    #[inline]
    fn aps_cmd_err_code(err: &HostError) -> u8 {
        match err {
            HostError::ApsZcl(ApsZclError::TooShort) => 6,
            HostError::ApsZcl(ApsZclError::Crypto(_)) => 7,
            HostError::ApsZcl(ApsZclError::InvalidDeliveryMode(_)) => 8,
            HostError::ApsZcl(ApsZclError::SecurityNotEnabled) => 9,
            HostError::MissingPendingTclk(_) => 10,
            _ => 11,
        }
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn dispatch_aps_command_payload(
        &mut self,
        nwk_header: &NwkHeader,
        aps: &ApsHeader,
        cmd_payload: &[u8],
        aps_originator_ieee: u64,
        verified_pending_aps_fc: Option<u32>,
        now_us: u64,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        let src_addr = nwk_header.src_addr;
        let cmd_id = *cmd_payload.first().ok_or(ApsZclError::TooShort)?;
        if verified_pending_aps_fc.is_some() && cmd_id != APS_CMD_VERIFY_KEY {
            return Err(HostError::ApsZcl(ApsZclError::Crypto(
                ieee802154_core::aes_ccm::CcmError::AuthFailed,
            )));
        }
        match cmd_id {
            APS_CMD_UPDATE_DEVICE => {
                if aps.delivery_mode != ApsDeliveryMode::Unicast
                    || nwk_header.dst_addr != COORDINATOR_SHORT_ADDR
                {
                    return Err(HostError::ApsZcl(ApsZclError::InvalidDeliveryMode(
                        aps.delivery_mode as u8,
                    )));
                }
                let originator_has_unique_key = self
                    .device_custom_link_key_ref(aps_originator_ieee)
                    .is_some();
                if !aps.security && originator_has_unique_key {
                    return Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled));
                }
                let upd = UpdateDeviceCommand::parse(cmd_payload)?;
                if (upd.status == UpdateDeviceStatus::DeviceLeft
                    || self.device_custom_link_key_ref(upd.device_ieee).is_some())
                    && !(aps.security && originator_has_unique_key)
                {
                    return Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled));
                }
                let event = self.handle_update_device(src_addr, upd, now_us)?;
                self.maybe_enqueue_aps_ack(src_addr, aps, now_us);
                return Ok((event, None));
            }
            APS_CMD_REQUEST_KEY => {
                if aps.delivery_mode != ApsDeliveryMode::Unicast
                    || nwk_header.dst_addr != COORDINATOR_SHORT_ADDR
                {
                    return Err(HostError::ApsZcl(ApsZclError::InvalidDeliveryMode(
                        aps.delivery_mode as u8,
                    )));
                }
                let req = RequestKeyCommand::parse(cmd_payload)?;
                self.record_tclk_diag(
                    DIAG_REQ_KEY_RX,
                    u8::from(aps.security)
                        | (u8::from(aps.ack_request) << 1)
                        | ((req.key_type & 0x0F) << 4),
                    src_addr,
                    u16::from(aps.aps_counter),
                    now_us,
                );
                if !aps.security {
                    let allow_nwk_only_tclk = req.key_type == REQUEST_KEY_TYPE_TC_LINK_KEY
                        && self
                            .device_custom_link_key_ref(aps_originator_ieee)
                            .is_none()
                        && !self.join_uses_install_code_key;
                    if !allow_nwk_only_tclk {
                        return Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled));
                    }
                }
                if req.key_type == REQUEST_KEY_TYPE_TC_LINK_KEY {
                    if self
                        .device_custom_link_key_ref(aps_originator_ieee)
                        .is_none()
                    {
                        if self.join_uses_install_code_key {
                            return Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled));
                        }
                        if self.short_to_ieee.get(&src_addr) != Some(&aps_originator_ieee)
                            && !self.is_permit_join_open(now_us)
                        {
                            return Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled));
                        }
                    }
                    let was_staged = self.pending_tclk_keys.contains_key(&aps_originator_ieee);
                    let has_custom = self
                        .device_custom_link_key_ref(aps_originator_ieee)
                        .is_some();
                    let new_tclk = Zeroizing::new(
                        if let Some(&(_, staged)) = self.pending_tclk_keys.get(&aps_originator_ieee)
                        {
                            staged
                        } else if let Some(generated) = self.generate_tclk(aps_originator_ieee) {
                            generated
                        } else {
                            return Err(HostError::MissingPendingTclk(aps_originator_ieee));
                        },
                    );
                    if src_addr != COORDINATOR_SHORT_ADDR
                        && src_addr < 0xFFF8
                        && !self.short_to_ieee.contains_key(&src_addr)
                    {
                        self.bind_short_to_ieee(src_addr, aps_originator_ieee);
                    }
                    let tk_frame = self.handle_tclk_request_key_with_new_key(
                        src_addr,
                        aps_originator_ieee,
                        *new_tclk,
                    )?;
                    self.record_tclk_diag(
                        DIAG_TX_TRANSPORT_TCLK,
                        u8::from(has_custom) | (u8::from(was_staged) << 1),
                        src_addr,
                        (self.aps_frame_counter & 0xFFFF) as u16,
                        now_us,
                    );
                    self.maybe_enqueue_aps_ack(src_addr, aps, now_us);
                    self.enqueue_reply_spinel(src_addr, tk_frame, now_us);
                    return Ok((
                        HostEvent::TclkRequested {
                            src_addr,
                            device_ieee: aps_originator_ieee,
                        },
                        None,
                    ));
                }
                self.maybe_enqueue_aps_ack(src_addr, aps, now_us);
            }
            APS_CMD_VERIFY_KEY => {
                // Zigbee PRO r22 §4.6.3.7.1 & BDB §10.2.5: Verify-Key MUST be unicast
                // directly to the Trust Center (reject broadcast/groupcast or non-TC dst).
                if aps.delivery_mode != ApsDeliveryMode::Unicast
                    || nwk_header.dst_addr >= 0xFFF8
                    || nwk_header.dst_addr != COORDINATOR_SHORT_ADDR
                {
                    return Err(HostError::ApsZcl(ApsZclError::InvalidDeliveryMode(
                        aps.delivery_mode as u8,
                    )));
                }
                // Joining Zigbee 3.0 devices transmit Verify-Key with NWK security
                // only (`aps.security = false`). Allow both `aps.security == false`
                // and `aps.security == true`; the payload itself authenticates key
                // possession via HMAC-AES-MMO(TCLK, 0x03).
                let verify = VerifyKeyCommand::parse(cmd_payload)?;
                if verify.src_ieee != aps_originator_ieee {
                    self.record_tclk_diag(
                        DIAG_VERIFY_KEY_FAIL,
                        1 | (u8::from(aps.security) << 7),
                        src_addr,
                        u16::from(aps.aps_counter),
                        now_us,
                    );
                    let confirm = ConfirmKeyCommand {
                        status: APS_STATUS_SECURITY_FAIL,
                        key_type: verify.key_type,
                        dst_ieee: verify.src_ieee,
                    };
                    let aps_cnt = self.shaper.alloc_aps_counter();
                    let mut aps_buf = [0u8; 16];
                    let hdr_len =
                        ApsHeader::command(aps_cnt, false, true).try_encode_into(&mut aps_buf)?;
                    let confirm_bytes = confirm.encode();
                    aps_buf[hdr_len..hdr_len + confirm_bytes.len()].copy_from_slice(&confirm_bytes);
                    let confirm_frame = self.build_encrypted_nwk_data_spinel_with_ieee(
                        src_addr,
                        Some(verify.src_ieee),
                        Some(self.config.ext_addr),
                        true,
                        &aps_buf[..hdr_len + confirm_bytes.len()],
                    )?;
                    self.maybe_enqueue_aps_ack(src_addr, aps, now_us);
                    self.enqueue_reply_spinel(src_addr, confirm_frame, now_us);
                    return Ok((
                        HostEvent::TclkVerifyFailed {
                            device_ieee: verify.src_ieee,
                        },
                        None,
                    ));
                }
                let had_pending = self.pending_tclk_keys.contains_key(&verify.src_ieee);
                let (verified, confirm_frame) = self.handle_tclk_verify_key(src_addr, &verify)?;
                if verified {
                    self.record_tclk_diag(
                        DIAG_VERIFY_KEY_OK,
                        u8::from(aps.security) | (u8::from(had_pending) << 1),
                        src_addr,
                        u16::from(aps.aps_counter),
                        now_us,
                    );
                    if let Some(pending_fc) = verified_pending_aps_fc {
                        if let Some(rec) = self.ensure_device_entry_mut(verify.src_ieee) {
                            rec.incoming_aps_fc = pending_fc;
                            rec.flags |= DEV_FLAG_HAS_APS_FC;
                            self.rx_fc_dirty = true;
                        }
                    }
                } else {
                    self.record_tclk_diag(
                        DIAG_VERIFY_KEY_FAIL,
                        2 | (u8::from(aps.security) << 7),
                        src_addr,
                        u16::from(aps.aps_counter),
                        now_us,
                    );
                }
                self.maybe_enqueue_aps_ack(src_addr, aps, now_us);
                self.enqueue_reply_spinel(src_addr, confirm_frame, now_us);
                return if verified {
                    Ok((
                        HostEvent::TclkVerified {
                            device_ieee: verify.src_ieee,
                        },
                        None,
                    ))
                } else {
                    Ok((
                        HostEvent::TclkVerifyFailed {
                            device_ieee: verify.src_ieee,
                        },
                        None,
                    ))
                };
            }
            _ => {
                self.maybe_enqueue_aps_ack(src_addr, aps, now_us);
            }
        }

        Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None))
    }

    #[inline]
    fn build_rx_aps_meta(nwk_header: &NwkHeader, aps: &ApsHeader, raw_zcl: Vec<u8>) -> RxApsMeta {
        RxApsMeta {
            dst_endpoint: aps.dst_endpoint.unwrap_or(1),
            group_id: aps.group_id.unwrap_or(0x0000),
            was_broadcast: nwk_header.dst_addr >= 0xFFF8
                || aps.delivery_mode == ApsDeliveryMode::Broadcast,
            raw_zcl,
        }
    }

    #[inline(never)]
    fn build_zdo_reply_spinel(
        &mut self,
        src_addr: u16,
        rsp_cluster: u16,
        now_us: u64,
        encode_body: impl FnOnce(&Self, &mut [u8]) -> Result<usize, ApsZclError>,
    ) {
        let aps_cnt = self.shaper.alloc_aps_counter();
        let mut buf = [0u8; 96];
        let Ok(hdr_len) = ApsHeader::zdo(ApsDeliveryMode::Unicast, rsp_cluster, aps_cnt, true)
            .try_encode_into(&mut buf)
        else {
            return;
        };
        let Ok(body_len) = encode_body(self, &mut buf[hdr_len..]) else {
            return;
        };
        if let Ok(frame) =
            self.build_encrypted_nwk_data_spinel(src_addr, true, &buf[..hdr_len + body_len])
        {
            self.enqueue_reply_spinel(src_addr, frame, now_us);
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn dispatch_aps_data_payload(
        &mut self,
        nwk_header: &NwkHeader,
        mac_src: Addr,
        aps: &ApsHeader,
        aps_payload: &[u8],
        now_us: u64,
        incoming_cost: u8,
        lqi: u8,
        capture_meta: bool,
        raw_zcl_only: bool,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        let src_addr = nwk_header.src_addr;

        if aps.profile_id == Some(PROFILE_ZDO) {
            match aps.cluster_id {
                Some(ZDO_DEVICE_ANNCE) => {
                    let annce = DeviceAnnce::parse(aps_payload)?;
                    if annce.nwk_addr != COORDINATOR_SHORT_ADDR
                        && annce.nwk_addr < 0xFFF8
                        && annce.ieee_addr != self.config.ext_addr
                        && annce.ieee_addr != 0
                        && annce.ieee_addr != u64::MAX
                    {
                        self.bind_short_to_ieee(annce.nwk_addr, annce.ieee_addr);
                        let mut child_state_changed = false;
                        let mut cleared_sleepy = false;
                        let dev_type = if annce.is_ffd() {
                            child_state_changed |= self.remove_end_device_child(annce.ieee_addr);
                            if self.sleepy_neighbors.remove(&annce.nwk_addr) {
                                child_state_changed = true;
                                cleared_sleepy = true;
                            }
                            child_state_changed |=
                                self.end_device_timeouts.remove(&annce.nwk_addr).is_some();
                            DeviceType::Router
                        } else {
                            DeviceType::EndDevice
                        };
                        // Only populate 1-hop neighbor table when the Device_annce arrived
                        // directly from the announcing device (not relayed by a router).
                        let is_direct_hop = mac_src == Addr::Short(annce.nwk_addr)
                            || mac_src == Addr::Extended(annce.ieee_addr);
                        if is_direct_hop {
                            let allow_neighbor = if dev_type == DeviceType::EndDevice {
                                self.end_device_children.contains(&annce.ieee_addr)
                            } else {
                                true
                            };
                            if allow_neighbor {
                                self.source_routes.remove(annce.nwk_addr);
                                let rx_on_when_idle =
                                    dev_type == DeviceType::Router || annce.rx_on_when_idle();
                                if self
                                    .set_neighbor_rx_on_when_idle(annce.nwk_addr, rx_on_when_idle)
                                {
                                    child_state_changed = true;
                                    if rx_on_when_idle {
                                        cleared_sleepy = true;
                                    }
                                }
                                self.upsert_neighbor(NeighborEntry {
                                    short_addr: annce.nwk_addr,
                                    ext_addr: Some(annce.ieee_addr),
                                    device_type: dev_type,
                                    incoming_cost,
                                    outgoing_cost: 1,
                                    age: 0,
                                    lqi,
                                    last_seen_us: now_us,
                                });
                            }
                        }
                        if cleared_sleepy
                            && self.indirect_tx_queue.remove(&annce.ieee_addr).is_some()
                        {
                            if self.indirect_tx_queue.is_empty() {
                                self.next_indirect_tx_expiry_us = u64::MAX;
                            }
                            for frame in self.build_src_match_remove_frames(annce.ieee_addr) {
                                self.immediate_tx.push_back(frame);
                            }
                        }
                        if child_state_changed {
                            self.addr_table_dirty = true;
                        }
                    }
                    return Ok((HostEvent::DeviceAnnounced(annce), None));
                }
                Some(ZDO_NODE_DESC_REQ) => {
                    let (tsn, nwk_addr) = parse_node_desc_req(aps_payload)?;
                    if nwk_addr == COORDINATOR_SHORT_ADDR {
                        self.record_tclk_diag(
                            DIAG_NODE_DESC_REQ0,
                            aps.aps_counter,
                            src_addr,
                            u16::from(tsn),
                            now_us,
                        );
                        let rsp_bytes = NodeDescRsp::coordinator_z30(tsn, 0x0000).encode();
                        self.build_zdo_reply_spinel(
                            src_addr,
                            ZDO_NODE_DESC_RSP,
                            now_us,
                            |_, buf| {
                                if buf.len() < rsp_bytes.len() {
                                    return Err(ApsZclError::BufferTooSmall);
                                }
                                buf[..rsp_bytes.len()].copy_from_slice(&rsp_bytes);
                                Ok(rsp_bytes.len())
                            },
                        );
                        return Ok((
                            HostEvent::ZdoRequestReplied {
                                src_addr,
                                cluster_id: ZDO_NODE_DESC_REQ,
                                tsn,
                            },
                            None,
                        ));
                    }
                }
                Some(ZDO_ACTIVE_EP_REQ) => {
                    let (tsn, nwk_addr) = parse_active_ep_req(aps_payload)?;
                    if nwk_addr == COORDINATOR_SHORT_ADDR {
                        let mut ep_buf = [0u8; MAX_LOCAL_ENDPOINTS];
                        let ep_slice: &[u8] = if self.local_endpoints.is_empty() {
                            &[1]
                        } else {
                            let count = self.local_endpoints.len().min(MAX_LOCAL_ENDPOINTS);
                            for (dst, ep) in ep_buf[..count]
                                .iter_mut()
                                .zip(self.local_endpoints[..count].iter())
                            {
                                *dst = ep.endpoint;
                            }
                            &ep_buf[..count]
                        };
                        self.build_zdo_reply_spinel(
                            src_addr,
                            ZDO_ACTIVE_EP_RSP,
                            now_us,
                            |_, buf| {
                                ActiveEpRsp::encode_slice_into(
                                    tsn,
                                    ZDO_STATUS_SUCCESS,
                                    COORDINATOR_SHORT_ADDR,
                                    ep_slice,
                                    buf,
                                )
                            },
                        );
                        return Ok((
                            HostEvent::ZdoRequestReplied {
                                src_addr,
                                cluster_id: ZDO_ACTIVE_EP_REQ,
                                tsn,
                            },
                            None,
                        ));
                    }
                }
                Some(ZDO_MATCH_DESC_REQ) => {
                    let (
                        tsn,
                        nwk_addr_of_interest,
                        profile_id,
                        in_cluster_bytes,
                        out_cluster_bytes,
                    ) = parse_match_desc_req_header(aps_payload)?;
                    if nwk_addr_of_interest == COORDINATOR_SHORT_ADDR
                        || nwk_addr_of_interest == NWK_BROADCAST_RX_ON_IDLE
                        || nwk_addr_of_interest == NWK_BROADCAST_ROUTERS
                        || nwk_addr_of_interest == NWK_BROADCAST_ALL
                    {
                        #[inline]
                        fn cluster_list_intersects(req_bytes: &[u8], ep_clusters: &[u16]) -> bool {
                            req_bytes.as_chunks::<2>().0.iter().any(|&c| {
                                let cid = u16::from_le_bytes(c);
                                ep_clusters.contains(&cid)
                            })
                        }
                        const DEFAULT_EP1_IN: [u16; 4] = [0x0000, 0x0003, 0x000A, 0x0019];
                        const DEFAULT_EP1_OUT: [u16; 3] = [0x0004, 0x0006, 0x0008];

                        let mut match_buf = [0u8; MAX_LOCAL_ENDPOINTS];
                        let mut match_len = 0usize;
                        if self.local_endpoints.is_empty() {
                            if (profile_id == PROFILE_HA || profile_id == 0xFFFF)
                                && (cluster_list_intersects(in_cluster_bytes, &DEFAULT_EP1_IN)
                                    || cluster_list_intersects(out_cluster_bytes, &DEFAULT_EP1_OUT))
                            {
                                match_buf[0] = 1;
                                match_len = 1;
                            }
                        } else {
                            for ep in &self.local_endpoints {
                                if (ep.profile_id == profile_id || profile_id == 0xFFFF)
                                    && (cluster_list_intersects(in_cluster_bytes, &ep.in_clusters)
                                        || cluster_list_intersects(
                                            out_cluster_bytes,
                                            &ep.out_clusters,
                                        ))
                                    && match_len < match_buf.len()
                                {
                                    match_buf[match_len] = ep.endpoint;
                                    match_len += 1;
                                }
                            }
                        }
                        // Per Zigbee PRO §2.4.3.1.7, suppress Match_Desc_rsp on broadcast when
                        // no local endpoints match.
                        if match_len == 0 && nwk_addr_of_interest >= 0xFFF8 {
                            return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                        }
                        self.build_zdo_reply_spinel(
                            src_addr,
                            ZDO_MATCH_DESC_RSP,
                            now_us,
                            |_, buf| {
                                ActiveEpRsp::encode_slice_into(
                                    tsn,
                                    ZDO_STATUS_SUCCESS,
                                    COORDINATOR_SHORT_ADDR,
                                    &match_buf[..match_len],
                                    buf,
                                )
                            },
                        );
                        return Ok((
                            HostEvent::ZdoRequestReplied {
                                src_addr,
                                cluster_id: ZDO_MATCH_DESC_REQ,
                                tsn,
                            },
                            None,
                        ));
                    }
                }
                Some(ZDO_NWK_ADDR_REQ) => {
                    let req = NwkAddrReq::parse(aps_payload)?;
                    let resolved = if req.ieee_addr == self.config.ext_addr {
                        Some(COORDINATOR_SHORT_ADDR)
                    } else {
                        self.ieee_to_short(req.ieee_addr)
                    };
                    if let Some(nwk_addr) = resolved {
                        self.build_zdo_reply_spinel(
                            src_addr,
                            ZDO_NWK_ADDR_RSP,
                            now_us,
                            |host, buf| {
                                if req.request_type == 0x01 {
                                    let (num_assoc, page_buf, page_len) =
                                        host.collect_assoc_dev_page(nwk_addr, req.start_index);
                                    AddrRsp::encode_extended_into(
                                        req.tsn,
                                        ZDO_STATUS_SUCCESS,
                                        req.ieee_addr,
                                        nwk_addr,
                                        num_assoc,
                                        req.start_index,
                                        &page_buf[..page_len],
                                        buf,
                                    )
                                } else {
                                    AddrRsp::encode_basic_into(
                                        req.tsn,
                                        ZDO_STATUS_SUCCESS,
                                        req.ieee_addr,
                                        nwk_addr,
                                        buf,
                                    )
                                }
                            },
                        );
                        return Ok((
                            HostEvent::ZdoRequestReplied {
                                src_addr,
                                cluster_id: ZDO_NWK_ADDR_REQ,
                                tsn: req.tsn,
                            },
                            None,
                        ));
                    }
                }
                Some(ZDO_IEEE_ADDR_REQ) => {
                    let req = IeeeAddrReq::parse(aps_payload)?;
                    let resolved = if req.nwk_addr_of_interest == COORDINATOR_SHORT_ADDR {
                        Some(self.config.ext_addr)
                    } else {
                        self.short_to_ieee.get(&req.nwk_addr_of_interest).copied()
                    };
                    if let Some(ieee_addr) = resolved {
                        self.build_zdo_reply_spinel(
                            src_addr,
                            ZDO_IEEE_ADDR_RSP,
                            now_us,
                            |host, buf| {
                                if req.request_type == 0x01 {
                                    let (num_assoc, page_buf, page_len) = host
                                        .collect_assoc_dev_page(
                                            req.nwk_addr_of_interest,
                                            req.start_index,
                                        );
                                    AddrRsp::encode_extended_into(
                                        req.tsn,
                                        ZDO_STATUS_SUCCESS,
                                        ieee_addr,
                                        req.nwk_addr_of_interest,
                                        num_assoc,
                                        req.start_index,
                                        &page_buf[..page_len],
                                        buf,
                                    )
                                } else {
                                    AddrRsp::encode_basic_into(
                                        req.tsn,
                                        ZDO_STATUS_SUCCESS,
                                        ieee_addr,
                                        req.nwk_addr_of_interest,
                                        buf,
                                    )
                                }
                            },
                        );
                        return Ok((
                            HostEvent::ZdoRequestReplied {
                                src_addr,
                                cluster_id: ZDO_IEEE_ADDR_REQ,
                                tsn: req.tsn,
                            },
                            None,
                        ));
                    }
                }
                Some(ZDO_POWER_DESC_REQ) => {
                    let (tsn, nwk_addr) = parse_power_desc_req(aps_payload)?;
                    if nwk_addr == COORDINATOR_SHORT_ADDR {
                        let rsp_bytes = PowerDescRsp::coordinator(tsn).encode();
                        self.build_zdo_reply_spinel(
                            src_addr,
                            ZDO_POWER_DESC_RSP,
                            now_us,
                            |_, buf| {
                                if buf.len() < rsp_bytes.len() {
                                    return Err(ApsZclError::BufferTooSmall);
                                }
                                buf[..rsp_bytes.len()].copy_from_slice(&rsp_bytes);
                                Ok(rsp_bytes.len())
                            },
                        );
                        return Ok((
                            HostEvent::ZdoRequestReplied {
                                src_addr,
                                cluster_id: ZDO_POWER_DESC_REQ,
                                tsn,
                            },
                            None,
                        ));
                    }
                }
                Some(ZDO_SIMPLE_DESC_REQ) => {
                    let (tsn, nwk_addr, endpoint) = parse_simple_desc_req(aps_payload)?;
                    if nwk_addr == COORDINATOR_SHORT_ADDR {
                        self.build_zdo_reply_spinel(
                            src_addr,
                            ZDO_SIMPLE_DESC_RSP,
                            now_us,
                            |host, buf| {
                                if host.local_endpoints.is_empty() {
                                    let (status, desc_bytes): (u8, &[u8]) = if endpoint == 1 {
                                        (
                                            ZDO_STATUS_SUCCESS,
                                            &SimpleDescriptor::COORDINATOR_EP1_BYTES,
                                        )
                                    } else {
                                        (ZDO_STATUS_INVALID_EP, &[])
                                    };
                                    SimpleDescRsp::encode_into(
                                        tsn,
                                        status,
                                        COORDINATOR_SHORT_ADDR,
                                        desc_bytes,
                                        buf,
                                    )
                                } else if let Some(ep) = host
                                    .local_endpoints
                                    .iter()
                                    .find(|ep| ep.endpoint == endpoint)
                                {
                                    SimpleDescRsp::encode_descriptor_into(
                                        tsn,
                                        ZDO_STATUS_SUCCESS,
                                        COORDINATOR_SHORT_ADDR,
                                        ep.endpoint,
                                        ep.profile_id,
                                        ep.device_id,
                                        ep.device_version,
                                        &ep.in_clusters,
                                        &ep.out_clusters,
                                        buf,
                                    )
                                } else {
                                    SimpleDescRsp::encode_into(
                                        tsn,
                                        ZDO_STATUS_INVALID_EP,
                                        COORDINATOR_SHORT_ADDR,
                                        &[],
                                        buf,
                                    )
                                }
                            },
                        );
                        return Ok((
                            HostEvent::ZdoRequestReplied {
                                src_addr,
                                cluster_id: ZDO_SIMPLE_DESC_REQ,
                                tsn,
                            },
                            None,
                        ));
                    }
                }
                Some(ZDO_MGMT_LQI_REQ) => {
                    let (tsn, start_index) = parse_mgmt_lqi_req(aps_payload)?;
                    let total_clamped = self.neighbors.len().min(u8::MAX as usize) as u8;
                    let start = start_index as usize;
                    let mut entries = [MgmtLqiNeighborEntry {
                        extended_pan_id: 0,
                        extended_addr: 0,
                        network_addr: 0,
                        flags1: 0,
                        flags2: 0,
                        depth: 0,
                        lqi: 0,
                    }; MGMT_LQI_MAX_ENTRIES_PER_RSP];
                    let mut entry_count = 0usize;
                    for n in self
                        .neighbors
                        .iter()
                        .skip(start)
                        .take(MGMT_LQI_MAX_ENTRIES_PER_RSP)
                    {
                        let dev_type: u8 = match n.device_type {
                            DeviceType::Coordinator => 0x00,
                            DeviceType::Router => 0x01,
                            DeviceType::EndDevice => 0x02,
                        };
                        let rx_on: u8 = if self.sleepy_neighbors.contains(&n.short_addr) {
                            0x00
                        } else {
                            0x01
                        };
                        let rel: u8 = if n.device_type == DeviceType::EndDevice {
                            0x01 // Child
                        } else {
                            0x02 // Sibling
                        };
                        let permit_joining: u8 = match n.device_type {
                            DeviceType::EndDevice => 0x00,
                            DeviceType::Router | DeviceType::Coordinator => 0x02,
                        };
                        entries[entry_count] = MgmtLqiNeighborEntry {
                            extended_pan_id: self.config.extended_pan_id,
                            extended_addr: n
                                .ext_addr
                                .or_else(|| self.short_to_ieee.get(&n.short_addr).copied())
                                .unwrap_or(0),
                            network_addr: n.short_addr,
                            flags1: (dev_type & 0x03) | ((rx_on & 0x03) << 2) | ((rel & 0x07) << 4),
                            flags2: permit_joining,
                            depth: 1,
                            lqi: n.lqi,
                        };
                        entry_count += 1;
                    }
                    self.build_zdo_reply_spinel(src_addr, ZDO_MGMT_LQI_RSP, now_us, |_, buf| {
                        MgmtLqiRsp::encode_entries_into(
                            tsn,
                            ZDO_STATUS_SUCCESS,
                            total_clamped,
                            start_index,
                            &entries[..entry_count],
                            buf,
                        )
                    });
                    return Ok((
                        HostEvent::ZdoRequestReplied {
                            src_addr,
                            cluster_id: ZDO_MGMT_LQI_REQ,
                            tsn,
                        },
                        None,
                    ));
                }
                Some(ZDO_MGMT_RTG_REQ) => {
                    let (tsn, start_index) = parse_mgmt_rtg_req(aps_payload)?;
                    let total_entries = self
                        .source_routes
                        .iter_primary()
                        .count()
                        .min(u8::MAX as usize) as u8;
                    let start = usize::from(start_index);
                    let mut entries = [MgmtRtgEntry {
                        destination_addr: 0,
                        status_and_flags: 0,
                        next_hop_addr: 0,
                    }; MGMT_RTG_MAX_ENTRIES_PER_RSP];
                    let mut entry_count = 0usize;
                    for sr in self
                        .source_routes
                        .iter_primary()
                        .skip(start)
                        .take(MGMT_RTG_MAX_ENTRIES_PER_RSP)
                    {
                        entries[entry_count] = MgmtRtgEntry {
                            destination_addr: sr.dst_addr,
                            status_and_flags: 0x00, // ACTIVE
                            next_hop_addr: *sr.relays.last().unwrap_or(&sr.dst_addr),
                        };
                        entry_count += 1;
                    }
                    self.build_zdo_reply_spinel(src_addr, ZDO_MGMT_RTG_RSP, now_us, |_, buf| {
                        MgmtRtgRsp::encode_entries_into(
                            tsn,
                            ZDO_STATUS_SUCCESS,
                            total_entries,
                            start_index,
                            &entries[..entry_count],
                            buf,
                        )
                    });
                    return Ok((
                        HostEvent::ZdoRequestReplied {
                            src_addr,
                            cluster_id: ZDO_MGMT_RTG_REQ,
                            tsn,
                        },
                        None,
                    ));
                }
                _ => {}
            }
        }

        let src_ep = aps.src_endpoint.unwrap_or(0);
        let cluster_id = aps.cluster_id.unwrap_or(0);

        if aps.profile_id == Some(PROFILE_HA) {
            if let Ok((zcl_hdr, _)) = ZclHeader::parse(aps_payload) {
                if zcl_hdr.frame_type == ZclFrameType::Global {
                    if raw_zcl_only {
                        if cluster_id == CLUSTER_ON_OFF && src_ep == 1 {
                            if zcl_hdr.cmd_id == ZCL_CMD_REPORT_ATTRIBUTES {
                                scan_zcl_report_on_off(aps_payload, |on| {
                                    self.shaper.confirm_light_state(src_addr, on, now_us);
                                });
                            } else if zcl_hdr.cmd_id == ZCL_CMD_READ_ATTRIBUTES_RESPONSE {
                                scan_zcl_read_attr_rsp_on_off(aps_payload, |is_on| {
                                    self.shaper.confirm_light_state(src_addr, is_on, now_us);
                                });
                            }
                        }
                    } else if zcl_hdr.cmd_id == ZCL_CMD_REPORT_ATTRIBUTES {
                        match parse_zcl_report_attributes(aps_payload) {
                            Ok((_, reports)) => {
                                if zcl_hdr.manufacturer_code.is_none()
                                    && cluster_id == CLUSTER_ON_OFF
                                    && src_ep == 1
                                {
                                    scan_zcl_report_on_off(aps_payload, |on| {
                                        self.shaper.confirm_light_state(src_addr, on, now_us);
                                    });
                                }
                                let meta = capture_meta.then(|| {
                                    Self::build_rx_aps_meta(nwk_header, aps, aps_payload.to_vec())
                                });
                                return Ok((
                                    HostEvent::AttributeReports {
                                        src_addr,
                                        src_ep,
                                        cluster_id,
                                        reports,
                                    },
                                    meta,
                                ));
                            }
                            Err(ApsZclError::UnsupportedDataType(_)) => {
                                if zcl_hdr.manufacturer_code.is_none()
                                    && cluster_id == CLUSTER_ON_OFF
                                    && src_ep == 1
                                {
                                    scan_zcl_report_on_off(aps_payload, |on| {
                                        self.shaper.confirm_light_state(src_addr, on, now_us);
                                    });
                                }
                            }
                            Err(e) => return Err(e.into()),
                        }
                    } else if zcl_hdr.cmd_id == ZCL_CMD_READ_ATTRIBUTES_RESPONSE {
                        match parse_zcl_read_attributes_response(aps_payload) {
                            Ok((_, records)) => {
                                if zcl_hdr.manufacturer_code.is_none()
                                    && cluster_id == CLUSTER_ON_OFF
                                    && src_ep == 1
                                {
                                    scan_zcl_read_attr_rsp_on_off(aps_payload, |is_on| {
                                        self.shaper.confirm_light_state(src_addr, is_on, now_us);
                                    });
                                }
                                let meta = capture_meta.then(|| {
                                    Self::build_rx_aps_meta(nwk_header, aps, aps_payload.to_vec())
                                });
                                return Ok((
                                    HostEvent::ReadAttributesResponse {
                                        src_addr,
                                        src_ep,
                                        cluster_id,
                                        records,
                                    },
                                    meta,
                                ));
                            }
                            Err(ApsZclError::UnsupportedDataType(_)) => {
                                if zcl_hdr.manufacturer_code.is_none()
                                    && cluster_id == CLUSTER_ON_OFF
                                    && src_ep == 1
                                {
                                    scan_zcl_read_attr_rsp_on_off(aps_payload, |is_on| {
                                        self.shaper.confirm_light_state(src_addr, is_on, now_us);
                                    });
                                }
                            }
                            Err(e) => return Err(e.into()),
                        }
                    }
                }
            }
        }

        let meta = capture_meta.then(|| Self::build_rx_aps_meta(nwk_header, aps, Vec::new()));
        Ok((
            HostEvent::ZclFrame {
                src_addr,
                src_ep,
                cluster_id,
                payload: aps_payload.to_vec(),
            },
            meta,
        ))
    }

    fn collect_assoc_dev_page(&self, target_nwk: u16, start_index: u8) -> (u8, [u16; 20], usize) {
        let mut page = [0u16; 20];
        if target_nwk != COORDINATOR_SHORT_ADDR {
            return (0, page, 0);
        }
        let mut all: Vec<u16> = self.neighbors.iter().map(|n| n.short_addr).collect();
        insertion_sort_by_key(&mut all, |&s| s);
        let num_assoc = all.len().min(u8::MAX as usize) as u8;
        let start = usize::from(start_index);
        let mut count = 0usize;
        for &short in all.iter().skip(start).take(page.len()) {
            page[count] = short;
            count += 1;
        }
        (num_assoc, page, count)
    }

    fn maybe_enqueue_aps_ack(&mut self, src_addr: u16, aps: &ApsHeader, now_us: u64) {
        if aps.ack_request
            && aps.delivery_mode == ApsDeliveryMode::Unicast
            && src_addr != COORDINATOR_SHORT_ADDR
            && src_addr < 0xFFF8
        {
            let mut ack_buf = [0u8; 8];
            let ack_len = build_aps_ack_into(aps, &mut ack_buf);
            if let Ok(ack_spinel) =
                self.build_encrypted_nwk_data_spinel(src_addr, true, &ack_buf[..ack_len])
            {
                self.enqueue_reply_spinel(src_addr, ack_spinel, now_us);
            }
        }
    }

    #[inline(never)]
    fn purge_device_state(&mut self, short_addr: u16, device_ieee: u64) {
        if self.indirect_tx_queue.remove(&device_ieee).is_some() {
            for frame in self.build_src_match_remove_frames(device_ieee) {
                self.immediate_tx.push_back(frame);
            }
        }
        for frame in self.remove_rejoin_poll_aliases_for_ieee(device_ieee) {
            self.immediate_tx.push_back(frame);
        }
        self.pending_rejoin_sleepy.remove(&device_ieee);
        let mapped_short = self
            .devices
            .remove(&device_ieee)
            .and_then(|rec| rec.short_opt());
        if let Some(s) = mapped_short {
            self.addr_table_dirty = true;
            self.short_to_ieee.remove(&s);
            self.source_routes.remove(s);
            self.neighbors.remove(s);
            self.neighbor_link_costs.remove(&s);
            self.end_device_timeouts.remove(&s);
            self.sleepy_neighbors.remove(&s);
            self.aps_dup_table.remove_src(s);
            self.shaper.purge_device(s);
        }
        if mapped_short != Some(short_addr)
            && self
                .short_to_ieee
                .get(&short_addr)
                .is_none_or(|&i| i == device_ieee)
        {
            if self.short_to_ieee.remove(&short_addr).is_some() {
                self.addr_table_dirty = true;
            }
            self.source_routes.remove(short_addr);
            self.neighbors.remove(short_addr);
            self.neighbor_link_costs.remove(&short_addr);
            self.end_device_timeouts.remove(&short_addr);
            self.sleepy_neighbors.remove(&short_addr);
            self.aps_dup_table.remove_src(short_addr);
            self.shaper.purge_device(short_addr);
        }
        if let Some((_, k)) = self.pending_tclk_keys.get_mut(&device_ieee) {
            k.zeroize();
        }
        self.pending_tclk_keys.remove(&device_ieee);
        self.invalidate_tclk_cipher_cache(device_ieee);
        self.remove_end_device_child(device_ieee);
    }

    /// Seed a fallback source route for `child_short` behind `parent_short` by prepending
    /// `parent_short` to `parent_short`'s cached source route (or `[parent_short]` if
    /// `parent_short` is a known 1-hop neighbor router).
    // EDGE-CASE: Fallback source-route seeding from mac.src_short on routed incoming frames and
    // on Update-Device (prepending parent16) so the coordinator can reach a newly joined/roamed
    // child before the parent sends an explicit NWK Route Record.
    fn seed_fallback_source_route_from_parent(
        &mut self,
        parent_short: u16,
        child_short: u16,
        now_us: u64,
    ) {
        if parent_short == COORDINATOR_SHORT_ADDR
            || parent_short >= 0xFFF8
            || child_short == COORDINATOR_SHORT_ADDR
            || child_short >= 0xFFF8
            || parent_short == child_short
        {
            return;
        }
        if let Some(parent_relays) = self.source_routes.get_relays(parent_short) {
            let total = 1 + parent_relays.len();
            if total <= MAX_SOURCE_ROUTE_HOPS && !parent_relays.contains(&child_short) {
                let mut relays = [0u16; MAX_SOURCE_ROUTE_HOPS];
                relays[0] = parent_short;
                relays[1..total].copy_from_slice(parent_relays);
                self.source_routes
                    .insert_slice(child_short, &relays[..total], now_us);
                return;
            }
        }
        if self.neighbors.get(parent_short).is_some() {
            self.source_routes
                .insert_slice(child_short, &[parent_short], now_us);
        }
    }

    /// Process an incoming APS `Update-Device` (`0x06`) command from `parent_short`.
    #[inline(never)]
    /// Clean up coordinator direct-child state when a device joins or rejoins under a remote
    /// router parent (`parent_short != COORDINATOR_SHORT_ADDR`).
    fn handle_direct_child_roamed(
        &mut self,
        parent_short: u16,
        device_short: u16,
        device_ieee: u64,
    ) {
        if parent_short == COORDINATOR_SHORT_ADDR {
            return;
        }
        let was_direct_child = self.remove_end_device_child(device_ieee);
        let mut child_state_changed = was_direct_child;
        if self.indirect_tx_queue.remove(&device_ieee).is_some() {
            if self.indirect_tx_queue.is_empty() {
                self.next_indirect_tx_expiry_us = u64::MAX;
            }
            for frame in self.build_src_match_remove_frames(device_ieee) {
                self.immediate_tx.push_back(frame);
            }
        }
        if device_short != COORDINATOR_SHORT_ADDR && device_short < 0xFFF8 {
            self.source_routes.remove(device_short);
            child_state_changed |= self.sleepy_neighbors.remove(&device_short);
            child_state_changed |= self.end_device_timeouts.remove(&device_short).is_some();
            if was_direct_child {
                self.neighbors.remove(device_short);
                self.neighbor_link_costs.remove(&device_short);
            }
        }
        if child_state_changed {
            self.addr_table_dirty = true;
        }
    }

    pub fn handle_update_device(
        &mut self,
        parent_short: u16,
        upd: UpdateDeviceCommand,
        now_us: u64,
    ) -> Result<HostEvent, HostError> {
        if upd.device_ieee == self.config.ext_addr
            || upd.device_ieee == 0
            || upd.device_ieee == u64::MAX
        {
            return Ok(HostEvent::UpdateDevice {
                parent_short,
                cmd: upd,
            });
        }
        match upd.status {
            UpdateDeviceStatus::DeviceLeft => {
                self.purge_device_state(upd.device_short, upd.device_ieee);
                self.record_tclk_diag(
                    DIAG_DEV_LEAVE,
                    0x02,
                    upd.device_short,
                    (upd.device_ieee & 0xFFFF) as u16,
                    now_us,
                );
                Ok(HostEvent::DeviceLeft {
                    short_addr: upd.device_short,
                    ieee: upd.device_ieee,
                    rejoin: false,
                })
            }
            UpdateDeviceStatus::StandardUnsecuredJoin => {
                self.record_tclk_diag(
                    DIAG_ASSOC_JOIN,
                    0x02,
                    upd.device_short,
                    (upd.device_ieee & 0xFFFF) as u16,
                    now_us,
                );
                if self.is_permit_join_open(now_us)
                    && (!self.join_uses_install_code_key
                        || self.install_code_keys.contains_key(&upd.device_ieee))
                {
                    self.handle_direct_child_roamed(
                        parent_short,
                        upd.device_short,
                        upd.device_ieee,
                    );
                    if upd.device_short != COORDINATOR_SHORT_ADDR && upd.device_short < 0xFFF8 {
                        if !self.bind_short_to_ieee(upd.device_short, upd.device_ieee) {
                            return Ok(HostEvent::UpdateDevice {
                                parent_short,
                                cmd: upd,
                            });
                        }
                        self.seed_fallback_source_route_from_parent(
                            parent_short,
                            upd.device_short,
                            now_us,
                        );
                    }
                    let mut remove_rec = false;
                    if let Some(rec) = self.devices.get_mut(&upd.device_ieee) {
                        if let Some(ref mut k) = rec.link_key {
                            k.zeroize();
                        }
                        rec.link_key = None;
                        rec.incoming_nwk_fc = 0;
                        rec.incoming_aps_fc = 0;
                        rec.flags = 0;
                        remove_rec = rec.is_empty();
                    }
                    if remove_rec {
                        self.devices.remove(&upd.device_ieee);
                    }
                    self.invalidate_tclk_cipher_cache(upd.device_ieee);
                    self.pending_tclk_keys.remove(&upd.device_ieee);
                    self.aps_dup_table.remove_src(upd.device_short);
                    self.shaper.purge_device(upd.device_short);
                    let aps_fc = self.alloc_aps_frame_counter()?;
                    let cmd = TransportKeyCommand {
                        network_key: self.config.network_key,
                        key_seq_num: self.config.network_key_seq_num,
                        dst_ieee: upd.device_ieee,
                        src_ieee: self.config.ext_addr,
                    };
                    let aps_cnt = self.shaper.alloc_aps_counter();
                    let aps_res = if let Some(ic_key) = self.install_code_keys.get(&upd.device_ieee)
                    {
                        build_transport_key_aps(&cmd, aps_cnt, aps_fc, ic_key)
                    } else {
                        build_transport_key_aps_with_cipher(
                            &cmd,
                            aps_cnt,
                            aps_fc,
                            &self.well_known_ktk_cipher,
                        )
                    };
                    let tk_frame = aps_res.map_err(HostError::from).and_then(|aps_bytes| {
                        if parent_short != COORDINATOR_SHORT_ADDR {
                            self.wrap_transport_key_via_router_spinel(
                                parent_short,
                                upd.device_ieee,
                                &aps_bytes,
                            )
                        } else {
                            self.wrap_transport_key_spinel(
                                upd.device_short,
                                upd.device_ieee,
                                &aps_bytes,
                            )
                        }
                    });
                    if let Ok(frame) = tk_frame {
                        if parent_short == COORDINATOR_SHORT_ADDR {
                            self.enqueue_indirect_or_immediate_for_ieee(
                                upd.device_ieee,
                                upd.device_short,
                                frame,
                                now_us,
                            );
                        } else {
                            self.immediate_tx.push_back(frame);
                        }
                    }
                }
                Ok(HostEvent::UpdateDevice {
                    parent_short,
                    cmd: upd,
                })
            }
            UpdateDeviceStatus::StandardSecuredRejoin => {
                // Zigbee PRO r22 §4.6.3.2.2: the device already possesses the active network key
                // and completed a NWK-secured rejoin. Update topology/parent state only without
                // queuing a Transport-Key (Network Key) frame.
                self.handle_direct_child_roamed(parent_short, upd.device_short, upd.device_ieee);
                if upd.device_short != COORDINATOR_SHORT_ADDR && upd.device_short < 0xFFF8 {
                    self.bind_short_to_ieee(upd.device_short, upd.device_ieee);
                    self.seed_fallback_source_route_from_parent(
                        parent_short,
                        upd.device_short,
                        now_us,
                    );
                }
                Ok(HostEvent::UpdateDevice {
                    parent_short,
                    cmd: upd,
                })
            }
            UpdateDeviceStatus::TrustCenterRejoin => {
                let is_known = self.device_custom_link_key_ref(upd.device_ieee).is_some();
                if is_known
                    || (self.is_permit_join_open(now_us) && !self.join_uses_install_code_key)
                {
                    self.handle_direct_child_roamed(
                        parent_short,
                        upd.device_short,
                        upd.device_ieee,
                    );
                    if upd.device_short != COORDINATOR_SHORT_ADDR && upd.device_short < 0xFFF8 {
                        if !self.bind_short_to_ieee(upd.device_short, upd.device_ieee) {
                            return Ok(HostEvent::UpdateDevice {
                                parent_short,
                                cmd: upd,
                            });
                        }
                        self.seed_fallback_source_route_from_parent(
                            parent_short,
                            upd.device_short,
                            now_us,
                        );
                    }
                    if let Some(rec) = self.devices.get_mut(&upd.device_ieee) {
                        rec.flags &= !DEV_FLAG_SENT_EXT_NONCE;
                    }
                    let aps_fc = self.alloc_aps_frame_counter()?;
                    let cmd = TransportKeyCommand {
                        network_key: self.config.network_key,
                        key_seq_num: self.config.network_key_seq_num,
                        dst_ieee: upd.device_ieee,
                        src_ieee: self.config.ext_addr,
                    };
                    let aps_cnt = self.shaper.alloc_aps_counter();
                    let aps_res = if let Some(custom_key) =
                        self.device_custom_link_key_ref(upd.device_ieee)
                    {
                        build_transport_key_aps(&cmd, aps_cnt, aps_fc, custom_key)
                    } else {
                        build_transport_key_aps_with_cipher(
                            &cmd,
                            aps_cnt,
                            aps_fc,
                            &self.well_known_ktk_cipher,
                        )
                    };
                    let tk_frame = aps_res.map_err(HostError::from).and_then(|aps_bytes| {
                        if parent_short != COORDINATOR_SHORT_ADDR {
                            self.wrap_transport_key_via_router_spinel(
                                parent_short,
                                upd.device_ieee,
                                &aps_bytes,
                            )
                        } else {
                            self.wrap_transport_key_spinel(
                                upd.device_short,
                                upd.device_ieee,
                                &aps_bytes,
                            )
                        }
                    });
                    if let Ok(frame) = tk_frame {
                        if parent_short == COORDINATOR_SHORT_ADDR {
                            self.enqueue_indirect_or_immediate_for_ieee(
                                upd.device_ieee,
                                upd.device_short,
                                frame,
                                now_us,
                            );
                        } else {
                            self.immediate_tx.push_back(frame);
                        }
                    }
                }
                Ok(HostEvent::UpdateDevice {
                    parent_short,
                    cmd: upd,
                })
            }
        }
    }

    #[inline(never)]
    fn build_groupcast_on_off_spinel_into(
        &mut self,
        group_id: u16,
        on: bool,
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        let tsn = self.shaper.alloc_zcl_tsn();
        let cmd = if on { OnOffCmd::On } else { OnOffCmd::Off };
        let aps_cnt = self.shaper.alloc_aps_counter();

        let mut aps_buf = [0u8; 16];
        let aps_hdr = ApsHeader::groupcast_ha(group_id, 1, CLUSTER_ON_OFF, aps_cnt);
        let aps_len = aps_hdr.try_encode_into(&mut aps_buf)?;
        let zcl_len =
            ZclHeader::cluster_cmd(tsn, cmd as u8).try_encode_into(&mut aps_buf[aps_len..])?;

        // Zigbee PRO APS Groupcast uses NWK broadcast to 0xFFFD (all RxOnWhenIdle devices)
        // and MAC broadcast 0xFFFF (no MAC ACK).
        self.build_encrypted_nwk_data_spinel_into(
            NWK_BROADCAST_RX_ON_IDLE,
            false,
            &aps_buf[..aps_len + zcl_len],
            out,
        )
    }

    #[inline(never)]
    fn build_groupcast_zcl_spinel_into(
        &mut self,
        group_id: u16,
        src_ep: u8,
        cmd: &CoalescedZclCmd,
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        let tsn = self.shaper.alloc_zcl_tsn();
        let aps_cnt = self.shaper.alloc_aps_counter();

        let mut aps_buf = [0u8; 24];
        let aps_hdr = ApsHeader::groupcast_ha(group_id, src_ep, cmd.cluster_id, aps_cnt);
        let aps_len = aps_hdr.try_encode_into(&mut aps_buf)?;
        // ZCL §2.5.12.2: Groupcast commands MUST set disable_default_response = true.
        let zcl_len =
            ZclHeader::cluster_cmd(tsn, cmd.cmd_id).try_encode_into(&mut aps_buf[aps_len..])?;
        let body = cmd.payload_slice();
        let total = aps_len + zcl_len + body.len();
        if total > aps_buf.len() {
            return Err(HostError::Frame(FrameError::BufferTooSmall));
        }
        aps_buf[aps_len + zcl_len..total].copy_from_slice(body);

        self.build_encrypted_nwk_data_spinel_into(
            NWK_BROADCAST_RX_ON_IDLE,
            false,
            &aps_buf[..total],
            out,
        )
    }

    #[inline(never)]
    fn build_in_flight_unicast_spinel_into(
        &mut self,
        dst_addr: u16,
        aps_counter: u8,
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        let Some(tx) = self.shaper.get_in_flight(dst_addr, aps_counter) else {
            return Err(HostError::Frame(FrameError::TooShort));
        };
        let mut aps_hdr =
            ApsHeader::unicast_ha(tx.dst_ep, tx.src_ep, tx.cluster_id, tx.aps_counter, true);
        aps_hdr.profile_id = Some(tx.profile_id);
        let mut aps_hdr_buf = [0u8; 9];
        let aps_len = aps_hdr.try_encode_into(&mut aps_hdr_buf)?;
        let payload = tx.payload.as_slice();

        let nwk_seq = self.nwk_seq;
        self.nwk_seq = self.nwk_seq.wrapping_add(1);
        let nwk_fc = self.nwk_frame_counter;
        self.nwk_frame_counter = self
            .nwk_frame_counter
            .checked_add(1)
            .ok_or(NwkError::FrameCounterExhausted)?;

        let sr_relays = self.source_routes.get_relays(dst_addr);
        let mut nwk_fcf = NwkFrameControl::data_secured();
        if sr_relays.is_some() {
            nwk_fcf.source_route = true;
            nwk_fcf.discover_route = NwkDiscoverRoute::Suppress;
        }

        let mac_dst = if let Some(relays) = sr_relays {
            *relays.last().unwrap_or(&dst_addr)
        } else {
            dst_addr
        };

        let nwk_hdr = NwkHeader {
            frame_ctrl: nwk_fcf,
            dst_addr,
            src_addr: COORDINATOR_SHORT_ADDR,
            radius: 30,
            seq_num: nwk_seq,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        // EDGE-CASE: Only omit extended_nonce on unicast to an established next-hop
        // (has_nwk_fc && sent_ext_nonce); initial/unestablished peers always receive the full
        // 8-byte source_ieee.
        let use_compact =
            self.config.compact_unicast_nonce && self.is_established_next_hop(mac_dst);
        let aux = if use_compact {
            NwkAuxSecHeader::network_key_compact(
                nwk_fc,
                self.config.ext_addr,
                self.config.network_key_seq_num,
            )
        } else {
            NwkAuxSecHeader::network_key(
                nwk_fc,
                self.config.ext_addr,
                self.config.network_key_seq_num,
            )
        };
        let sr_arg = sr_relays.map(|relays| ((relays.len() - 1) as u8, relays));

        let mut nwk_buf = [0u8; MAX_PSDU_LEN];
        let nwk_len = encrypt_nwk_frame_with_relays_parts_into(
            &nwk_hdr,
            sr_arg,
            &aux,
            &aps_hdr_buf[..aps_len],
            payload,
            &self.nwk_cipher,
            &mut nwk_buf,
        )?;
        let total_len = self.wrap_mac_data_spinel_into(mac_dst, true, &nwk_buf[..nwk_len], out)?;
        if !use_compact {
            self.mark_sent_ext_nonce_short(mac_dst);
        }
        Ok(total_len)
    }

    #[inline(never)]
    fn build_broadcast_spinel_into(
        &mut self,
        bcast: &BroadcastTx,
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        let mut nwk_fcf = if bcast.is_nwk_command {
            NwkFrameControl::command_secured()
        } else {
            NwkFrameControl::data_secured()
        };
        nwk_fcf.discover_route = NwkDiscoverRoute::Suppress;
        let nwk_hdr = NwkHeader {
            frame_ctrl: nwk_fcf,
            dst_addr: bcast.dst_addr,
            src_addr: COORDINATOR_SHORT_ADDR,
            radius: if bcast.radius == 0 { 30 } else { bcast.radius },
            seq_num: self.alloc_nwk_seq(),
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(
            self.alloc_nwk_frame_counter()?,
            self.config.ext_addr,
            self.config.network_key_seq_num,
        );
        let mut nwk_buf = [0u8; MAX_PSDU_LEN];
        let nwk_len = encrypt_nwk_frame_into(
            &nwk_hdr,
            &aux,
            &bcast.payload,
            &self.nwk_cipher,
            &mut nwk_buf,
        )?;
        self.wrap_mac_data_spinel_into(MAC_BROADCAST_ADDR, false, &nwk_buf[..nwk_len], out)
    }

    fn build_encrypted_nwk_data_spinel_into(
        &mut self,
        nwk_dst: u16,
        is_unicast: bool,
        aps_payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        self.build_encrypted_nwk_data_spinel_with_ieee_into(
            nwk_dst,
            None,
            None,
            is_unicast,
            aps_payload,
            out,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build_encrypted_nwk_data_spinel_with_ieee_into(
        &mut self,
        nwk_dst: u16,
        dst_ieee: Option<u64>,
        src_ieee: Option<u64>,
        is_unicast: bool,
        aps_payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        let nwk_seq = self.alloc_nwk_seq();
        let nwk_fc = self.alloc_nwk_frame_counter()?;

        let sr_relays = if is_unicast {
            self.source_routes.get_relays(nwk_dst)
        } else {
            None
        };
        let mut nwk_fcf = NwkFrameControl::data_secured();
        nwk_fcf.source_route = sr_relays.is_some();
        nwk_fcf.dst_ieee = dst_ieee.is_some();
        nwk_fcf.src_ieee = src_ieee.is_some();
        if !is_unicast || sr_relays.is_some() {
            nwk_fcf.discover_route = NwkDiscoverRoute::Suppress;
        }

        let mac_dst = if !is_unicast {
            MAC_BROADCAST_ADDR
        } else if let Some(relays) = sr_relays {
            *relays.last().unwrap_or(&nwk_dst)
        } else {
            nwk_dst
        };

        let nwk_hdr = NwkHeader {
            frame_ctrl: nwk_fcf,
            dst_addr: nwk_dst,
            src_addr: COORDINATOR_SHORT_ADDR,
            radius: 30,
            seq_num: nwk_seq,
            dst_ieee,
            src_ieee,
            multicast_ctrl: None,
            source_route: None,
        };
        // EDGE-CASE: Only omit extended_nonce on unicast to an established next-hop
        // (has_nwk_fc && sent_ext_nonce); initial/unestablished peers always receive the full
        // 8-byte source_ieee.
        let use_compact = self.config.compact_unicast_nonce
            && is_unicast
            && self.is_established_next_hop(mac_dst);
        let aux = if use_compact {
            NwkAuxSecHeader::network_key_compact(
                nwk_fc,
                self.config.ext_addr,
                self.config.network_key_seq_num,
            )
        } else {
            NwkAuxSecHeader::network_key(
                nwk_fc,
                self.config.ext_addr,
                self.config.network_key_seq_num,
            )
        };
        let sr_arg = sr_relays.map(|relays| ((relays.len() - 1) as u8, relays));

        let mut nwk_buf = [0u8; MAX_PSDU_LEN];
        let nwk_len = encrypt_nwk_frame_with_relays_parts_into(
            &nwk_hdr,
            sr_arg,
            &aux,
            aps_payload,
            &[],
            &self.nwk_cipher,
            &mut nwk_buf,
        )?;
        let total_len =
            self.wrap_mac_data_spinel_into(mac_dst, is_unicast, &nwk_buf[..nwk_len], out)?;
        if is_unicast && !use_compact {
            self.mark_sent_ext_nonce_short(mac_dst);
        }
        Ok(total_len)
    }

    fn build_encrypted_nwk_data_spinel(
        &mut self,
        nwk_dst: u16,
        is_unicast: bool,
        aps_payload: &[u8],
    ) -> Result<Vec<u8>, HostError> {
        let mut buf = [0u8; 3 + MAX_PSDU_LEN];
        let len =
            self.build_encrypted_nwk_data_spinel_into(nwk_dst, is_unicast, aps_payload, &mut buf)?;
        Ok(buf[..len].to_vec())
    }

    fn build_encrypted_nwk_data_spinel_with_ieee(
        &mut self,
        nwk_dst: u16,
        dst_ieee: Option<u64>,
        src_ieee: Option<u64>,
        is_unicast: bool,
        aps_payload: &[u8],
    ) -> Result<Vec<u8>, HostError> {
        let mut buf = [0u8; 3 + MAX_PSDU_LEN];
        let len = self.build_encrypted_nwk_data_spinel_with_ieee_into(
            nwk_dst,
            dst_ieee,
            src_ieee,
            is_unicast,
            aps_payload,
            &mut buf,
        )?;
        Ok(buf[..len].to_vec())
    }

    #[inline(never)]
    fn build_unsecured_nwk_rejoin_response_spinel(
        &mut self,
        nwk_dst: u16,
        mac_dst: u16,
        dst_ieee: u64,
        nwk_cmd_payload: &[u8],
    ) -> Result<Vec<u8>, HostError> {
        let nwk_seq = self.alloc_nwk_seq();
        let mut nwk_fcf = NwkFrameControl::command_secured();
        nwk_fcf.security = false;
        nwk_fcf.dst_ieee = true;
        nwk_fcf.src_ieee = true;
        let nwk_hdr = NwkHeader {
            frame_ctrl: nwk_fcf,
            dst_addr: nwk_dst,
            src_addr: COORDINATOR_SHORT_ADDR,
            radius: 30,
            seq_num: nwk_seq,
            dst_ieee: Some(dst_ieee),
            src_ieee: Some(self.config.ext_addr),
            multicast_ctrl: None,
            source_route: None,
        };
        let mut nwk_buf = [0u8; MAX_PSDU_LEN];
        let hdr_len = nwk_hdr.encoded_len();
        let total = hdr_len + nwk_cmd_payload.len();
        if total > MAX_PSDU_LEN {
            return Err(HostError::Frame(FrameError::BufferTooSmall));
        }
        nwk_hdr.try_encode_into(&mut nwk_buf[..hdr_len])?;
        nwk_buf[hdr_len..total].copy_from_slice(nwk_cmd_payload);
        self.wrap_mac_data_spinel(mac_dst, true, &nwk_buf[..total])
    }

    #[inline(never)]
    fn build_encrypted_nwk_rejoin_response_spinel(
        &mut self,
        nwk_dst: u16,
        mac_dst: u16,
        dst_ieee: u64,
        nwk_cmd_payload: &[u8],
    ) -> Result<Vec<u8>, HostError> {
        let nwk_seq = self.alloc_nwk_seq();
        let nwk_fc = self.alloc_nwk_frame_counter()?;
        let mut nwk_fcf = NwkFrameControl::command_secured();
        nwk_fcf.dst_ieee = true;
        nwk_fcf.src_ieee = true;
        let nwk_hdr = NwkHeader {
            frame_ctrl: nwk_fcf,
            dst_addr: nwk_dst,
            src_addr: COORDINATOR_SHORT_ADDR,
            radius: 30,
            seq_num: nwk_seq,
            dst_ieee: Some(dst_ieee),
            src_ieee: Some(self.config.ext_addr),
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(
            nwk_fc,
            self.config.ext_addr,
            self.config.network_key_seq_num,
        );
        let mut nwk_buf = [0u8; MAX_PSDU_LEN];
        let nwk_len = encrypt_nwk_frame_into(
            &nwk_hdr,
            &aux,
            nwk_cmd_payload,
            &self.nwk_cipher,
            &mut nwk_buf,
        )?;
        self.wrap_mac_data_spinel(mac_dst, true, &nwk_buf[..nwk_len])
    }

    #[inline(never)]
    fn build_encrypted_nwk_command_spinel(
        &mut self,
        nwk_dst: u16,
        mac_dst: u16,
        nwk_cmd_payload: &[u8],
    ) -> Result<Vec<u8>, HostError> {
        let nwk_seq = self.alloc_nwk_seq();
        let nwk_fc = self.alloc_nwk_frame_counter()?;
        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::command_secured(),
            dst_addr: nwk_dst,
            src_addr: COORDINATOR_SHORT_ADDR,
            radius: 30,
            seq_num: nwk_seq,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(
            nwk_fc,
            self.config.ext_addr,
            self.config.network_key_seq_num,
        );
        let mut nwk_buf = [0u8; MAX_PSDU_LEN];
        let nwk_len = encrypt_nwk_frame_into(
            &nwk_hdr,
            &aux,
            nwk_cmd_payload,
            &self.nwk_cipher,
            &mut nwk_buf,
        )?;
        self.wrap_mac_data_spinel(mac_dst, true, &nwk_buf[..nwk_len])
    }

    #[inline(never)]
    fn build_association_response_spinel(
        &mut self,
        dst_ieee: u64,
        assigned_short: u16,
        status: u8,
    ) -> Result<Vec<u8>, HostError> {
        let short_le = assigned_short.to_le_bytes();
        let payload = [
            MAC_CMD_ASSOCIATION_RESPONSE,
            short_le[0],
            short_le[1],
            status,
        ];
        let builder = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::MacCommand,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Extended,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(self.alloc_mac_seq()),
            dst_pan_id: Some(self.config.pan_id),
            dst_addr: Addr::Extended(dst_ieee),
            src_pan_id: None,
            src_addr: Addr::Extended(self.config.ext_addr),
            aux_security: None,
            header_ies: &[],
            payload: &payload,
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let len = build_frame(&builder, &mut psdu)?;
        Ok(self.encode_spinel_set(SpinelProp::StreamRaw, &psdu[..len]))
    }

    fn alloc_router_short_addr(&mut self) -> Option<u16> {
        const MAX_ROUTER_ADDRS: usize = (0xFFF0 - 0x1000) + 1;
        for _ in 0..MAX_ROUTER_ADDRS {
            let candidate = self.next_router_short;
            self.next_router_short = if self.next_router_short >= 0xFFF0 {
                0x1000
            } else {
                self.next_router_short.wrapping_add(1)
            };
            if candidate != COORDINATOR_SHORT_ADDR
                && candidate < 0xFFF8
                && !self.short_to_ieee.contains_key(&candidate)
                && !self.rejoin_poll_aliases.contains_key(&candidate)
            {
                return Some(candidate);
            }
        }
        None
    }

    #[inline(never)]
    fn build_beacon_spinel(
        &mut self,
        beacon: &ZigbeeBeaconPayload,
        now_us: u64,
    ) -> Result<Vec<u8>, HostError> {
        let zigbee_payload = encode_zigbee_beacon_payload(beacon);
        let assoc_permit = self.is_permit_join_open(now_us);
        // Superframe Spec: BO=15, SO=15, FinalCAP=15, PAN Coordinator=1 (bit 14), AssocPermit (bit 15)
        let superframe: u16 = 0x0FFF | (1 << 14) | ((assoc_permit as u16) << 15);

        let mut mac_payload = [0u8; 19];
        mac_payload[0..2].copy_from_slice(&superframe.to_le_bytes());
        mac_payload[2] = 0x00; // GTS spec
        mac_payload[3] = 0x00; // Pending address spec
        mac_payload[4..19].copy_from_slice(&zigbee_payload);

        let builder = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Beacon,
                security_enabled: false,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: false,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::None,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(self.alloc_mac_seq()),
            dst_pan_id: None,
            dst_addr: Addr::None,
            src_pan_id: Some(self.config.pan_id),
            src_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
            aux_security: None,
            header_ies: &[],
            payload: &mac_payload,
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let len = build_frame(&builder, &mut psdu)?;
        Ok(self.encode_spinel_set(SpinelProp::StreamRaw, &psdu[..len]))
    }

    /// Encode an IEEE 802.15.4 Inter-PAN / Touchlink (`13-0402` §10.2.1) Data frame directly
    /// into a Spinel `IID 1` `PropValueSet(StreamRaw)` slice `out`, returning total bytes written.
    #[allow(clippy::too_many_arguments)]
    pub fn build_interpan_spinel_into(
        &mut self,
        dst_pan_id: u16,
        dst_addr_mode: u8,
        dst_addr: [u8; 8],
        cluster_id: u16,
        profile_id: u16,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        if out.len() < 3 {
            return Err(HostError::Frame(FrameError::BufferTooSmall));
        }

        let (mac_dst_mode, mac_dst_addr, ack_request, aps_delivery, group_id) = match dst_addr_mode
        {
            0x03 => (
                AddrMode::Extended,
                Addr::Extended(u64::from_le_bytes(dst_addr)),
                true,
                ApsDeliveryMode::Unicast,
                None,
            ),
            0x02 => {
                let short = u16::from_le_bytes([dst_addr[0], dst_addr[1]]);
                let is_unicast = short < 0xFFF8;
                (
                    AddrMode::Short,
                    Addr::Short(short),
                    is_unicast,
                    if is_unicast {
                        ApsDeliveryMode::Unicast
                    } else {
                        ApsDeliveryMode::Broadcast
                    },
                    None,
                )
            }
            0x01 => {
                let gid = u16::from_le_bytes([dst_addr[0], dst_addr[1]]);
                (
                    AddrMode::Short,
                    Addr::Short(MAC_BROADCAST_ADDR),
                    false,
                    ApsDeliveryMode::Group,
                    Some(gid),
                )
            }
            _ => (
                AddrMode::Short,
                Addr::Short(MAC_BROADCAST_ADDR),
                false,
                ApsDeliveryMode::Broadcast,
                None,
            ),
        };

        let aps = ApsHeader::interpan(aps_delivery, group_id, cluster_id, profile_id);
        let aps_len = aps.encoded_len();
        let mac_payload_len = NWK_INTERPAN_FCF.len() + aps_len + payload.len();
        if mac_payload_len > MAX_PSDU_LEN {
            return Err(HostError::Frame(FrameError::BufferTooSmall));
        }
        let mut mac_payload = [0u8; MAX_PSDU_LEN];
        mac_payload[..2].copy_from_slice(&NWK_INTERPAN_FCF);
        let written_aps = aps.try_encode_into(&mut mac_payload[2..])?;
        mac_payload[2 + written_aps..2 + written_aps + payload.len()].copy_from_slice(payload);

        let tid = self.alloc_spinel_tid();
        let mac_seq = self.alloc_mac_seq();
        let builder = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request,
                pan_id_compression: false,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: mac_dst_mode,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(mac_seq),
            dst_pan_id: Some(dst_pan_id),
            dst_addr: mac_dst_addr,
            src_pan_id: Some(self.config.pan_id),
            src_addr: Addr::Extended(self.config.ext_addr),
            aux_security: None,
            header_ies: &[],
            payload: &mac_payload[..mac_payload_len],
        };
        let psdu_len = build_frame(&builder, &mut out[3..])?;
        out[0] = SpinelHeader::new(Iid::Zigbee, tid).to_byte();
        out[1] = SpinelCmd::PropValueSet as u8;
        out[2] = SpinelProp::StreamRaw.to_u32() as u8;
        Ok(3 + psdu_len)
    }

    /// Encode an IEEE 802.15.4 Data frame directly into a Spinel `IID 1` `PropValueSet(StreamRaw)`
    /// slice `out`, returning the total Spinel frame length written without heap allocation.
    fn wrap_mac_data_spinel_into(
        &mut self,
        mac_dst: u16,
        ack_request: bool,
        nwk_frame: &[u8],
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        // MAC header (FCF 2 + seq 1 + dst_pan 2 + dst_short 2 + src_short 2 = 9) + FCS (2) = 11.
        let psdu_cap = nwk_frame.len() + 11;
        if psdu_cap > MAX_PSDU_LEN || out.len() < 3 + psdu_cap {
            return Err(HostError::Frame(FrameError::BufferTooSmall));
        }
        let ack_request = ack_request && mac_dst < 0xFFF8;
        let tid = self.alloc_spinel_tid();
        let mac_seq = self.alloc_mac_seq();
        let frame_pending = self
            .short_to_ieee
            .get(&mac_dst)
            .or_else(|| self.rejoin_poll_aliases.get(&mac_dst))
            .is_some_and(|ieee| self.indirect_tx_len(*ieee) > 0);
        let builder = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending,
                ack_request,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(mac_seq),
            dst_pan_id: Some(self.config.pan_id),
            dst_addr: Addr::Short(mac_dst),
            src_pan_id: None,
            src_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
            aux_security: None,
            header_ies: &[],
            payload: nwk_frame,
        };
        // Spinel header (1B) + PropValueSet (1B: 3) + StreamRaw (1B: 113) = 3B prefix.
        out[0] = SpinelHeader::new(Iid::Zigbee, tid).to_byte();
        out[1] = SpinelCmd::PropValueSet as u8;
        out[2] = SpinelProp::StreamRaw.to_u32() as u8;
        let psdu_len = build_frame(&builder, &mut out[3..])?;
        Ok(3 + psdu_len)
    }

    /// Encode an IEEE 802.15.4 Data frame directly into a Spinel `IID 1` `PropValueSet(StreamRaw)`
    /// `Vec<u8>`, avoiding an intermediate `psdu` stack buffer and copy.
    fn wrap_mac_data_spinel(
        &mut self,
        mac_dst: u16,
        ack_request: bool,
        nwk_frame: &[u8],
    ) -> Result<Vec<u8>, HostError> {
        let psdu_cap = nwk_frame.len() + 11;
        if psdu_cap > MAX_PSDU_LEN {
            return Err(HostError::Frame(FrameError::BufferTooSmall));
        }
        let mut out = vec![0u8; 3 + psdu_cap];
        let len = self.wrap_mac_data_spinel_into(mac_dst, ack_request, nwk_frame, &mut out)?;
        out.truncate(len);
        Ok(out)
    }

    fn encode_spinel_cmd(&mut self, cmd: SpinelCmd, prop: SpinelProp, payload: &[u8]) -> Vec<u8> {
        let tid = self.alloc_spinel_tid();
        let frame = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, tid),
            cmd,
            prop: Some(prop),
            payload,
        };
        let mut out = vec![0u8; payload.len() + 16];
        let Ok(len) = encode_spinel_frame(&frame, &mut out) else {
            panic!("spinel buffer sized");
        };
        out.truncate(len);
        out
    }

    #[inline]
    fn encode_spinel_set(&mut self, prop: SpinelProp, payload: &[u8]) -> Vec<u8> {
        self.encode_spinel_cmd(SpinelCmd::PropValueSet, prop, payload)
    }

    #[inline]
    fn encode_spinel_insert(&mut self, prop: SpinelProp, payload: &[u8]) -> Vec<u8> {
        self.encode_spinel_cmd(SpinelCmd::PropValueInsert, prop, payload)
    }

    #[inline]
    fn encode_spinel_remove(&mut self, prop: SpinelProp, payload: &[u8]) -> Vec<u8> {
        self.encode_spinel_cmd(SpinelCmd::PropValueRemove, prop, payload)
    }

    fn alloc_spinel_tid(&mut self) -> u8 {
        let t = self.spinel_tid;
        self.spinel_tid = (self.spinel_tid % 15) + 1;
        t
    }

    fn alloc_mac_seq(&mut self) -> u8 {
        let s = self.mac_seq;
        self.mac_seq = self.mac_seq.wrapping_add(1);
        s
    }

    fn alloc_nwk_seq(&mut self) -> u8 {
        let s = self.nwk_seq;
        self.nwk_seq = self.nwk_seq.wrapping_add(1);
        s
    }

    fn alloc_nwk_frame_counter(&mut self) -> Result<u32, NwkError> {
        let fc = self.nwk_frame_counter;
        self.nwk_frame_counter = self
            .nwk_frame_counter
            .checked_add(1)
            .ok_or(NwkError::FrameCounterExhausted)?;
        Ok(fc)
    }

    fn alloc_aps_frame_counter(&mut self) -> Result<u32, NwkError> {
        let fc = self.aps_frame_counter;
        self.aps_frame_counter = self
            .aps_frame_counter
            .checked_add(1)
            .ok_or(NwkError::FrameCounterExhausted)?;
        Ok(fc)
    }
}
