//! `ZigbeeHost` Coordinator State Machine, organized to mirror the official Zigbee
//! specifications (`specs/INDEX.md`):
//! - `annex_d_mac` — `05-3474-23` Annex D + IEEE 802.15.4 MAC commands & indirect TX queue.
//! - `ch2_aps` — `05-3474-23` §2.2 APS Data/ACK, §2.4–2.5 ZDP/ZDO (`zdp_zdo`), and
//!   `13-0402-13` §8.7–8.8 / `07-5123` Ch 13 Inter-PAN Touchlink (`touchlink`).
//! - `ch3_nwk` — `05-3474-23` §3.2–3.4 NWK framing/leave/rejoin, §3.6.3 `routing`,
//!   §3.6.5 `broadcast`, and §3.6.11 `child_aging`.
//! - `ch4_security` — `05-3474-23` §4.3–4.7 & `13-0402-13` §10 Trust Center / TCLK / install codes.
//! - `zgp_14_0563` — `14-0563-19` Zigbee Green Power GPDF RX.
//! - `persist_snapshot` — Coordinator snapshot export/restore & device table persistence.

mod annex_d_mac;
mod ch2_aps;
mod ch3_nwk;
mod ch4_security;
mod persist_snapshot;
mod zgp_14_0563;

use alloc::collections::{BTreeSet, VecDeque};
use alloc::vec;
use alloc::vec::Vec;

use ieee802154_core::aes_ccm::Aes128;
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameError, FrameType,
    FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelError, SpinelFrame,
    SpinelHeader, SpinelProp,
};
use zeroize::Zeroize;

use self::annex_d_mac::IndirectTxEntry;
use self::ch3_nwk::routing::{lqi_to_link_cost, RouteDiscoveryTable};
use self::ch4_security::{TclkDiagEvent, TCLK_DIAG_RING_CAP};
use crate::aps_zcl::{
    build_zdo_mgmt_permit_joining_req, ApsDeliveryMode, ApsDupTable, ApsHeader, ApsZclError,
    AttributeReport, DeviceAnnce, ReadAttributeStatusRecord, UpdateDeviceCommand, APS_DUP_TTL_US,
    ZDO_CLUSTER_MGMT_PERMIT_JOINING_REQ, ZIGBEE_ALLIANCE_09_KEY, ZIGBEE_ALLIANCE_09_KEY_LOAD_KEY,
    ZIGBEE_ALLIANCE_09_KEY_TRANSPORT_KEY,
};
use crate::fxhash::FxHashMap;
use crate::nwk::{
    is_green_power_nwk_fcf, is_interpan_nwk_fcf, NeighborEntry, NeighborTable, NwkError,
    SourceRouteCache, ZigbeeBeaconPayload, MAX_END_DEVICE_CHILDREN, NWK_BROADCAST_ROUTERS,
};
use crate::storm_shaper::{
    CoalescedZclCmd, HostScheduledTx, StormShaper, StormShaperConfig, StormShaperStats,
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

/// APS metadata captured directly from the single-pass NWK/APS RX decryption in
/// [`ZigbeeHost::handle_mac_psdu_rx_with_meta`], avoiding duplicate NWK decryption in `zigbee-ncp`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RxApsMeta {
    pub dst_endpoint: u8,
    pub group_id: u16,
    pub was_broadcast: bool,
    pub raw_zcl: Vec<u8>,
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

    /// Borrow the pre-expanded AES-128 NWK key cipher.
    pub fn nwk_cipher(&self) -> &Aes128 {
        &self.nwk_cipher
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

    /// Return `true` if Permit-Join is currently open at `now_us`.
    pub fn is_permit_join_open(&self, now_us: u64) -> bool {
        match self.permit_join_until_us {
            None => false,
            Some(u64::MAX) => true,
            Some(until) => now_us < until,
        }
    }

    fn upsert_neighbor(&mut self, entry: NeighborEntry) {
        if let Some(evicted) = self.neighbors.upsert(entry) {
            self.neighbor_link_costs.remove(&evicted);
        }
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
                self.handle_mac_command_rx(&mac, rx_lqi, incoming_cost, lqi, now_us)
            }
            FrameType::Data => {
                // Inter-PAN / Touchlink (13-0402 §8.7-8.8) and Zigbee Green Power (14-0563) frames
                // carry unencrypted stub NWK headers and may arrive on broadcast PAN 0xFFFF or
                // the coordinator's own PAN. Handle them before normal NWK echo/decrypt paths.
                if mac.prefix.dst_pan_id == Some(MAC_BROADCAST_ADDR)
                    || mac.prefix.dst_pan_id == Some(self.config.pan_id)
                {
                    if is_interpan_nwk_fcf(mac.payload) {
                        return self.handle_interpan_rx(&mac);
                    }
                    if is_green_power_nwk_fcf(mac.payload) {
                        return self.handle_green_power_rx(&mac);
                    }
                }
                self.handle_nwk_data_frame_rx(
                    &mac,
                    rx_lqi,
                    incoming_cost,
                    lqi,
                    now_us,
                    capture_meta,
                    raw_zcl_only,
                )
            }
            other => Ok((HostEvent::IgnoredMacFrame(other), None)),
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
