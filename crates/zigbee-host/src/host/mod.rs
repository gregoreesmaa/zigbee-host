//! `ZigbeeHost` Coordinator State Machine, organized into one top-level module per official
//! specification (`specs/INDEX.md`):
//! - `zigbee_pro_05_3474` — `05-3474-23` Rev 23.1 (`ch2_aps`, `ch3_nwk`, `ch4_security`,
//!   `annex_d_mac`).
//! - `bdb_13_0402` — `13-0402-13` Base Device Behavior (`sec8_touchlink`, `sec10_tclk`).
//! - `zgp_14_0563` — `14-0563-19` Green Power Basic v1.1.2 (GP stub & proxy integration).
//! - `zcl_07_5123` — `07-5123-08` Zigbee Cluster Library Rev 8 (Ch 2 / Ch 3–5 helpers).
//! - `spinel_rcp` — `draft-rquattle-spinel-unified-00` + `openthread-spinel.h` (`IID 1`
//!   `STREAM_RAW`, `MAC_SRC_MATCH`, Spinel RX/TX framing glue).
//! - `persist_snapshot` — Coordinator snapshot export/restore & device table persistence.

mod bdb_13_0402;
mod persist_snapshot;
mod spinel_rcp;
mod zcl_07_5123;
mod zgp_14_0563;
mod zigbee_pro_05_3474;

use alloc::boxed::Box;
use alloc::collections::{BTreeSet, VecDeque};
use alloc::vec::Vec;

use ieee802154_core::aes_ccm::Aes128;
use ieee802154_core::frame::{parse_frame, FrameError, FrameType, MAX_PSDU_LEN};
use ieee802154_core::spinel::{Iid, SpinelCmd, SpinelError, SpinelProp};
use zeroize::{Zeroize, Zeroizing};

use self::bdb_13_0402::sec10_tclk::{TclkDiagEvent, TCLK_CIPHER_CACHE_CAP, TCLK_DIAG_RING_CAP};
use self::zigbee_pro_05_3474::annex_d_mac::IndirectTxEntry;
use self::zigbee_pro_05_3474::ch3_nwk::routing::{lqi_to_link_cost, RouteDiscoveryTable};
use crate::aps_zcl::{
    build_zdo_mgmt_permit_joining_req, ApsDeliveryMode, ApsDupTable, ApsHeader, ApsZclError,
    AttributeReport, DeviceAnnce, ReadAttributeStatusRecord, UpdateDeviceCommand, APS_DUP_TTL_US,
    ZDO_CLUSTER_MGMT_PERMIT_JOINING_REQ,
};
use crate::fxhash::FxHashMap;
use crate::nwk::{
    is_green_power_nwk_fcf, is_interpan_nwk_fcf, NeighborEntry, NeighborTable, NwkError,
    SourceRouteCache, ZigbeeBeaconPayload, MAX_END_DEVICE_CHILDREN, NWK_BROADCAST_ROUTERS,
};
use crate::storm_shaper::{HostScheduledTx, StormShaper, StormShaperConfig, StormShaperStats};

/// IEEE 802.15.4 MAC Command ID for Association Request (`0x01`).
pub const MAC_CMD_ASSOCIATION_REQUEST: u8 = 0x01;
/// IEEE 802.15.4 MAC Command ID for Association Response (`0x02`).
pub const MAC_CMD_ASSOCIATION_RESPONSE: u8 = 0x02;
/// IEEE 802.15.4 MAC Command ID for Disassociation Notification (`0x03`).
pub const MAC_CMD_DISASSOCIATION_NOTIFICATION: u8 = 0x03;
/// IEEE 802.15.4 MAC Command ID for Data Request (`0x04`).
pub const MAC_CMD_DATA_REQUEST: u8 = 0x04;
/// IEEE 802.15.4 MAC Command ID for Orphan Notification (`0x06`).
pub const MAC_CMD_ORPHAN_NOTIFICATION: u8 = 0x06;
/// IEEE 802.15.4 MAC Command ID for Beacon Request (`0x07`).
pub const MAC_CMD_BEACON_REQUEST: u8 = 0x07;
/// IEEE 802.15.4 MAC Command ID for Coordinator Realignment (`0x08`).
pub const MAC_CMD_COORDINATOR_REALIGNMENT: u8 = 0x08;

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

/// Maximum distinct unverified pending-join IEEE addresses allowed simultaneously in
/// `indirect_tx_queue` (`8`), reserving at least `24` slots for already-paired children.
pub const MAX_PENDING_JOIN_INDIRECT_DEVICES: usize = 8;

/// Maximum concurrent direct-to-coordinator (`parent_short == 0x0000`) pending-join timeout
/// entries (`8`), preventing unauthenticated MAC Association / unsecured NWK Rejoin floods from
/// starving router-mediated `Update-Device` joins or triggering 64-frame `NWK Leave` bursts.
pub const MAX_DIRECT_MAC_PENDING_JOINS: usize = 8;

/// Maximum distinct unknown/denied association IEEE entries allowed simultaneously in
/// `indirect_tx_queue` (`4`), preventing unauthenticated `AssociationRequest` floods from
/// exhausting heap or RCP `MacSrcMatch` slots.
pub const MAX_DENIED_ASSOC_INDIRECT_DEVICES: usize = 4;

/// Maximum `is_denied`-tagged indirect TX entries buffered simultaneously per device (`2`:
/// sufficient for one `Rejoin Response` + `Transport-Key` pair when `permit_join` is closed).
const MAX_DENIED_INDIRECT_TX_PER_DEVICE: usize = 2;

/// Maximum temporary SED NWK Rejoin poll aliases (`old_short -> device_ieee`) tracked
/// while an indirect `Rejoin Response` is awaiting a `Data Request` poll on the old short address.
const MAX_REJOIN_POLL_ALIASES: usize = 16;

/// Maximum temporary pending sleepy-rejoin hints (`device_ieee -> timestamp_us`) tracked
/// between an unsecured TC `Rejoin Request` with `rx_on_when_idle == false` and the
/// subsequent NWK-secured `End Device Timeout Request` (`0x0B`).
const MAX_PENDING_REJOIN_SLEEPY: usize = 16;

/// TTL for pending sleepy-rejoin hints (`30 s`).
const PENDING_REJOIN_SLEEPY_TTL_US: u64 = 30_000_000;

/// Maximum pending Trust Center rejoin frame-counter re-anchor entries (`device_ieee -> ts_us`).
const MAX_PENDING_TC_REJOIN_FC_RESET: usize = 32;

/// TTL for pending Trust Center rejoin frame-counter re-anchor window (`30 s`).
const PENDING_TC_REJOIN_FC_RESET_TTL_US: u64 = 30_000_000;

/// Cadence for checking direct end-device child aging in [`ZigbeeHost::tick_with`] (`1 s`).
const CHILD_AGING_TICK_INTERVAL_US: u64 = 1_000_000;

/// Maximum aged-out direct end-device IEEE entries retained so a subsequent MAC `Data Request`
/// poll triggers an NWK `Leave(request=1, rejoin=1)` per `05-3474-23` §3.6.10.4 (p. 402).
const MAX_AGED_OUT_CHILDREN: usize = 32;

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

/// Maximum queued frames in `ZigbeeHost::immediate_tx` before oldest frames are dropped
/// so NVS or Inter-PAN stalls cannot cause unbounded heap growth.
pub const MAX_IMMEDIATE_TX: usize = 64;

/// Per-IEEE cooldown for unsecured NWK `Rejoin Request` (`0x06`) frames while Permit-Join is open (`5 s`).
const UNSECURED_REJOIN_PER_IEEE_COOLDOWN_US: u64 = 5_000_000;
/// Per-IEEE cooldown for unsecured NWK `Rejoin Request` (`0x06`) frames while Permit-Join is closed (`15 s`).
const UNSECURED_REJOIN_CLOSED_PER_IEEE_COOLDOWN_US: u64 = 15_000_000;
/// Global rate-limit window for unsecured NWK `Rejoin Request` frames (`1 s`).
const UNSECURED_REJOIN_GLOBAL_WINDOW_US: u64 = 1_000_000;
/// Maximum unsecured NWK `Rejoin Request` frames accepted globally per second while Permit-Join is open (`4`).
const UNSECURED_REJOIN_GLOBAL_MAX_PER_SEC: u8 = 4;
/// Maximum unsecured NWK `Rejoin Request` frames accepted globally per second while Permit-Join is closed (`2`).
const UNSECURED_REJOIN_CLOSED_GLOBAL_MAX_PER_SEC: u8 = 2;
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
    pub aps_counter: u8,
    pub radius: u8,
    pub security_use: bool,
    pub mac_src_addr: u16,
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
    /// Maximum direct end-device children (default [`MAX_END_DEVICE_CHILDREN`]).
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
    /// Optional periodic concentrator Many-to-One Route Request (`MTORR`) discovery interval in
    /// microseconds (`05-3474-23` §3.6.4.5.1 / `nwkConcentratorDiscoveryTime`, e.g.,
    /// `Some(DEFAULT_MTORR_PERIOD_US)` for 60 s). `None` (default) disables automatic periodic
    /// `MTORR` in [`ZigbeeHost::tick`]; `Some(0)` is also treated as disabled.
    pub mtorr_period_us: Option<u64>,
    /// Trust Center policy `allowRejoinsWithWellKnownKey` (`05-3474-23` §4.7.3 Table 4-42,
    /// pp. 511–512). Default is `false` per Zigbee 3.0 / `05-3474-23` §4.7.3 Table 4-42;
    /// when `true`, already-joined HA 1.2 / non-TCLK devices recorded in `self.devices` may
    /// complete Trust Center Rejoin while Permit-Join is closed.
    pub allow_rejoins_with_well_known_key: bool,
    /// `nwkMaxBroadcastRetries` (`05-3474-23` §3.6.6, pp. 392–395) for locally originated
    /// coordinator broadcasts awaiting passive-ACK from a neighbor router (`nwkPassiveAckTimeout`
    /// = 500 ms). Default `0` (disabled for single-shot unit tests); set to
    /// [`crate::nwk::NWK_MAX_BROADCAST_RETRIES`] (`3`) to enable full §3.6.6 passive-ACK retries.
    pub passive_ack_retries: u8,
    /// BDB `bdbTrustCenterRequireKeyExchange` (`13-0402` §10.2.5 / `SWRA198` §3.13.1.8 p. 210).
    /// Default `true`.
    pub tc_require_key_exchange: bool,
    /// Allow unauthenticated IEEE 802.15.4 MAC `Disassociation Notification` (`0x03`) frames to
    /// remove direct child/neighbor/route state. Default `false` so zero-key attackers cannot
    /// wipe coordinator state on a Zigbee PRO network (Zigbee PRO uses NWK-secured `Leave`).
    pub allow_unauthenticated_mac_disassoc: bool,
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
            .field("mtorr_period_us", &self.mtorr_period_us)
            .field(
                "allow_rejoins_with_well_known_key",
                &self.allow_rejoins_with_well_known_key,
            )
            .field("passive_ack_retries", &self.passive_ack_retries)
            .field("tc_require_key_exchange", &self.tc_require_key_exchange)
            .field(
                "allow_unauthenticated_mac_disassoc",
                &self.allow_unauthenticated_mac_disassoc,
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
    /// Construct a coordinator config with `max_end_device_children = MAX_END_DEVICE_CHILDREN`
    /// and default storm shaper.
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
            mtorr_period_us: None,
            allow_rejoins_with_well_known_key: false,
            passive_ack_retries: 0,
            tc_require_key_exchange: true,
            allow_unauthenticated_mac_disassoc: false,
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
        secured: bool,
    },
    /// Received an IEEE 802.15.4 MAC `Data Request` (`0x04`) indirect poll from `device_ieee`.
    IndirectPoll { device_ieee: u64, frame_sent: bool },
    /// Replied to an IEEE 802.15.4 MAC `Orphan Notification` (`0x06`) with `Coordinator Realignment` (`0x08`).
    OrphanRealigned { device_ieee: u64, short_addr: u16 },
    /// Received an IEEE 802.15.4 MAC `Disassociation Notification` (`0x03`) and removed direct child state.
    Disassociated {
        device_ieee: u64,
        short_addr: Option<u16>,
        reason: u8,
    },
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
    /// Received a single block of a fragmented APS Data frame (`05-3474-23` §2.2.8.4.5, pp. 104–105);
    /// reassembly is still in progress.
    ApsFragmentReceived {
        src_addr: u16,
        aps_counter: u8,
        block_number: u8,
        total_blocks: u8,
    },
    /// Received an NWK `Network Report` (`0x09`) reporting a PAN ID conflict (`05-3474-23` §3.4.9, pp. 309–311).
    PanIdConflictReported {
        src_addr: u16,
        epid: u64,
        conflicting_pan_ids: Vec<u16>,
    },
    /// MAC frame type ignored by the Zigbee coordinator (e.g., ACK or Beacon).
    IgnoredMacFrame(FrameType),
}

/// Sentinel short address in [`DeviceRecord`] when no valid 16-bit address is bound.
pub(in crate::host) const SHORT_ADDR_UNKNOWN: u16 = 0xFFFF;
/// [`DeviceRecord::flags`] bit indicating `incoming_nwk_fc` has been initialized.
const DEV_FLAG_HAS_NWK_FC: u8 = 1 << 0;
/// [`DeviceRecord::flags`] bit indicating `incoming_aps_fc` has been initialized.
const DEV_FLAG_HAS_APS_FC: u8 = 1 << 1;
/// [`DeviceRecord::flags`] bit indicating `0x0000` has transmitted at least one frame carrying its
/// EUI-64 (`extended_nonce = true` unicast, `AssociationResponse`, `RejoinResponse`, direct
/// `Transport-Key`) to this peer (or its `Link Status` reported `0x0000` with `outgoing_cost > 0`).
const DEV_FLAG_SENT_EXT_NONCE: u8 = 1 << 2;
/// Maximum number of expanded per-device custom TCLK AES-128 ciphers cached in SRAM.

/// Maximum concurrent APS fragmented RX reassembly transactions (`#![no_std]` fixed capacity).
pub(in crate::host) const APS_FRAG_MAX_SLOTS: usize = 4;
/// Maximum number of fragments per APS fragmented RX transaction.
pub(in crate::host) const APS_FRAG_MAX_BLOCKS: u8 = 4;
/// Maximum reassembled APS payload size in bytes (bounded by MT `AF_INCOMING_MSG` max ASDU).
pub(in crate::host) const APS_FRAG_MAX_PAYLOAD: usize = 230;
/// APS fragmentation reassembly TTL (8 s, matching `apscAckWaitDuration * (1 + apscMaxFrameRetries)`).
pub(in crate::host) const APS_FRAG_TTL_US: u64 = 8_000_000;

/// BDB `bdbTrustCenterNodeJoinTimeout` (`13-0402-13` §10.2.5 / Table 5: 15 seconds).
pub(in crate::host) const BDB_TC_NODE_JOIN_TIMEOUT_US: u64 = 15_000_000;
/// Bounded APS retry interval for unACKed TCLK commands (`Transport-Key(TCLK)` / `Confirm-Key`) (800 ms).
pub(in crate::host) const TCLK_CMD_RETRY_INTERVAL_US: u64 = 800_000;
/// Maximum APS retries for an unACKed TCLK command (`2` retries).
pub(in crate::host) const TCLK_CMD_MAX_RETRIES: u8 = 2;
/// Maximum concurrent pending TCLK command APS retry slots.
pub(in crate::host) const MAX_PENDING_TCLK_CMD_RETRIES: usize = 4;
/// Single bounded retry interval for multi-hop `APS Tunnel-Data(Transport-Key)` (700 ms).
pub(in crate::host) const TUNNEL_DATA_RETRY_INTERVAL_US: u64 = 700_000;
/// Maximum concurrent pending multi-hop `Tunnel-Data(Transport-Key)` retry slots.
pub(in crate::host) const MAX_PENDING_TUNNEL_RETRIES: usize = 4;
/// Post-TCLK-promotion grace window (6 s) during which sleepy/multi-hop `Verify-Key` retries
/// (e.g. 1.6 s / 3.2 s / 4.8 s) are not dropped as APS duplicates.
pub(in crate::host) const VERIFY_KEY_RETRY_GRACE_US: u64 = 6_000_000;
/// Maximum buffered `aps_tx_failures` records before oldest entries are dropped.
pub(in crate::host) const MAX_APS_TX_FAILURES: usize = 64;
/// Per-IEEE cooldown (30 s) for aged-out child poll `NWK Leave` enqueues.
pub(in crate::host) const AGED_OUT_LEAVE_COOLDOWN_US: u64 = 30_000_000;
/// Global rate limit (2/s) for aged-out child poll `NWK Leave` enqueues.
pub(in crate::host) const AGED_OUT_LEAVE_MAX_PER_SEC: u8 = 2;
/// Maximum buffered `NWK_BROADCAST_ALL` indirect TX entries per sleepy child.
pub(in crate::host) const MAX_INDIRECT_BROADCAST_PER_DEVICE: usize = 4;
/// Global per-second rate limit for best-effort `NWK_STATUS` failure replies from forwarding.
pub(in crate::host) const NWK_STATUS_MAX_PER_SEC: u8 = 8;

/// Pending bounded APS retry for an unACKed TCLK command (`Transport-Key(TCLK)` or `Confirm-Key`).
///
/// Stores the APS frame bytes so each retry rebuilds the outer NWK+MAC Spinel frame
/// with a fresh `nwk_fc`, `nwk_seq`, `mac_dsn`, and current `source_routes` while
/// preserving identical APS counter & APS ciphertext (`05-3474-23` §2.2.8.4.2 / §4.3.1.2).
pub(in crate::host) struct PendingTclkCmdRetry {
    pub(in crate::host) src_short: u16,
    pub(in crate::host) aps_counter: u8,
    pub(in crate::host) aps_bytes: Vec<u8>,
    pub(in crate::host) next_retry_us: u64,
    pub(in crate::host) retries_left: u8,
    pub(in crate::host) relay_override: [u16; crate::nwk::MAX_SOURCE_ROUTE_HOPS],
    pub(in crate::host) relay_override_len: u8,
}

/// Pending single bounded retry for a multi-hop `APS Tunnel-Data(Transport-Key)` command
/// (`S12-2`). Stores the outer APS `Tunnel-Data` command payload (already APS-encrypted) so
/// the 700 ms retry re-wraps it with a fresh NWK header and the latest `source_routes` for
/// `parent_short`.
pub(in crate::host) struct PendingTunnelRetry {
    pub(in crate::host) device_ieee: u64,
    pub(in crate::host) parent_short: u16,
    pub(in crate::host) outer_aps_bytes: Vec<u8>,
    pub(in crate::host) next_retry_us: u64,
    pub(in crate::host) retries_left: u8,
    pub(in crate::host) require_pending_join_timeout: bool,
}

impl Drop for PendingTunnelRetry {
    fn drop(&mut self) {
        self.outer_aps_bytes.zeroize();
    }
}

/// Flat byte-arena FIFO queue for immediate Spinel TX frames (capped at [`MAX_IMMEDIATE_TX`]).
///
/// Eliminates per-frame `Vec<u8>` heap allocations on hot RX paths such as APS ACK generation.
struct ImmediateTxQueue {
    data: Vec<u8>,
    lens: VecDeque<usize>,
    read_pos: usize,
}

impl ImmediateTxQueue {
    const fn new() -> Self {
        Self {
            data: Vec::new(),
            lens: VecDeque::new(),
            read_pos: 0,
        }
    }

    fn push_slice(&mut self, frame: &[u8]) {
        if self.lens.len() >= MAX_IMMEDIATE_TX {
            if let Some(old_len) = self.lens.pop_front() {
                self.read_pos = self.read_pos.saturating_add(old_len);
            }
            if self.lens.is_empty() {
                self.data.clear();
                self.read_pos = 0;
            }
        }
        if self.read_pos >= 512 && self.read_pos.saturating_mul(2) >= self.data.len() {
            self.data.drain(..self.read_pos);
            self.read_pos = 0;
        }
        self.data.extend_from_slice(frame);
        self.lens.push_back(frame.len());
    }

    fn len(&self) -> usize {
        self.lens.len()
    }

    fn drain_with(&mut self, mut emit: impl FnMut(&[u8])) {
        while let Some(len) = self.lens.pop_front() {
            let start = self.read_pos;
            let end = start + len;
            self.read_pos = end;
            emit(&self.data[start..end]);
        }
        self.data.clear();
        if self.data.capacity() > 2048 {
            self.data.shrink_to(1024);
        }
        self.read_pos = 0;
    }
}

/// Active unsecured join awaiting BDB TCLK exchange (`Request-Key` -> `Verify-Key`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::host) struct PendingJoinTimeout {
    pub(in crate::host) parent_short: u16,
    pub(in crate::host) device_short: u16,
    pub(in crate::host) deadline_us: u64,
    pub(in crate::host) is_direct_end_device: bool,
    pub(in crate::host) rx_on_when_idle: bool,
}

/// Pending Trust Center rejoin / factory-reset FC-reset window entry for a device IEEE.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::host) struct PendingTcRejoinEntry {
    pub(in crate::host) ts_us: u64,
    pub(in crate::host) allow_fc_reset: bool,
    pub(in crate::host) last_read_only_nwk_fc: Option<u32>,
    /// Verified-TCLK router `Update-Device(TrustCenterRejoin)` new `(device_short, parent_short)`
    /// allowed to rebind on the matching `Device_annce`.
    pub(in crate::host) tc_rejoin_new_short: Option<(u16, u16)>,
    /// `true` iff this entry was armed by a direct-to-coordinator join/rejoin path
    /// (`parent_short == COORDINATOR_SHORT_ADDR`), rather than a remote router `Update-Device`.
    pub(in crate::host) is_direct_rejoin: bool,
}

/// Relayed NWK broadcast queued for pseudo-random `0..=64_000` us jitter (`05-3474-23` §3.6.6).
pub(in crate::host) struct DelayedBroadcastRelay {
    pub(in crate::host) nwk_hdr: crate::nwk::NwkHeader,
    pub(in crate::host) nwk_payload: Vec<u8>,
    pub(in crate::host) due_us: u64,
    pub(in crate::host) passive_ack: bool,
    pub(in crate::host) expected_relayers: Vec<u16>,
}

pub(in crate::host) struct ApsFragSlot {
    pub(in crate::host) in_use: bool,
    pub(in crate::host) src_addr: u16,
    pub(in crate::host) aps_counter: u8,
    pub(in crate::host) security: bool,
    pub(in crate::host) originator_ieee: u64,
    pub(in crate::host) dst_endpoint: Option<u8>,
    pub(in crate::host) src_endpoint: Option<u8>,
    pub(in crate::host) cluster_id: Option<u16>,
    pub(in crate::host) profile_id: Option<u16>,
    pub(in crate::host) total_blocks: u8,
    pub(in crate::host) next_expected_block: u8,
    pub(in crate::host) buf: [u8; APS_FRAG_MAX_PAYLOAD],
    pub(in crate::host) len: usize,
    pub(in crate::host) last_rx_us: u64,
}

impl ApsFragSlot {
    const fn empty() -> Self {
        Self {
            in_use: false,
            src_addr: 0,
            aps_counter: 0,
            security: false,
            originator_ieee: 0,
            dst_endpoint: None,
            src_endpoint: None,
            cluster_id: None,
            profile_id: None,
            total_blocks: 0,
            next_expected_block: 0,
            buf: [0u8; APS_FRAG_MAX_PAYLOAD],
            len: 0,
            last_rx_us: 0,
        }
    }

    pub(in crate::host) fn clear(&mut self) {
        let len = self.len.min(self.buf.len());
        self.buf[..len].zeroize();
        self.in_use = false;
        self.src_addr = 0;
        self.aps_counter = 0;
        self.security = false;
        self.originator_ieee = 0;
        self.dst_endpoint = None;
        self.src_endpoint = None;
        self.cluster_id = None;
        self.profile_id = None;
        self.total_blocks = 0;
        self.next_expected_block = 0;
        self.len = 0;
        self.last_rx_us = 0;
    }
}

impl Drop for ApsFragSlot {
    fn drop(&mut self) {
        self.buf.zeroize();
    }
}

pub(in crate::host) struct PendingBroadcastPassiveAck {
    pub(in crate::host) nwk_hdr: crate::nwk::NwkHeader,
    pub(in crate::host) nwk_payload: Vec<u8>,
    pub(in crate::host) expected_relayers: Vec<u16>,
    pub(in crate::host) retries_left: u8,
    pub(in crate::host) next_retry_us: u64,
}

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
    prev_network_key: Option<Box<(u8, Zeroizing<[u8; 16]>, Aes128)>>,
    prev_nwk_incoming_fc: FxHashMap<u64, u32>,
    shaper: Box<StormShaper>,
    neighbors: NeighborTable,
    neighbor_link_costs: FxHashMap<u16, (u8, u8)>,
    source_routes: SourceRouteCache,
    route_discovery: Box<RouteDiscoveryTable>,
    incoming_btt: zigbee_pro_05_3474::ch3_nwk::broadcast::IncomingBtt,
    short_to_ieee: FxHashMap<u16, u64>,
    devices: FxHashMap<u64, DeviceRecord>,
    sorted_export_ieees: Vec<u64>,
    sorted_link_key_ieees: Vec<u64>,
    sorted_direct_ed_entries: Vec<(u16, u16)>,
    export_order_dirty: bool,
    device_access_seq: u32,
    local_endpoints: Vec<LocalEndpointDesc>,
    unsecured_rejoin_last_us: FxHashMap<u64, u64>,
    unsecured_rejoin_window_start_us: u64,
    unsecured_rejoin_window_count: u8,
    router_tc_rejoin_last_us: FxHashMap<u64, u64>,
    router_tc_rejoin_window_start_us: u64,
    router_tc_rejoin_window_count: u8,
    denied_assoc_window_start_us: u64,
    denied_assoc_window_count: u8,
    denied_rejoin_window_start_us: u64,
    denied_rejoin_window_count: u8,
    open_assoc_window_start_us: u64,
    open_assoc_window_count: u8,
    addr_table_dirty: bool,
    rx_fc_dirty: bool,
    indirect_tx_queue: FxHashMap<u64, VecDeque<IndirectTxEntry>>,
    rejoin_poll_aliases: FxHashMap<u16, u64>,
    pending_rejoin_sleepy: FxHashMap<u64, u64>,
    pending_tc_rejoin_fc_reset: FxHashMap<u64, PendingTcRejoinEntry>,
    next_indirect_tx_expiry_us: u64,
    next_child_aging_due_us: u64,
    aps_dup_table: Box<ApsDupTable>,
    gp_dup: Box<crate::green_power::GpDuplicateTable>,
    end_device_timeouts: FxHashMap<u16, u8>,
    sleepy_neighbors: BTreeSet<u16>,
    install_code_keys: FxHashMap<u64, Zeroizing<[u8; 16]>>,
    pending_tclk_keys: FxHashMap<u64, (u32, u64, Zeroizing<[u8; 16]>)>,
    pending_tclk_seq: u32,
    pending_join_timeouts: FxHashMap<u64, PendingJoinTimeout>,
    tclk_cipher_cache: Box<[Option<(u64, Aes128)>]>,
    tclk_cipher_cache_next: u8,
    tclk_rng_seed: Option<[u8; 32]>,
    tclk_rng_counter: u64,
    permit_join_until_us: Option<u64>,
    join_uses_install_code_key: bool,
    restored_children_need_rebase: bool,
    end_device_children: Vec<u64>,
    child_keepalive_received: BTreeSet<u64>,
    current_end_device_children: u8,
    aged_out_children: Vec<u64>,
    aged_out_leave_last_us: FxHashMap<u64, u64>,
    aged_out_leave_window_start_us: u64,
    aged_out_leave_window_count: u8,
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
    last_orphan_realign_tx_us: Option<u64>,
    orphan_realign_last_us: FxHashMap<u64, u64>,
    addr_conflict_last_us: FxHashMap<u64, u64>,
    zdo_reply_window_start_us: u64,
    zdo_reply_window_count: u8,
    route_reply_window_start_us: u64,
    route_reply_window_count: u8,
    nwk_status_tx_window_start_us: u64,
    nwk_status_tx_window_count: u8,
    current_rx_mac_src_ok: bool,
    last_failover_mtorr_us: Option<u64>,
    next_mtorr_due_us: Option<u64>,
    last_tick_us: u64,
    immediate_tx: ImmediateTxQueue,
    scheduled_scratch: Vec<HostScheduledTx>,
    rx_zcl_scratch: [u8; MAX_PSDU_LEN],
    rx_zcl_scratch_len: usize,
    use_rx_zcl_scratch: bool,
    aps_tx_failures: Vec<(u16, u8)>,
    aps_frag_slots: Box<[ApsFragSlot]>,
    pending_passive_acks: Vec<PendingBroadcastPassiveAck>,
    delayed_broadcast_relays: Vec<DelayedBroadcastRelay>,
    tclk_diag_ring: [TclkDiagEvent; TCLK_DIAG_RING_CAP],
    tclk_diag_head: u8,
    tclk_diag_count: u8,
    tclk_diag_total: u16,
    last_confirm_keys: Vec<(u16, Option<u8>, u64)>,
    pending_tclk_cmd_retries: Vec<PendingTclkCmdRetry>,
    pending_tunnel_retries: Vec<PendingTunnelRetry>,
    last_device_left_flags: (bool, bool),
}

impl Drop for ZigbeeHost {
    fn drop(&mut self) {
        if let Some(ref mut seed) = self.tclk_rng_seed {
            seed.zeroize();
        }
    }
}

impl ZigbeeHost {
    #[inline(never)]
    fn new_boxed_shaper(cfg: StormShaperConfig) -> Box<StormShaper> {
        Box::new(StormShaper::new(cfg))
    }

    #[inline(never)]
    fn new_boxed_route_discovery() -> Box<RouteDiscoveryTable> {
        Box::new(RouteDiscoveryTable::default())
    }

    #[inline(never)]
    fn new_boxed_aps_dup_table() -> Box<ApsDupTable> {
        Box::new(ApsDupTable::new(APS_DUP_TTL_US))
    }

    #[inline(never)]
    fn new_boxed_gp_dup() -> Box<crate::green_power::GpDuplicateTable> {
        Box::new(crate::green_power::GpDuplicateTable::new())
    }

    #[inline(never)]
    fn new_boxed_tclk_cipher_cache() -> Box<[Option<(u64, Aes128)>]> {
        let mut v = Vec::with_capacity(TCLK_CIPHER_CACHE_CAP);
        for _ in 0..TCLK_CIPHER_CACHE_CAP {
            v.push(None);
        }
        v.into_boxed_slice()
    }

    #[inline(never)]
    fn new_boxed_aps_frag_slots() -> Box<[ApsFragSlot]> {
        let mut v = Vec::with_capacity(APS_FRAG_MAX_SLOTS);
        for _ in 0..APS_FRAG_MAX_SLOTS {
            v.push(ApsFragSlot::empty());
        }
        v.into_boxed_slice()
    }

    /// Construct a heap-allocated [`ZigbeeHost`] with subtables initialized in separate
    /// non-inlined frames to minimize stack usage on embedded targets (e.g. ESP32-S3).
    #[inline(never)]
    pub fn new_boxed(config: ZigbeeHostConfig) -> Box<Self> {
        let nwk_cipher = Aes128::new(&config.network_key);
        let shaper = Self::new_boxed_shaper(config.shaper);
        let initial_fc = config.initial_nwk_frame_counter;
        let initial_aps_fc = config.initial_aps_frame_counter;
        let tclk_rng_seed = config.tclk_rng_seed;
        Box::new(Self {
            config,
            nwk_cipher,
            prev_network_key: None,
            prev_nwk_incoming_fc: FxHashMap::default(),
            shaper,
            neighbors: NeighborTable::new(),
            neighbor_link_costs: FxHashMap::default(),
            source_routes: SourceRouteCache::new(),
            route_discovery: Self::new_boxed_route_discovery(),
            incoming_btt: zigbee_pro_05_3474::ch3_nwk::broadcast::IncomingBtt::new(),
            short_to_ieee: FxHashMap::default(),
            devices: FxHashMap::default(),
            sorted_export_ieees: Vec::new(),
            sorted_link_key_ieees: Vec::new(),
            sorted_direct_ed_entries: Vec::new(),
            export_order_dirty: true,
            device_access_seq: 0,
            local_endpoints: Vec::new(),
            unsecured_rejoin_last_us: FxHashMap::default(),
            unsecured_rejoin_window_start_us: 0,
            unsecured_rejoin_window_count: 0,
            router_tc_rejoin_last_us: FxHashMap::default(),
            router_tc_rejoin_window_start_us: 0,
            router_tc_rejoin_window_count: 0,
            denied_assoc_window_start_us: 0,
            denied_assoc_window_count: 0,
            denied_rejoin_window_start_us: 0,
            denied_rejoin_window_count: 0,
            open_assoc_window_start_us: 0,
            open_assoc_window_count: 0,
            addr_table_dirty: false,
            rx_fc_dirty: false,
            indirect_tx_queue: FxHashMap::default(),
            rejoin_poll_aliases: FxHashMap::default(),
            pending_rejoin_sleepy: FxHashMap::default(),
            pending_tc_rejoin_fc_reset: FxHashMap::default(),
            next_indirect_tx_expiry_us: u64::MAX,
            next_child_aging_due_us: 0,
            aps_dup_table: Self::new_boxed_aps_dup_table(),
            gp_dup: Self::new_boxed_gp_dup(),
            end_device_timeouts: FxHashMap::default(),
            sleepy_neighbors: BTreeSet::new(),
            install_code_keys: FxHashMap::default(),
            pending_tclk_keys: FxHashMap::default(),
            pending_tclk_seq: 0,
            pending_join_timeouts: FxHashMap::default(),
            tclk_cipher_cache: Self::new_boxed_tclk_cipher_cache(),
            tclk_cipher_cache_next: 0,
            tclk_rng_seed,
            tclk_rng_counter: 0,
            permit_join_until_us: None,
            join_uses_install_code_key: false,
            restored_children_need_rebase: false,
            end_device_children: Vec::new(),
            child_keepalive_received: BTreeSet::new(),
            current_end_device_children: 0,
            aged_out_children: Vec::new(),
            aged_out_leave_last_us: FxHashMap::default(),
            aged_out_leave_window_start_us: 0,
            aged_out_leave_window_count: 0,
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
            last_orphan_realign_tx_us: None,
            orphan_realign_last_us: FxHashMap::default(),
            addr_conflict_last_us: FxHashMap::default(),
            zdo_reply_window_start_us: 0,
            zdo_reply_window_count: 0,
            route_reply_window_start_us: 0,
            route_reply_window_count: 0,
            nwk_status_tx_window_start_us: 0,
            nwk_status_tx_window_count: 0,
            current_rx_mac_src_ok: true,
            last_failover_mtorr_us: None,
            next_mtorr_due_us: None,
            last_tick_us: 0,
            immediate_tx: ImmediateTxQueue::new(),
            scheduled_scratch: Vec::new(),
            rx_zcl_scratch: [0u8; MAX_PSDU_LEN],
            rx_zcl_scratch_len: 0,
            use_rx_zcl_scratch: false,
            aps_tx_failures: Vec::new(),
            aps_frag_slots: Self::new_boxed_aps_frag_slots(),
            pending_passive_acks: Vec::new(),
            delayed_broadcast_relays: Vec::new(),
            tclk_diag_ring: [TclkDiagEvent::default(); TCLK_DIAG_RING_CAP],
            tclk_diag_head: 0,
            tclk_diag_count: 0,
            tclk_diag_total: 0,
            last_confirm_keys: Vec::new(),
            pending_tclk_cmd_retries: Vec::new(),
            pending_tunnel_retries: Vec::new(),
            last_device_left_flags: (false, false),
        })
    }

    pub fn new(config: ZigbeeHostConfig) -> Self {
        *Self::new_boxed(config)
    }

    #[inline]
    pub(in crate::host) fn is_known_joined_device(&self, ieee: u64) -> bool {
        self.devices
            .get(&ieee)
            .is_some_and(|r| r.short_opt().is_some() || r.link_key.is_some())
    }

    #[inline]
    pub(in crate::host) fn has_active_pending_tclk(&self, ieee: u64, now_us: u64) -> bool {
        self.pending_tclk_keys
            .get(&ieee)
            .is_some_and(|(_, exp, _)| *exp == 0 || now_us < *exp)
    }

    #[inline]
    pub(in crate::host) fn invalidate_export_order(&mut self) {
        self.export_order_dirty = true;
        self.sorted_export_ieees.clear();
        self.sorted_link_key_ieees.clear();
        self.sorted_direct_ed_entries.clear();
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
        self.ensure_device_entry_mut_with_policy(ieee, false)
    }

    /// Look up or insert a [`DeviceRecord`] for `ieee`, optionally allowing Tier-2 LRU eviction
    /// of bound non-neighbor non-TCLK devices when `allow_bound_eviction` is `true` (e.g. while
    /// Permit-Join is open).
    fn ensure_device_entry_mut_with_policy(
        &mut self,
        ieee: u64,
        allow_bound_eviction: bool,
    ) -> Option<&mut DeviceRecord> {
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
                .max_by_key(|(_, rec)| seq.wrapping_sub(rec.last_seen_seq))
                .map(|(&k, _)| k)
                .or_else(|| {
                    if !allow_bound_eviction {
                        return None;
                    }
                    self.devices
                        .iter()
                        .filter(|(&k, rec)| {
                            rec.link_key.is_none()
                                && !self.end_device_children.contains(&k)
                                && (rec.short_addr == SHORT_ADDR_UNKNOWN
                                    || self.neighbors.get(rec.short_addr).is_none())
                        })
                        .max_by_key(|(_, rec)| seq.wrapping_sub(rec.last_seen_seq))
                        .map(|(&k, _)| k)
                });
            let evict_ieee = evict_ieee?;
            let evict_short = self
                .devices
                .get(&evict_ieee)
                .map_or(SHORT_ADDR_UNKNOWN, |rec| rec.short_addr);
            self.purge_device_state(evict_short, evict_ieee);
        }
        self.invalidate_export_order();
        let rec = self.devices.entry(ieee).or_default();
        rec.last_seen_seq = seq;
        Some(rec)
    }

    fn ensure_trusted_device_entry_mut(&mut self, ieee: u64) -> &mut DeviceRecord {
        self.device_access_seq = self.device_access_seq.wrapping_add(1);
        self.invalidate_export_order();
        let rec = self.devices.entry(ieee).or_default();
        rec.last_seen_seq = self.device_access_seq;
        rec
    }

    /// Borrow the pre-expanded AES-128 NWK key cipher.
    pub fn nwk_cipher(&self) -> &Aes128 {
        &self.nwk_cipher
    }

    /// Update the active IEEE 802.15.4 channel (11..=26) in coordinator config.
    pub fn set_channel(&mut self, channel: u8) {
        if (11..=26).contains(&channel) {
            self.config.channel = channel;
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
            self.router_tc_rejoin_last_us.clear();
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

    /// Opt in or out of processing unauthenticated IEEE 802.15.4 MAC Disassociation Notification
    /// frames (`0x03`). Defaults to `false` to prevent off-path unauthenticated disassociation DoS.
    pub fn set_allow_unauthenticated_mac_disassoc(&mut self, allow: bool) {
        self.config.allow_unauthenticated_mac_disassoc = allow;
    }

    /// Increment and return the coordinator's `nwkUpdateId` (`05-3474-23` §3.6.9 /
    /// ZDO `Mgmt_NWK_Update_req`).
    pub fn bump_nwk_update_id(&mut self) -> u8 {
        self.config.nwk_update_id = self.config.nwk_update_id.wrapping_add(1);
        self.config.nwk_update_id
    }

    /// Push a frame onto `immediate_tx`, evicting the oldest entry if already at
    /// [`MAX_IMMEDIATE_TX`] (`64`) so NVS/Inter-PAN stalls cannot OOM.
    pub(crate) fn push_immediate_tx(&mut self, frame: Vec<u8>) {
        self.immediate_tx.push_slice(&frame);
    }

    /// Push a borrowed frame slice onto `immediate_tx` without per-frame heap allocation.
    pub(in crate::host) fn push_immediate_tx_slice(&mut self, frame: &[u8]) {
        self.immediate_tx.push_slice(frame);
    }

    /// Clear any active APS fragmentation reassembly slots belonging to `short_addr` or `ieee`.
    pub(in crate::host) fn clear_aps_frag_slots_for(&mut self, short_addr: u16, ieee: Option<u64>) {
        for slot in self.aps_frag_slots.iter_mut() {
            if slot.in_use
                && (slot.src_addr == short_addr || ieee.is_some_and(|e| slot.originator_ieee == e))
            {
                slot.clear();
            }
        }
    }

    /// Schedule a single bounded 700 ms retry for a multi-hop `APS Tunnel-Data(Transport-Key)`
    /// addressed to `parent_short` for `device_ieee` (`S12-2`), replacing any existing entry for
    /// `device_ieee` and evicting the oldest entry if already at [`MAX_PENDING_TUNNEL_RETRIES`].
    pub(in crate::host) fn enqueue_pending_tunnel_retry(
        &mut self,
        device_ieee: u64,
        parent_short: u16,
        outer_aps_bytes: Vec<u8>,
        require_pending_join_timeout: bool,
        now_us: u64,
    ) {
        self.pending_tunnel_retries
            .retain(|r| r.device_ieee != device_ieee);
        if self.pending_tunnel_retries.len() >= MAX_PENDING_TUNNEL_RETRIES {
            self.pending_tunnel_retries.remove(0);
        }
        self.pending_tunnel_retries.push(PendingTunnelRetry {
            device_ieee,
            parent_short,
            outer_aps_bytes,
            next_retry_us: now_us.saturating_add(TUNNEL_DATA_RETRY_INTERVAL_US),
            retries_left: 1,
            require_pending_join_timeout,
        });
    }

    /// Clear any pending multi-hop `Tunnel-Data(Transport-Key)` retry for `device_ieee`.
    #[inline]
    pub(in crate::host) fn clear_pending_tunnel_retry(&mut self, device_ieee: u64) {
        if !self.pending_tunnel_retries.is_empty() {
            self.pending_tunnel_retries
                .retain(|r| r.device_ieee != device_ieee);
        }
    }

    /// Return the next outgoing NWK security frame counter for NV persistence across restarts.
    pub fn nwk_frame_counter(&self) -> u32 {
        self.nwk_frame_counter
    }

    /// Return the next outgoing APS security frame counter for NV persistence across restarts.
    pub fn aps_frame_counter(&self) -> u32 {
        self.aps_frame_counter
    }

    /// Advance the outgoing NWK security frame counter to at least `min_fc` without ever
    /// regressing it (e.g., when reconciling persisted frame counters after a transient NV error).
    pub fn raise_nwk_frame_counter(&mut self, min_fc: u32) {
        self.nwk_frame_counter = self.nwk_frame_counter.max(min_fc);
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
        self.bind_short_to_ieee_inner(short_addr, device_ieee, false, false)
    }

    fn bind_short_to_ieee_with_eviction(
        &mut self,
        short_addr: u16,
        device_ieee: u64,
        allow_bound_eviction: bool,
    ) -> bool {
        self.bind_short_to_ieee_inner(short_addr, device_ieee, false, allow_bound_eviction)
    }

    fn bind_short_to_ieee_inner(
        &mut self,
        short_addr: u16,
        device_ieee: u64,
        trusted: bool,
        allow_bound_eviction: bool,
    ) -> bool {
        if self.short_to_ieee.get(&short_addr) == Some(&device_ieee) {
            return true;
        }
        let rec = if trusted {
            self.ensure_trusted_device_entry_mut(device_ieee)
        } else {
            let Some(rec) =
                self.ensure_device_entry_mut_with_policy(device_ieee, allow_bound_eviction)
            else {
                return false;
            };
            rec
        };
        let evicted_short = rec.short_opt().filter(|&s| s != short_addr);
        rec.short_addr = short_addr;
        self.addr_table_dirty = true;
        self.invalidate_export_order();
        if let Some(old_short) = evicted_short {
            self.short_to_ieee.remove(&old_short);
        }
        if self.rejoin_poll_aliases.remove(&short_addr).is_some()
            && (evicted_short.is_some() || !self.indirect_tx_queue.contains_key(&device_ieee))
        {
            let frame = self.encode_spinel_remove(
                SpinelProp::MacSrcMatchShortEntries,
                &short_addr.to_le_bytes(),
            );
            self.push_immediate_tx(frame);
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
                    self.prev_nwk_incoming_fc.remove(&old_ieee);
                    self.pending_tclk_keys.remove(&old_ieee);
                }
                self.neighbors.remove(short_addr);
                self.source_routes.invalidate_addr(short_addr);
                self.neighbor_link_costs.remove(&short_addr);
                self.end_device_timeouts.remove(&short_addr);
                self.sleepy_neighbors.remove(&short_addr);
                self.remove_end_device_child(old_ieee);
                self.aps_dup_table.remove_src(short_addr);
                self.clear_aps_frag_slots_for(short_addr, Some(old_ieee));
                self.shaper.purge_device(short_addr);
                self.pending_join_timeouts.remove(&old_ieee);
                self.pending_tclk_cmd_retries
                    .retain(|r| r.src_short != short_addr);
                self.last_confirm_keys.retain(|&(s, _, _)| s != short_addr);
                if self.indirect_tx_queue.remove(&old_ieee).is_some() {
                    if self.indirect_tx_queue.is_empty() {
                        self.next_indirect_tx_expiry_us = u64::MAX;
                    }
                    if evicted_short.is_some() || !self.indirect_tx_queue.contains_key(&device_ieee)
                    {
                        let rm_short = self.encode_spinel_remove(
                            SpinelProp::MacSrcMatchShortEntries,
                            &short_addr.to_le_bytes(),
                        );
                        self.push_immediate_tx(rm_short);
                    }
                    let rm_ext = self.encode_spinel_remove(
                        SpinelProp::MacSrcMatchExtEntries,
                        &old_ieee.to_be_bytes(),
                    );
                    self.push_immediate_tx(rm_ext);
                    for frame in self.remove_rejoin_poll_aliases_for_ieee(old_ieee) {
                        self.push_immediate_tx(frame);
                    }
                }
            }
        }
        if let Some(old_short) = evicted_short {
            self.neighbors.remove(old_short);
            self.source_routes.invalidate_addr(old_short);
            self.neighbor_link_costs.remove(&old_short);
            self.end_device_timeouts.remove(&old_short);
            self.sleepy_neighbors.remove(&old_short);
            self.aps_dup_table.remove_src(old_short);
            self.clear_aps_frag_slots_for(old_short, Some(device_ieee));
            self.shaper.purge_device(old_short);
            if let Some(pjt) = self.pending_join_timeouts.get_mut(&device_ieee) {
                if pjt.device_short == old_short {
                    pjt.device_short = short_addr;
                }
            }
            self.pending_tclk_cmd_retries
                .retain(|r| r.src_short != old_short);
            self.last_confirm_keys.retain(|&(s, _, _)| s != old_short);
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
                self.push_immediate_tx(rm_short);
                self.push_immediate_tx(rm_ext);
                for frame in self.remove_rejoin_poll_aliases_for_ieee(device_ieee) {
                    self.push_immediate_tx(frame);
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

    /// Drain `(dst_addr, aps_counter)` pairs for unicasts whose APS ACK retries were exhausted
    /// during [`Self::tick_with`] (`ZApsNoAck`).
    pub fn drain_aps_tx_failures(&mut self) -> Vec<(u16, u8)> {
        core::mem::take(&mut self.aps_tx_failures)
    }

    fn record_aps_tx_failure(&mut self, dst_addr: u16, aps_counter: u8) {
        if self.aps_tx_failures.len() >= MAX_APS_TX_FAILURES {
            self.aps_tx_failures.remove(0);
        }
        self.aps_tx_failures.push((dst_addr, aps_counter));
    }

    /// Drain `(dst_addr, aps_counter, is_superseded)` tuples for `ack_request == true` unicasts
    /// superseded/coalesced (`is_superseded = true`) or purged (`is_superseded = false`) inside
    /// [`StormShaper`].
    pub fn take_canceled_aps_confirms(&mut self) -> Vec<(u16, u8, bool)> {
        self.shaper.take_canceled_aps_confirms()
    }

    /// Advance the host state machine to `now_us` and emit all ready Spinel `IID 1` frames
    /// to `emit`, using a stack `[u8; 3 + MAX_PSDU_LEN]` buffer to avoid per-frame heap
    /// allocations on scheduled TX paths.
    pub fn tick_with(&mut self, now_us: u64, mut emit: impl FnMut(&[u8])) {
        self.last_tick_us = self.last_tick_us.max(now_us);
        self.rebase_restored_children(now_us);
        self.tick_tclk_timeouts(now_us);
        let mut ck_idx = 0usize;
        while ck_idx < self.pending_tclk_cmd_retries.len() {
            if now_us >= self.pending_tclk_cmd_retries[ck_idx].next_retry_us {
                let src_short = self.pending_tclk_cmd_retries[ck_idx].src_short;
                let aps_counter = self.pending_tclk_cmd_retries[ck_idx].aps_counter;
                let relay_override = self.pending_tclk_cmd_retries[ck_idx].relay_override;
                let relay_override_len =
                    usize::from(self.pending_tclk_cmd_retries[ck_idx].relay_override_len)
                        .min(relay_override.len());
                if relay_override_len == 0
                    && self
                        .short_to_ieee
                        .get(&src_short)
                        .copied()
                        .is_some_and(|dst_ieee| {
                            self.has_unexpired_indirect_aps_counter(dst_ieee, aps_counter, now_us)
                        })
                {
                    self.pending_tclk_cmd_retries[ck_idx].next_retry_us =
                        now_us.saturating_add(TCLK_CMD_RETRY_INTERVAL_US);
                    ck_idx += 1;
                    continue;
                }
                let aps_bytes = self.pending_tclk_cmd_retries[ck_idx].aps_bytes.clone();
                let retries_left = self.pending_tclk_cmd_retries[ck_idx]
                    .retries_left
                    .saturating_sub(1);
                self.pending_tclk_cmd_retries[ck_idx].retries_left = retries_left;
                if retries_left == 0 {
                    self.pending_tclk_cmd_retries.remove(ck_idx);
                } else {
                    self.pending_tclk_cmd_retries[ck_idx].next_retry_us =
                        now_us.saturating_add(TCLK_CMD_RETRY_INTERVAL_US);
                    ck_idx += 1;
                }
                if relay_override_len > 0 {
                    if let Ok(frame) = self.build_encrypted_nwk_data_spinel_with_relays(
                        src_short,
                        true,
                        Some(&relay_override[..relay_override_len]),
                        &aps_bytes,
                    ) {
                        self.push_immediate_tx(frame);
                    }
                } else {
                    if retries_left <= TCLK_CMD_MAX_RETRIES.saturating_sub(2) {
                        let had_route = self.source_routes.get(src_short).is_some();
                        let promoted = if self
                            .neighbors
                            .get(src_short)
                            .is_some_and(|n| n.outgoing_cost > 0)
                        {
                            self.source_routes.failover(src_short)
                        } else {
                            self.source_routes.failover_if_backup(src_short)
                        };
                        if had_route && !promoted {
                            self.maybe_enqueue_failover_mtorr(now_us);
                        }
                    }
                    if let Ok(frame) =
                        self.build_encrypted_nwk_data_spinel(src_short, true, &aps_bytes)
                    {
                        self.enqueue_reply_spinel_with_aps_counter(
                            src_short,
                            frame,
                            now_us,
                            Some(aps_counter),
                        );
                    }
                }
            } else {
                ck_idx += 1;
            }
        }
        let mut tr_idx = 0usize;
        while tr_idx < self.pending_tunnel_retries.len() {
            if now_us >= self.pending_tunnel_retries[tr_idx].next_retry_us {
                let entry = self.pending_tunnel_retries.remove(tr_idx);
                let still_needed = if entry.require_pending_join_timeout {
                    self.pending_join_timeouts
                        .get(&entry.device_ieee)
                        .is_some_and(|p| now_us < p.deadline_us)
                } else {
                    true
                };
                if still_needed && entry.retries_left > 0 {
                    if let Ok(frame) = self.build_encrypted_nwk_data_spinel(
                        entry.parent_short,
                        true,
                        &entry.outer_aps_bytes,
                    ) {
                        self.push_immediate_tx(frame);
                    }
                }
            } else {
                tr_idx += 1;
            }
        }
        if !self.end_device_children.is_empty() && now_us >= self.next_child_aging_due_us {
            self.tick_child_aging(now_us);
        }
        if self.periodic_link_status_enabled {
            self.tick_link_status(now_us);
        }
        if self.config.mtorr_period_us.is_some_and(|p| p > 0) {
            self.tick_mtorr(now_us);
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

        self.immediate_tx.drain_with(&mut emit);
        for frame in expired_src_match {
            emit(&frame);
        }

        let mut spinel_buf = [0u8; 3 + MAX_PSDU_LEN];
        for item in scheduled.drain(..) {
            match item {
                HostScheduledTx::GroupcastOnOff { group_id, on } => {
                    if let Ok(len) = self.build_groupcast_on_off_spinel_into(
                        group_id,
                        on,
                        now_us,
                        &mut spinel_buf,
                    ) {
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
                        now_us,
                        &mut spinel_buf,
                    ) {
                        emit(&spinel_buf[..len]);
                    }
                }
                HostScheduledTx::RouteFailover(dst_addr) => {
                    let has_backup = if self
                        .neighbors
                        .get(dst_addr)
                        .is_some_and(|n| n.outgoing_cost > 0)
                    {
                        self.source_routes.failover(dst_addr)
                    } else {
                        self.source_routes.failover_if_backup(dst_addr)
                    };
                    if !has_backup && !self.is_sleepy_direct_neighbor(dst_addr) {
                        self.maybe_enqueue_failover_mtorr(now_us);
                    }
                }
                HostScheduledTx::InFlightUnicast {
                    dst_addr,
                    aps_counter,
                } => {
                    let sleepy_ieee = if self.is_sleepy_reply_target(dst_addr, now_us) {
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
                    match self.build_in_flight_unicast_spinel_into(
                        dst_addr,
                        aps_counter,
                        &mut spinel_buf,
                    ) {
                        Ok(len) => {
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
                                        self.push_src_match_insert_immediate(dst_ieee);
                                    }
                                    continue;
                                }
                            }
                            emit(&spinel_buf[..len]);
                        }
                        Err(
                            HostError::Frame(FrameError::BufferTooSmall)
                            | HostError::Nwk(
                                NwkError::BufferTooSmall | NwkError::FrameCounterExhausted,
                            ),
                        ) => {
                            self.shaper.abort_in_flight(dst_addr, aps_counter);
                            self.record_aps_tx_failure(dst_addr, aps_counter);
                        }
                        Err(_) => {}
                    }
                }
                HostScheduledTx::ApsTxFailed {
                    dst_addr,
                    aps_counter,
                } => {
                    self.record_aps_tx_failure(dst_addr, aps_counter);
                }
                HostScheduledTx::UnicastNoAck(tx) => {
                    let dst_addr = tx.dst_addr;
                    let aps_counter = tx.aps_counter;
                    let sleepy_ieee = if self.is_sleepy_reply_target(dst_addr, now_us) {
                        self.short_to_ieee.get(&dst_addr).copied()
                    } else {
                        None
                    };
                    if let Ok(len) = self.build_unicast_tx_spinel_into(&tx, &mut spinel_buf) {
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
                                    self.push_src_match_insert_immediate(dst_ieee);
                                }
                                continue;
                            }
                        }
                        emit(&spinel_buf[..len]);
                    }
                }
                HostScheduledTx::Broadcast(bcast) => {
                    if let Ok(len) =
                        self.build_broadcast_spinel_into(&bcast, now_us, true, &mut spinel_buf)
                    {
                        emit(&spinel_buf[..len]);
                    }
                }
            }
        }
        self.immediate_tx.drain_with(&mut emit);
        // Drain jittered NWK broadcast relays (`05-3474-23` §3.6.6 `nwkcMaxBroadcastJitter` = 64 ms).
        let mut r_idx = 0usize;
        while r_idx < self.delayed_broadcast_relays.len() {
            if now_us >= self.delayed_broadcast_relays[r_idx].due_us {
                let relay = self.delayed_broadcast_relays.remove(r_idx);
                if let Ok(len) = self.encrypt_and_wrap_broadcast_spinel_into(
                    &relay.nwk_hdr,
                    &relay.nwk_payload,
                    &mut spinel_buf,
                ) {
                    emit(&spinel_buf[..len]);
                    if relay.passive_ack {
                        self.register_pending_passive_ack(
                            relay.nwk_hdr,
                            relay.nwk_payload,
                            relay.expected_relayers,
                            now_us,
                        );
                    }
                }
                continue;
            }
            r_idx += 1;
        }
        // Drain NWK broadcast passive-ACK retries (`05-3474-23` §3.6.6, `nwkPassiveAckTimeout` = 500 ms).
        let mut idx = 0usize;
        while idx < self.pending_passive_acks.len() {
            if now_us >= self.pending_passive_acks[idx].next_retry_us {
                let nwk_hdr = self.pending_passive_acks[idx].nwk_hdr.clone();
                let mut payload_buf = [0u8; MAX_PSDU_LEN];
                let payload_len = self.pending_passive_acks[idx]
                    .nwk_payload
                    .len()
                    .min(MAX_PSDU_LEN);
                payload_buf[..payload_len]
                    .copy_from_slice(&self.pending_passive_acks[idx].nwk_payload[..payload_len]);
                if let Ok(len) = self.encrypt_and_wrap_broadcast_spinel_into(
                    &nwk_hdr,
                    &payload_buf[..payload_len],
                    &mut spinel_buf,
                ) {
                    emit(&spinel_buf[..len]);
                }
                self.pending_passive_acks[idx].retries_left = self.pending_passive_acks[idx]
                    .retries_left
                    .saturating_sub(1);
                if self.pending_passive_acks[idx].retries_left == 0 {
                    self.pending_passive_acks.remove(idx);
                    continue;
                }
                self.pending_passive_acks[idx].next_retry_us =
                    now_us.saturating_add(crate::nwk::NWK_PASSIVE_ACK_TIMEOUT_US);
            }
            idx += 1;
        }
        self.scheduled_scratch = scheduled;
    }

    /// Configure BDB `bdbTrustCenterRequireKeyExchange` (`13-0402` §10.2.5 / `SWRA198` §3.13.1.8).
    pub fn set_tc_require_key_exchange(&mut self, require: bool) {
        self.config.tc_require_key_exchange = require;
    }

    /// Return current `bdbTrustCenterRequireKeyExchange` policy flag.
    pub const fn tc_require_key_exchange(&self) -> bool {
        self.config.tc_require_key_exchange
    }

    /// Return `(request, remove_children)` flags from the most recent [`HostEvent::DeviceLeft`].
    pub const fn last_device_left_flags(&self) -> (bool, bool) {
        self.last_device_left_flags
    }

    /// Advance the host state machine to `now_us` and return all Spinel `IID 1` frames
    /// ready to transmit to the RCP / bridge.
    pub fn tick(&mut self, now_us: u64) -> Vec<Vec<u8>> {
        let mut frames = Vec::new();
        self.tick_with(now_us, |frame| frames.push(frame.to_vec()));
        frames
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

    /// Zero-allocation variant of [`Self::handle_mac_psdu_rx_raw`]: for `HostEvent::ZclFrame`
    /// with payload `<= MAX_PSDU_LEN`, copies the raw ZCL/ZDO payload into the host's internal
    /// scratch buffer (`last_rx_zcl_payload()`) and returns `payload: Vec::new()` so transparent
    /// NCP callers incur zero heap allocations on steady-state RX frames.
    pub fn handle_mac_psdu_rx_raw_zero_alloc(
        &mut self,
        psdu: &[u8],
        rx_lqi: Option<u8>,
        now_us: u64,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        self.rx_zcl_scratch_len = 0;
        self.use_rx_zcl_scratch = true;
        let res = self.handle_mac_psdu_rx_inner(psdu, rx_lqi, now_us, true, true);
        self.use_rx_zcl_scratch = false;
        res
    }

    /// Borrow the raw ZCL/ZDO payload populated by the most recent
    /// [`Self::handle_mac_psdu_rx_raw_zero_alloc`] call returning `HostEvent::ZclFrame`.
    #[inline]
    pub fn last_rx_zcl_payload(&self) -> &[u8] {
        &self.rx_zcl_scratch[..self.rx_zcl_scratch_len]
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
                        return self.handle_green_power_rx(&mac, now_us);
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
            self.push_src_match_remove_immediate(device_ieee);
        }
        self.push_remove_rejoin_poll_aliases_immediate(device_ieee);
        self.pending_rejoin_sleepy.remove(&device_ieee);
        self.pending_tc_rejoin_fc_reset.remove(&device_ieee);
        self.pending_join_timeouts.remove(&device_ieee);
        self.clear_pending_tunnel_retry(device_ieee);
        self.clear_aged_out_child(device_ieee);
        self.aged_out_leave_last_us.remove(&device_ieee);
        let removed_rec = self.devices.remove(&device_ieee);
        if removed_rec.is_some() {
            self.addr_table_dirty = true;
            self.invalidate_export_order();
        }
        let mapped_short = removed_rec.and_then(|rec| rec.short_opt());
        if let Some(s) = mapped_short {
            self.addr_table_dirty = true;
            self.short_to_ieee.remove(&s);
            self.source_routes.invalidate_addr(s);
            self.neighbors.remove(s);
            self.neighbor_link_costs.remove(&s);
            self.end_device_timeouts.remove(&s);
            self.sleepy_neighbors.remove(&s);
            self.aps_dup_table.remove_src(s);
            self.clear_aps_frag_slots_for(s, Some(device_ieee));
            self.shaper.purge_device(s);
            self.pending_tclk_cmd_retries.retain(|r| r.src_short != s);
            self.last_confirm_keys.retain(|&(short, _, _)| short != s);
        }
        if short_addr < 0xFFF8
            && mapped_short != Some(short_addr)
            && self
                .short_to_ieee
                .get(&short_addr)
                .is_none_or(|&i| i == device_ieee)
        {
            if self.short_to_ieee.remove(&short_addr).is_some() {
                self.addr_table_dirty = true;
            }
            self.source_routes.invalidate_addr(short_addr);
            self.neighbors.remove(short_addr);
            self.neighbor_link_costs.remove(&short_addr);
            self.end_device_timeouts.remove(&short_addr);
            self.sleepy_neighbors.remove(&short_addr);
            self.aps_dup_table.remove_src(short_addr);
            self.clear_aps_frag_slots_for(short_addr, Some(device_ieee));
            self.shaper.purge_device(short_addr);
            self.pending_tclk_cmd_retries
                .retain(|r| r.src_short != short_addr);
            self.last_confirm_keys
                .retain(|&(short, _, _)| short != short_addr);
        } else if mapped_short != Some(short_addr) {
            self.clear_aps_frag_slots_for(SHORT_ADDR_UNKNOWN, Some(device_ieee));
        }
        self.prev_nwk_incoming_fc.remove(&device_ieee);
        self.pending_tclk_keys.remove(&device_ieee);
        self.invalidate_tclk_cipher_cache(device_ieee);
        if self.remove_end_device_child(device_ieee) {
            self.addr_table_dirty = true;
        }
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
