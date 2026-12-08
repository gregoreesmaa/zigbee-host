//! Zigbee Burst & Storm Shaper:
//! - Two-Gear 9-second BTT sliding-window NWK broadcast governor (<= 7 multi-hop broadcasts / 9 s)
//! - Absolute-only semantic APS Groupcast coalescing (`Off`/`On`/`Level`/`Color`, preserving relative commands)
//! - Multi-bulb Groupcast Coalescer (collapses e.g. 20-light Siri stampede within 100 ms into 1 APS Groupcast)
//! - State-aware command deduplication (skips lights already known to be in the target state)
//! - Paced unicast TX queue with APS ACK tracking, bounded retries (max 3 retries, 1,500 ms timeout), and dedup

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::aps_zcl::{
    build_zcl_on_off, build_zcl_read_attributes, ApsDeliveryMode, ApsFrameType, ApsHeader,
    OnOffCmd, ZclHeader, CLUSTER_COLOR_CONTROL, CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF, PROFILE_HA,
    PROFILE_ZDO, ZCL_ATTR_ON_OFF, ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
};
use crate::fxhash::{insertion_sort_by_key, FxHashMap};
use crate::nwk::{NWK_CMD_LINK_STATUS, NWK_CMD_ROUTE_REQUEST};

/// Default TTL for cached light On/Off states used in command deduplication (`30_000_000` us = 30 s).
pub const DEFAULT_STATE_TTL_US: u64 = 30_000_000;
/// Maximum number of cached light On/Off states retained in `known_light_states`.
pub const MAX_KNOWN_LIGHT_STATES: usize = 256;
/// Default initial delay after a Groupcast before sending the first verification probe (`150_000` us = 150 ms).
pub const DEFAULT_VERIFICATION_DELAY_US: u64 = 150_000;
/// Default stagger interval between consecutive member verification probes (`25_000` us = 25 ms).
pub const DEFAULT_VERIFICATION_STAGGER_US: u64 = 25_000;
/// Maximum time to wait for a ZCL `ReadAttributesResponse` after a verification probe's APS ACK
/// before expiring the stale `PendingVerification` entry (`2_000_000` us = 2 s).
pub const DEFAULT_VERIFICATION_TIMEOUT_US: u64 = 2_000_000;
/// Zigbee PRO `05-3474` §3.6.5 Broadcast Transaction Table delivery window (`9_000_000` us = 9 s).
pub const BTT_WINDOW_US: u64 = 9_000_000;
/// Maximum coordinator multi-hop broadcasts permitted within any 9 s BTT window
/// (leaves >= 2 of 9 minimum router BTT slots free for mesh RREQs).
pub const BTT_MAX_ACTIVE: usize = 7;
/// Radio-spacing guard for 1-hop `Link Status` broadcasts (`50_000` us = 50 ms).
pub const LINK_STATUS_SPACING_US: u64 = 50_000;
/// Minimum spacing for priority `Off`/`On` groupcasts (`250_000` us = 250 ms).
pub const PRIORITY_BCAST_SPACING_US: u64 = 250_000;
/// Gear 1 spacing for interactive `Level`/`Color` groupcasts when `active_in_9s < 4`
/// (`550_000` us = 550 ms, strictly above Zigbee PRO's 500 ms `nwkPassiveAckTimeout`).
pub const INTERACTIVE_GEAR1_SPACING_US: u64 = 550_000;
/// Gear 2 spacing for sustained interactive `Level`/`Color` drags when `active_in_9s` is 4 or 5
/// (`1_200_000` us = 1.2 s).
pub const INTERACTIVE_GEAR2_SPACING_US: u64 = 1_200_000;
/// Finger-lift idle threshold before borrowing Slot 7 at `active_in_9s == 6` (`400_000` us = 400 ms).
pub const INTERACTIVE_SETTLE_IDLE_US: u64 = 400_000;
/// Maximum active BTT entries allowed for general/maintenance multi-hop broadcasts (`< 5`).
pub const GENERAL_BCAST_MAX_ACTIVE: usize = 5;
/// Minimum spacing for general/maintenance multi-hop broadcasts (`550_000` us = 550 ms).
pub const GENERAL_BCAST_SPACING_US: u64 = 550_000;

/// Configuration for [`StormShaper`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StormShaperConfig {
    /// Coalescing window for multi-bulb `OnOff` bursts in microseconds (default: `100_000` us = 100 ms).
    pub coalesce_window_us: u64,
    /// Minimum pacing gap between consecutive unicast transmissions in microseconds (default: `20_000` us = 20 ms).
    pub unicast_pacing_us: u64,
    /// APS ACK timeout before retrying a unicast in microseconds (default: `1_500_000` us = 1,500 ms).
    pub aps_ack_timeout_us: u64,
    /// Maximum number of APS unicast retries after initial transmission (default: `3`).
    pub max_aps_retries: u8,
    /// Maximum queued NWK broadcasts awaiting BTT slots.
    pub max_broadcast_queue: usize,
    /// Maximum queued paced unicasts.
    pub max_unicast_queue: usize,
    /// Time-to-live for cached light states used in command deduplication in microseconds
    /// (default: `30_000_000` us = 30 s; `0` disables state-based deduplication).
    pub state_ttl_us: u64,
    /// When `true`, emitting an APS Groupcast `On`/`Off` schedules staggered unicast
    /// ZCL `ReadAttributes(OnOff)` verification probes for each group member (default: `false`).
    pub verification_sweep_enabled: bool,
    /// Delay after a Groupcast before the first verification probe is due in microseconds
    /// (default: `150_000` us = 150 ms).
    pub verification_delay_us: u64,
    /// Stagger spacing between consecutive member verification probes in microseconds
    /// (default: `25_000` us = 25 ms).
    pub verification_stagger_us: u64,
}

impl Default for StormShaperConfig {
    fn default() -> Self {
        Self {
            coalesce_window_us: 100_000,
            unicast_pacing_us: 20_000,
            aps_ack_timeout_us: 1_500_000,
            max_aps_retries: 3,
            max_broadcast_queue: 16,
            max_unicast_queue: 64,
            state_ttl_us: DEFAULT_STATE_TTL_US,
            verification_sweep_enabled: false,
            verification_delay_us: DEFAULT_VERIFICATION_DELAY_US,
            verification_stagger_us: DEFAULT_VERIFICATION_STAGGER_US,
        }
    }
}

/// A queued or in-flight APS unicast request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnicastTx {
    pub dst_addr: u16,
    pub dst_ep: u8,
    pub src_ep: u8,
    pub cluster_id: u16,
    pub profile_id: u16,
    pub aps_counter: u8,
    pub ack_request: bool,
    pub radius: u8,
    pub payload: Vec<u8>,
    pub retries: u8,
    pub last_tx_us: u64,
}

/// A queued NWK broadcast payload (e.g., MTORR, Device_annce, or APS broadcast).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BroadcastTx {
    pub dst_addr: u16,
    pub is_nwk_command: bool,
    /// NWK hop radius (`1` for 1-hop `Link Status`, `30` for network-wide broadcasts; `0` defaults to `30`).
    pub radius: u8,
    pub payload: Vec<u8>,
}

/// Compact cluster-specific ZCL command payload for full-group Level (`0x0008`) &
/// Color (`0x0300`) coalescing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CoalescedZclCmd {
    pub cluster_id: u16,
    pub cmd_id: u8,
    pub payload: [u8; 8],
    pub payload_len: u8,
}

impl CoalescedZclCmd {
    /// Return the valid prefix of `self.payload` clamped to `self.payload.len()`.
    #[inline]
    pub fn payload_slice(&self) -> &[u8] {
        let len = usize::from(self.payload_len).min(self.payload.len());
        &self.payload[..len]
    }
}

/// Output transmission scheduled by [`StormShaper::tick`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ScheduledTx {
    /// Collapsed multi-bulb APS Groupcast `OnOff` frame.
    GroupcastOnOff { group_id: u16, on: bool },
    /// Collapsed full-group APS Groupcast Level/Color ZCL frame (`disable_default_response = true`).
    GroupcastZcl {
        group_id: u16,
        src_ep: u8,
        cmd: CoalescedZclCmd,
    },
    /// Paced APS Unicast frame (initial transmission or APS retry).
    Unicast(UnicastTx),
    /// Rate-limited NWK Broadcast frame.
    Broadcast(BroadcastTx),
}

/// Zero-clone internal schedule item for [`crate::ZigbeeHost::tick`].
///
/// Unicast payloads stay owned by `StormShaper::in_flight` and are borrowed by
/// `(dst_addr, aps_counter)` key instead of cloning `UnicastTx::payload`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum HostScheduledTx {
    GroupcastOnOff {
        group_id: u16,
        on: bool,
    },
    GroupcastZcl {
        group_id: u16,
        src_ep: u8,
        cmd: CoalescedZclCmd,
    },
    InFlightUnicast {
        dst_addr: u16,
        aps_counter: u8,
    },
    UnicastNoAck(UnicastTx),
    Broadcast(BroadcastTx),
    /// Trigger source-route failover for `dst_addr` (on APS retry >= 2 or TX exhaustion).
    RouteFailover(u16),
    /// Unicast exhausted all APS ACK retries (`ZApsNoAck`).
    ApsTxFailed {
        dst_addr: u16,
        aps_counter: u8,
    },
}

trait ScheduledSink {
    fn push_groupcast(&mut self, group_id: u16, on: bool);
    fn push_groupcast_zcl(&mut self, group_id: u16, src_ep: u8, cmd: CoalescedZclCmd);
    fn push_broadcast(&mut self, tx: BroadcastTx);
    fn push_unicast_retry(&mut self, tx: &UnicastTx);
    fn push_unicast_no_ack(&mut self, tx: UnicastTx);
    fn on_route_failover(&mut self, dst_addr: u16);
    fn on_aps_tx_failed(&mut self, dst_addr: u16, aps_counter: u8);
    fn insert_and_push_unicast(
        &mut self,
        in_flight: &mut FxHashMap<(u16, u8), UnicastTx>,
        tx: UnicastTx,
    );
}

impl ScheduledSink for Vec<ScheduledTx> {
    #[inline]
    fn push_groupcast(&mut self, group_id: u16, on: bool) {
        self.push(ScheduledTx::GroupcastOnOff { group_id, on });
    }

    #[inline]
    fn push_groupcast_zcl(&mut self, group_id: u16, src_ep: u8, cmd: CoalescedZclCmd) {
        self.push(ScheduledTx::GroupcastZcl {
            group_id,
            src_ep,
            cmd,
        });
    }

    #[inline]
    fn push_broadcast(&mut self, tx: BroadcastTx) {
        self.push(ScheduledTx::Broadcast(tx));
    }

    #[inline]
    fn push_unicast_retry(&mut self, tx: &UnicastTx) {
        self.push(ScheduledTx::Unicast(tx.clone()));
    }

    #[inline]
    fn push_unicast_no_ack(&mut self, tx: UnicastTx) {
        self.push(ScheduledTx::Unicast(tx));
    }

    #[inline]
    fn on_route_failover(&mut self, _dst_addr: u16) {}

    #[inline]
    fn on_aps_tx_failed(&mut self, _dst_addr: u16, _aps_counter: u8) {}

    #[inline]
    fn insert_and_push_unicast(
        &mut self,
        in_flight: &mut FxHashMap<(u16, u8), UnicastTx>,
        tx: UnicastTx,
    ) {
        in_flight.insert((tx.dst_addr, tx.aps_counter), tx.clone());
        self.push(ScheduledTx::Unicast(tx));
    }
}

impl ScheduledSink for Vec<HostScheduledTx> {
    #[inline]
    fn push_groupcast(&mut self, group_id: u16, on: bool) {
        self.push(HostScheduledTx::GroupcastOnOff { group_id, on });
    }

    #[inline]
    fn push_groupcast_zcl(&mut self, group_id: u16, src_ep: u8, cmd: CoalescedZclCmd) {
        self.push(HostScheduledTx::GroupcastZcl {
            group_id,
            src_ep,
            cmd,
        });
    }

    #[inline]
    fn push_broadcast(&mut self, tx: BroadcastTx) {
        self.push(HostScheduledTx::Broadcast(tx));
    }

    #[inline]
    fn push_unicast_retry(&mut self, tx: &UnicastTx) {
        self.push(HostScheduledTx::InFlightUnicast {
            dst_addr: tx.dst_addr,
            aps_counter: tx.aps_counter,
        });
    }

    #[inline]
    fn push_unicast_no_ack(&mut self, tx: UnicastTx) {
        self.push(HostScheduledTx::UnicastNoAck(tx));
    }

    #[inline]
    fn on_route_failover(&mut self, dst_addr: u16) {
        self.push(HostScheduledTx::RouteFailover(dst_addr));
    }

    #[inline]
    fn on_aps_tx_failed(&mut self, dst_addr: u16, aps_counter: u8) {
        self.push(HostScheduledTx::ApsTxFailed {
            dst_addr,
            aps_counter,
        });
    }

    #[inline]
    fn insert_and_push_unicast(
        &mut self,
        in_flight: &mut FxHashMap<(u16, u8), UnicastTx>,
        tx: UnicastTx,
    ) {
        let dst_addr = tx.dst_addr;
        let aps_counter = tx.aps_counter;
        in_flight.insert((dst_addr, aps_counter), tx);
        self.push(HostScheduledTx::InFlightUnicast {
            dst_addr,
            aps_counter,
        });
    }
}

/// Telemetry counters for [`StormShaper`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StormShaperStats {
    pub coalesced_groupcasts: u64,
    pub coalesced_commands_saved: u64,
    pub deduped_commands: u64,
    pub broadcasts_sent: u64,
    pub broadcasts_throttled: u64,
    pub unicasts_sent: u64,
    pub aps_acks_received: u64,
    pub aps_retries_sent: u64,
    pub aps_tx_failures: u64,
    pub verification_probes_sent: u64,
    pub verification_retries_enqueued: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct PendingVerification {
    dst_addr: u16,
    expected_on: bool,
    due_at_us: u64,
    probe_sent: bool,
    probe_sent_at_us: u64,
    probe_aps_counter: Option<u8>,
}

/// Orthogonal color axes in ZCL Color Control (`0x0300`, `07-5123-08` §5.2.2.3 Table 5.13,
/// PDF pp. 384–390):
/// - `Hue` (`Move to Hue` `0x00`) modifies Hue only and MUST NOT overwrite `Saturation`.
/// - `Saturation` (`Move to Saturation` `0x03`) modifies Saturation only and MUST NOT overwrite `Hue`.
/// - `Full` (`Move to Hue and Saturation` `0x06`, `Move to Color` `0x07`,
///   `Move to Color Temperature` `0x0A`) specifies complete chromaticity and supersedes any
///   earlier color command.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ColorSubKind {
    Hue,
    Saturation,
    Full,
}

impl ColorSubKind {
    #[inline]
    fn from_cmd_id(cmd_id: u8) -> Option<Self> {
        match cmd_id {
            0x00 => Some(Self::Hue),
            0x03 => Some(Self::Saturation),
            0x06 | 0x07 | 0x0A => Some(Self::Full),
            _ => None,
        }
    }

    #[inline]
    fn supersedes(self, existing: Self) -> bool {
        match self {
            Self::Hue => existing == Self::Hue,
            Self::Saturation => existing == Self::Saturation,
            Self::Full => true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GroupcastKind {
    /// `OnOff::Off` (`0x00`), `OnOff::OffWithEffect` (`0x40`), or `MoveToLevelWithOnOff(level == 0)`.
    Off,
    /// `OnOff::On` (`0x01`).
    On,
    /// `MoveToLevel` (`0x00`) or `MoveToLevelWithOnOff` (`0x04`, `level > 0`).
    Level { with_on_off: bool },
    /// Absolute `ColorControl` (`0x00` Hue, `0x03` Saturation, or `0x06 | 0x07 | 0x0A` Full).
    Color(ColorSubKind),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CoalescedGroupcastPayload {
    OnOff { on: bool },
    Zcl { src_ep: u8, cmd: CoalescedZclCmd },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct QueuedGroupcast {
    group_id: u16,
    payload: CoalescedGroupcastPayload,
    class: BroadcastClass,
    kind: GroupcastKind,
    enqueued_at_us: u64,
    throttled_counted: bool,
    seq: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct GroupcastSemantics {
    group_id: u16,
    kind: GroupcastKind,
}

impl GroupcastSemantics {
    #[inline]
    fn is_priority(self) -> bool {
        matches!(self.kind, GroupcastKind::Off | GroupcastKind::On)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BroadcastClass {
    /// 1-hop `Link Status` (`radius == 1`): exempt from the 9 s BTT sliding window.
    LinkStatus1Hop,
    /// Priority `Off`/`On` groupcast (has access to reserved Slot 7, 250 ms spacing).
    Priority,
    /// Interactive `Level`/`Color` groupcast (Two-Gear 550 ms / 1.2 s + 400 ms settle on Slot 7).
    Interactive,
    /// General/maintenance multi-hop broadcast (`MTORR`, `PermitJoin`, relative cmds, etc.; `< 5` in 9 s).
    General,
}

#[derive(Clone, Debug)]
struct QueuedBroadcast {
    tx: BroadcastTx,
    class: BroadcastClass,
    groupcast: Option<GroupcastSemantics>,
    /// Non-coalesceable state-mutating groupcast `(group_id, expected_on)`:
    /// `Some(true)` for `OnWithRecallGlobalScene`/`OnWithTimedOff` (`0x41`/`0x42`),
    /// `None` for `Toggle` (`0x02`) or `MoveWithOnOff`/`StepWithOnOff` (`0x05`/`0x06`).
    group_state_mutation: Option<(u16, Option<bool>)>,
    /// Cached group ID for any non-coalesceable APS groupcast (`groupcast.is_none()`),
    /// computed once at enqueue time so barrier checks never re-parse `ApsHeader`.
    non_coalesceable_group_id: Option<u16>,
    enqueued_at_us: Option<u64>,
    throttled_counted: bool,
    seq: u64,
}

impl QueuedBroadcast {
    #[inline]
    fn group_barrier_id(&self) -> Option<u16> {
        self.group_state_mutation
            .map(|(gid, _)| gid)
            .or(self.non_coalesceable_group_id)
    }

    #[inline]
    fn is_group_barrier_for(&self, target_gid: u16) -> bool {
        self.group_state_mutation
            .is_some_and(|(gid, _)| gid == target_gid)
            || self.non_coalesceable_group_id == Some(target_gid)
    }
}

/// Compact inline list of group IDs a bulb belongs to (16 bytes via boxed heap spill).
/// Avoids heap allocation and keeps `member_to_groups` cache-compact for the common case of
/// `<= 4` groups per bulb.
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(clippy::box_collection)] // Intentional: keeps SmallGroupList at 16B instead of 24B for cache density.
pub(crate) enum SmallGroupList {
    Inline { len: u8, buf: [u16; 4] },
    Heap(Box<Vec<u16>>),
}

impl Default for SmallGroupList {
    #[inline]
    fn default() -> Self {
        Self::Inline {
            len: 0,
            buf: [0; 4],
        }
    }
}

impl SmallGroupList {
    #[inline]
    pub(crate) fn as_slice(&self) -> &[u16] {
        match self {
            Self::Inline { len, buf } => &buf[..usize::from(*len)],
            Self::Heap(v) => v.as_slice(),
        }
    }

    #[inline]
    pub(crate) fn is_empty(&self) -> bool {
        match self {
            Self::Inline { len, .. } => *len == 0,
            Self::Heap(v) => v.is_empty(),
        }
    }

    pub(crate) fn push(&mut self, gid: u16) {
        match self {
            Self::Inline { len, buf } => {
                let idx = usize::from(*len);
                if idx < buf.len() {
                    buf[idx] = gid;
                    *len += 1;
                } else {
                    let mut v = Vec::with_capacity(8);
                    v.extend_from_slice(&buf[..]);
                    v.push(gid);
                    *self = Self::Heap(Box::new(v));
                }
            }
            Self::Heap(v) => v.push(gid),
        }
    }

    pub(crate) fn retain_not(&mut self, gid: u16) {
        match self {
            Self::Inline { len, buf } => {
                let mut write = 0usize;
                let count = usize::from(*len);
                for read in 0..count {
                    if buf[read] != gid {
                        buf[write] = buf[read];
                        write += 1;
                    }
                }
                buf[write..count].fill(0);
                *len = write as u8;
            }
            Self::Heap(v) => {
                v.retain(|&g| g != gid);
                if v.len() <= 4 {
                    let mut buf = [0u16; 4];
                    let len = v.len() as u8;
                    buf[..v.len()].copy_from_slice(v);
                    *self = Self::Inline { len, buf };
                }
            }
        }
    }
}

/// Small inline open-addressed map for pending `OnOff` commands in the current coalescing window.
///
/// Handles up to 32 distinct lights in a 64-slot L1-resident table with O(N) drain/reset,
/// automatically spilling to `Vec<(u16, bool)>` if a single window exceeds 32 lights.
#[derive(Clone, Debug)]
pub(crate) struct PendingOnOffMap {
    keys: [u16; 64],
    /// `0` = empty, `1` = Off, `2` = On, `3` = tombstone.
    pub(crate) states: [u8; 64],
    occupied: [u8; 32],
    pub(crate) occupied_len: usize,
    pub(crate) active_len: usize,
    pub(crate) overflow: Vec<(u16, bool)>,
}

impl Default for PendingOnOffMap {
    fn default() -> Self {
        Self {
            keys: [0; 64],
            states: [0; 64],
            occupied: [0; 32],
            occupied_len: 0,
            active_len: 0,
            overflow: Vec::new(),
        }
    }
}

impl PendingOnOffMap {
    #[inline]
    fn slot_for(addr: u16) -> usize {
        (addr.wrapping_mul(40503) >> 10) as usize & 63
    }

    #[inline]
    fn is_empty(&self) -> bool {
        self.active_len == 0 && self.overflow.is_empty()
    }

    #[inline]
    fn len(&self) -> usize {
        if !self.overflow.is_empty() {
            self.overflow.len()
        } else {
            self.active_len
        }
    }

    fn insert_overflow(&mut self, addr: u16, on: bool) -> bool {
        if let Some(entry) = self.overflow.iter_mut().find(|(k, _)| *k == addr) {
            entry.1 = on;
            true
        } else {
            self.overflow.push((addr, on));
            false
        }
    }

    #[inline]
    pub(crate) fn insert(&mut self, addr: u16, on: bool) -> bool {
        if !self.overflow.is_empty() {
            return self.insert_overflow(addr, on);
        }
        let val = if on { 2 } else { 1 };
        let mut slot = Self::slot_for(addr);
        let mut first_tombstone: Option<usize> = None;
        loop {
            let st = self.states[slot];
            if st == 0 {
                if let Some(ts) = first_tombstone {
                    self.keys[ts] = addr;
                    self.states[ts] = val;
                    self.active_len += 1;
                    return false;
                }
                if self.occupied_len == 32 {
                    self.spill_to_overflow();
                    return self.insert_overflow(addr, on);
                }
                self.keys[slot] = addr;
                self.states[slot] = val;
                self.occupied[self.occupied_len] = slot as u8;
                self.occupied_len += 1;
                self.active_len += 1;
                return false;
            }
            if st == 3 {
                if first_tombstone.is_none() {
                    first_tombstone = Some(slot);
                }
            } else if self.keys[slot] == addr {
                self.states[slot] = val;
                return true;
            }
            slot = (slot + 1) & 63;
        }
    }

    pub(crate) fn remove_if_off(&mut self, addr: u16) -> bool {
        if !self.overflow.is_empty() {
            if let Some(pos) = self.overflow.iter().position(|&(k, on)| k == addr && !on) {
                self.overflow.swap_remove(pos);
                return true;
            }
            return false;
        }
        if self.active_len == 0 {
            return false;
        }
        let mut slot = Self::slot_for(addr);
        loop {
            let st = self.states[slot];
            if st == 0 {
                return false;
            }
            if st != 3 && self.keys[slot] == addr {
                if st == 1 {
                    self.states[slot] = 3;
                    self.active_len -= 1;
                    if self.active_len == 0 {
                        for &occ_slot in &self.occupied[..self.occupied_len] {
                            self.states[usize::from(occ_slot)] = 0;
                        }
                        self.occupied_len = 0;
                    }
                    return true;
                }
                return false;
            }
            slot = (slot + 1) & 63;
        }
    }

    pub(crate) fn remove(&mut self, addr: u16) {
        if !self.overflow.is_empty() {
            if let Some(pos) = self.overflow.iter().position(|(k, _)| *k == addr) {
                self.overflow.swap_remove(pos);
            }
            return;
        }
        if self.active_len == 0 {
            return;
        }
        let mut slot = Self::slot_for(addr);
        loop {
            let st = self.states[slot];
            if st == 0 {
                return;
            }
            if st != 3 && self.keys[slot] == addr {
                self.states[slot] = 3;
                self.active_len -= 1;
                if self.active_len == 0 {
                    for &occ_slot in &self.occupied[..self.occupied_len] {
                        self.states[usize::from(occ_slot)] = 0;
                    }
                    self.occupied_len = 0;
                }
                return;
            }
            slot = (slot + 1) & 63;
        }
    }

    #[cold]
    fn spill_to_overflow(&mut self) {
        self.overflow.reserve(self.active_len + 1);
        for &slot in &self.occupied[..self.occupied_len] {
            let idx = usize::from(slot);
            let st = self.states[idx];
            self.states[idx] = 0;
            if st == 2 {
                self.overflow.push((self.keys[idx], true));
            } else if st == 1 {
                self.overflow.push((self.keys[idx], false));
            }
        }
        self.occupied_len = 0;
        self.active_len = 0;
    }

    #[inline]
    fn drain_split(&mut self, off_out: &mut Vec<u16>, on_out: &mut Vec<u16>) {
        if !self.overflow.is_empty() {
            for (addr, on) in self.overflow.drain(..) {
                if on {
                    on_out.push(addr);
                } else {
                    off_out.push(addr);
                }
            }
            return;
        }
        for &slot in &self.occupied[..self.occupied_len] {
            let idx = usize::from(slot);
            let st = self.states[idx];
            self.states[idx] = 0;
            if st == 2 {
                on_out.push(self.keys[idx]);
            } else if st == 1 {
                off_out.push(self.keys[idx]);
            }
        }
        self.occupied_len = 0;
        self.active_len = 0;
    }
}

/// O(T + M) in-place sorted difference: removes all elements in sorted `to_remove`
/// from sorted `targets`, preserving sorted order with zero allocations.
fn remove_sorted_in_place(targets: &mut Vec<u16>, to_remove: &[u16]) {
    let mut write = 0;
    let mut ri = 0;
    for read in 0..targets.len() {
        let t = targets[read];
        while ri < to_remove.len() && to_remove[ri] < t {
            ri += 1;
        }
        if ri < to_remove.len() && to_remove[ri] == t {
            ri += 1;
        } else {
            targets[write] = t;
            write += 1;
        }
    }
    targets.truncate(write);
}

#[inline]
fn record_canceled_aps_confirm(
    canceled: &mut Vec<(u16, u8, bool)>,
    dst_addr: u16,
    aps_counter: u8,
    is_superseded: bool,
) {
    const MAX_CANCELED_APS_CONFIRMS: usize = 256;
    if canceled.len() >= MAX_CANCELED_APS_CONFIRMS {
        canceled.remove(0);
    }
    canceled.push((dst_addr, aps_counter, is_superseded));
}

/// O(log N) removal of all `in_flight` entries for `addr` matching `pred` (zero heap allocs).
fn remove_in_flight_for_addr(
    in_flight: &mut FxHashMap<(u16, u8), UnicastTx>,
    next_in_flight_timeout_us: &mut u64,
    canceled_aps_confirms: &mut Vec<(u16, u8, bool)>,
    is_superseded: bool,
    addr: u16,
    pred: impl Fn(&UnicastTx) -> bool,
) {
    if in_flight.is_empty() {
        return;
    }
    loop {
        let mut counters = [0u8; 8];
        let mut n = 0usize;
        for (&(_, cnt), tx) in in_flight.range((addr, 0)..=(addr, u8::MAX)) {
            if pred(tx) {
                counters[n] = cnt;
                n += 1;
                if n == counters.len() {
                    break;
                }
            }
        }
        if n == 0 {
            break;
        }
        for &cnt in &counters[..n] {
            if let Some(removed) = in_flight.remove(&(addr, cnt)) {
                if removed.ack_request {
                    record_canceled_aps_confirm(
                        canceled_aps_confirms,
                        removed.dst_addr,
                        removed.aps_counter,
                        is_superseded,
                    );
                }
            }
        }
        if n < counters.len() {
            break;
        }
    }
    if in_flight.is_empty() {
        *next_in_flight_timeout_us = u64::MAX;
    }
}

/// Zigbee Burst & Storm Shaper.
#[derive(Clone, Debug)]
pub struct StormShaper {
    config: StormShaperConfig,
    /// Sliding-window timestamps (sorted ascending) of coordinator multi-hop broadcasts
    /// emitted within the last `BTT_WINDOW_US` (9 s), capped at `BTT_MAX_ACTIVE` (7).
    btt_tx_us: [u64; BTT_MAX_ACTIVE],
    btt_tx_len: usize,
    broadcast_queue: VecDeque<QueuedBroadcast>,
    /// Coalesced APS Groupcasts awaiting Two-Gear 9 s BTT eligibility.
    pending_groupcasts: VecDeque<QueuedGroupcast>,
    /// Monotonic sequence counter ordering `pending_groupcasts` and `broadcast_queue` entries.
    bcast_seq: u64,
    /// Timestamp of most recent coordinator multi-hop broadcast (excludes 1-hop `Link Status`).
    last_multihop_bcast_us: Option<u64>,
    /// Timestamp of most recent broadcast of any kind (used for 50 ms `Link Status` radio spacing).
    last_any_bcast_us: Option<u64>,
    /// Registered Zigbee groups: `group_id -> sorted, deduped member short addresses`.
    groups: FxHashMap<u16, Vec<u16>>,
    /// Reverse index: `member short address -> registered group_ids`.
    member_to_groups: FxHashMap<u16, SmallGroupList>,
    /// Known light On/Off states `(is_on, updated_at_us)` for TTL-bounded state deduplication.
    known_light_states: FxHashMap<u16, (bool, u64)>,
    /// Timestamp of the most recent [`Self::tick_into`] call (used by [`Self::update_light_state`]).
    last_tick_us: u64,
    /// Pending `OnOff` commands collected in the current coalescing window.
    pending_on_off: PendingOnOffMap,
    /// Pending Level/Color ZCL commands collected in the current coalescing window.
    pending_zcl: Vec<(u16, u8, CoalescedZclCmd)>,
    coalesce_window_start_us: Option<u64>,
    /// Paced unicast queue awaiting initial TX.
    unicast_queue: VecDeque<UnicastTx>,
    last_unicast_tx_us: Option<u64>,
    /// In-flight unicasts awaiting APS ACK, keyed by `(dst_addr, aps_counter)`.
    in_flight: FxHashMap<(u16, u8), UnicastTx>,
    /// Earliest timeout timestamp across `in_flight` (`u64::MAX` when empty) for O(1) idle ticks.
    next_in_flight_timeout_us: u64,
    /// Optional post-Groupcast staggered unicast verification probes.
    pending_verifications: Vec<PendingVerification>,
    /// Count of `pending_verifications` entries with `!probe_sent`.
    unsent_verifications: usize,
    /// Earliest `due_at_us` across unsent `pending_verifications` (`u64::MAX` when none).
    next_verification_due_us: u64,
    /// Earliest expiry timestamp across ACKed `pending_verifications` (`u64::MAX` when none).
    next_verification_expiry_us: u64,
    next_aps_counter: u8,
    next_zcl_tsn: u8,
    stats: StormShaperStats,
    /// Reusable scratch buffer for `Off` target short addresses during `flush_coalescer`.
    targets_off_scratch: Vec<u16>,
    /// Reusable scratch buffer for `On` target short addresses during `flush_coalescer`.
    targets_on_scratch: Vec<u16>,
    /// Reusable sorted scratch buffer for `(group_id, matched_count)` during `flush_coalescer`.
    cand_scratch: Vec<(u16, usize)>,
    /// Superseded or purged `ack_request == true` unicasts `(dst_addr, aps_counter, is_superseded)`
    /// awaiting host-side `AF_DATA_CONFIRM` resolution.
    canceled_aps_confirms: Vec<(u16, u8, bool)>,
}

impl StormShaper {
    pub fn new(config: StormShaperConfig) -> Self {
        Self {
            config,
            btt_tx_us: [0; BTT_MAX_ACTIVE],
            btt_tx_len: 0,
            broadcast_queue: VecDeque::new(),
            pending_groupcasts: VecDeque::new(),
            bcast_seq: 0,
            last_multihop_bcast_us: None,
            last_any_bcast_us: None,
            groups: FxHashMap::default(),
            member_to_groups: FxHashMap::default(),
            known_light_states: FxHashMap::default(),
            last_tick_us: 0,
            pending_on_off: PendingOnOffMap::default(),
            pending_zcl: Vec::new(),
            coalesce_window_start_us: None,
            unicast_queue: VecDeque::new(),
            last_unicast_tx_us: None,
            in_flight: FxHashMap::default(),
            next_in_flight_timeout_us: u64::MAX,
            pending_verifications: Vec::new(),
            unsent_verifications: 0,
            next_verification_due_us: u64::MAX,
            next_verification_expiry_us: u64::MAX,
            next_aps_counter: 1,
            next_zcl_tsn: 1,
            stats: StormShaperStats::default(),
            targets_off_scratch: Vec::new(),
            targets_on_scratch: Vec::new(),
            cand_scratch: Vec::new(),
            canceled_aps_confirms: Vec::new(),
        }
    }

    /// Drain superseded or purged `ack_request == true` unicasts
    /// `(dst_addr, aps_counter, is_superseded)` so callers (e.g. ZNP `PendingAfConfirm`) can
    /// resolve them immediately instead of waiting for timeout.
    pub fn take_canceled_aps_confirms(&mut self) -> Vec<(u16, u8, bool)> {
        core::mem::take(&mut self.canceled_aps_confirms)
    }

    pub fn config(&self) -> &StormShaperConfig {
        &self.config
    }

    pub fn stats(&self) -> StormShaperStats {
        self.stats
    }

    pub fn in_flight_count(&self) -> usize {
        self.in_flight.len()
    }

    pub fn queued_broadcast_count(&self) -> usize {
        self.broadcast_queue.len()
    }

    pub fn queued_unicast_count(&self) -> usize {
        self.unicast_queue.len()
    }

    /// Return `true` if `short_addr` belongs to at least one registered Zigbee group.
    pub fn is_in_registered_group(&self, short_addr: u16) -> bool {
        self.member_to_groups.contains_key(&short_addr)
    }

    /// Register a Zigbee Group and its member short addresses for automatic burst coalescing.
    pub fn register_group(&mut self, group_id: u16, members: impl IntoIterator<Item = u16>) {
        // Remove stale reverse-index entries if re-registering an existing group.
        if let Some(old_members) = self.groups.remove(&group_id) {
            for old_m in old_members {
                if let Some(gids) = self.member_to_groups.get_mut(&old_m) {
                    gids.retain_not(group_id);
                    if gids.is_empty() {
                        self.member_to_groups.remove(&old_m);
                    }
                }
            }
        }
        let mut new_members: Vec<u16> = members.into_iter().collect();
        insertion_sort_by_key(&mut new_members, |&x| x);
        new_members.dedup();
        for &m in &new_members {
            self.member_to_groups.entry(m).or_default().push(group_id);
        }
        self.groups.insert(group_id, new_members);
    }

    /// Record a light's known On/Off state at `self.last_tick_us` (backwards-compatible wrapper
    /// around [`Self::update_light_state_at`]).
    pub fn update_light_state(&mut self, short_addr: u16, is_on: bool) {
        self.update_light_state_at(short_addr, is_on, self.last_tick_us);
    }

    /// Record a light's known On/Off state with an explicit timestamp `now_us` for TTL-bounded
    /// deduplication.
    pub fn update_light_state_at(&mut self, short_addr: u16, is_on: bool, now_us: u64) {
        if !self.known_light_states.contains_key(&short_addr)
            && self.known_light_states.len() >= MAX_KNOWN_LIGHT_STATES
        {
            let ttl = self.config.state_ttl_us;
            if ttl > 0 {
                self.known_light_states
                    .retain(|_, &mut (_, ts)| now_us.saturating_sub(ts) < ttl);
            }
            if self.known_light_states.len() >= MAX_KNOWN_LIGHT_STATES {
                if let Some(oldest_addr) = self
                    .known_light_states
                    .iter()
                    .min_by_key(|(_, &(_, ts))| ts)
                    .map(|(&addr, _)| addr)
                {
                    self.known_light_states.remove(&oldest_addr);
                }
            }
        }
        self.known_light_states.insert(short_addr, (is_on, now_us));
    }

    /// Evict a light's cached On/Off state so the next command is never deduplicated.
    pub fn invalidate_light_state(&mut self, short_addr: u16) {
        self.known_light_states.remove(&short_addr);
    }

    /// Configure the deduplication state cache TTL in microseconds (`0` disables dedup).
    pub fn set_state_ttl_us(&mut self, ttl_us: u64) {
        self.config.state_ttl_us = ttl_us;
    }

    /// Enable or disable the optional post-Groupcast staggered unicast verification sweep.
    ///
    /// When enabled, emitting an APS Groupcast `On`/`Off` schedules ZCL `ReadAttributes(OnOff)`
    /// probes for every member of that group spaced by `delay_us + idx * stagger_us`.
    /// Disabling clears any pending verifications.
    pub fn set_verification_sweep(&mut self, enabled: bool, delay_us: u64, stagger_us: u64) {
        self.config.verification_sweep_enabled = enabled;
        self.config.verification_delay_us = delay_us;
        self.config.verification_stagger_us = stagger_us;
        if !enabled {
            self.pending_verifications.clear();
            self.unsent_verifications = 0;
            self.next_verification_due_us = u64::MAX;
            self.next_verification_expiry_us = u64::MAX;
        }
    }

    fn refresh_verification_wakeup(&mut self) {
        let mut unsent = 0usize;
        let mut min_due = u64::MAX;
        let mut min_expiry = u64::MAX;
        for v in &self.pending_verifications {
            if !v.probe_sent {
                unsent += 1;
                if v.due_at_us < min_due {
                    min_due = v.due_at_us;
                }
            } else if v.probe_aps_counter.is_none() {
                min_expiry = min_expiry.min(
                    v.probe_sent_at_us
                        .saturating_add(DEFAULT_VERIFICATION_TIMEOUT_US),
                );
            }
        }
        self.unsent_verifications = unsent;
        self.next_verification_due_us = min_due;
        self.next_verification_expiry_us = min_expiry;
    }

    /// Return the number of unconfirmed post-Groupcast verification entries currently tracked.
    pub fn pending_verifications(&self) -> usize {
        self.pending_verifications.len()
    }

    /// Report a light's actual observed On/Off state at `now_us` (e.g., from a ZCL
    /// `ReadAttributesResponse` or `ReportAttributes`).
    ///
    /// Updates `known_light_states` and resolves any pending post-Groupcast verification for
    /// `short_addr`: if `actual_on == expected_on`, the pending verification is cancelled;
    /// if `actual_on != expected_on`, a corrective unicast `OnOff` command is enqueued.
    pub fn confirm_light_state(&mut self, short_addr: u16, actual_on: bool, now_us: u64) {
        self.update_light_state_at(short_addr, actual_on, now_us);
        if let Some(pos) = self
            .pending_verifications
            .iter()
            .position(|v| v.dst_addr == short_addr)
        {
            let pending = self.pending_verifications.swap_remove(pos);
            if let Some(cnt) = pending.probe_aps_counter {
                if matches!(
                    self.in_flight.get(&(short_addr, cnt)),
                    Some(tx) if tx.cluster_id == CLUSTER_ON_OFF && tx.dst_ep == 1
                ) {
                    self.in_flight.remove(&(short_addr, cnt));
                    if self.in_flight.is_empty() {
                        self.next_in_flight_timeout_us = u64::MAX;
                    }
                }
            }
            if self.pending_verifications.is_empty() {
                self.unsent_verifications = 0;
                self.next_verification_due_us = u64::MAX;
                self.next_verification_expiry_us = u64::MAX;
            } else if !pending.probe_sent {
                self.unsent_verifications = self.unsent_verifications.saturating_sub(1);
                if self.unsent_verifications == 0 {
                    self.next_verification_due_us = u64::MAX;
                } else if pending.due_at_us == self.next_verification_due_us {
                    self.refresh_verification_wakeup();
                }
            } else if pending.probe_aps_counter.is_none()
                && pending
                    .probe_sent_at_us
                    .saturating_add(DEFAULT_VERIFICATION_TIMEOUT_US)
                    == self.next_verification_expiry_us
            {
                self.refresh_verification_wakeup();
            }
            if actual_on != pending.expected_on {
                let tsn = self.alloc_zcl_tsn();
                let cmd = if pending.expected_on {
                    OnOffCmd::On
                } else {
                    OnOffCmd::Off
                };
                let zcl = build_zcl_on_off(tsn, cmd);
                if self.enqueue_unicast(short_addr, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, zcl) {
                    self.stats.verification_retries_enqueued += 1;
                }
            }
        }
    }

    pub fn known_light_state(&self, short_addr: u16) -> Option<bool> {
        self.known_light_states.get(&short_addr).map(|&(on, _)| on)
    }

    #[inline]
    fn is_level_with_on_off_cmd(tx: &UnicastTx) -> bool {
        tx.cluster_id == CLUSTER_LEVEL_CONTROL
            && tx.dst_ep == 1
            && tx.payload.len() >= 3
            && (tx.payload[0] & 0x0F) == 0x01
            && matches!(tx.payload[2], 0x04 | 0x05 | 0x06)
    }

    #[inline]
    fn is_uncancelled_state_mutating_tx(tx: &UnicastTx) -> bool {
        if tx.dst_ep != 1 || tx.payload.len() < 3 || (tx.payload[0] & 0x0F) != 0x01 {
            return false;
        }
        let cmd_id = tx.payload[2];
        match tx.cluster_id {
            CLUSTER_ON_OFF => {
                matches!(cmd_id, 0x00 | 0x01 | 0x02 | 0x40 | 0x41 | 0x42)
                    && !Self::is_coalesceable_actuator_zcl(tx.cluster_id, &tx.payload)
            }
            CLUSTER_LEVEL_CONTROL => matches!(cmd_id, 0x04 | 0x05 | 0x06),
            _ => false,
        }
    }

    #[inline]
    fn has_opposing_queued_groupcast(&self, short_addr: u16, target_on: bool) -> bool {
        if self.pending_groupcasts.is_empty() && self.broadcast_queue.is_empty() {
            return false;
        }
        let Some(groups) = self.member_to_groups.get(&short_addr) else {
            return false;
        };
        let kind_opposes = |kind: GroupcastKind| {
            if target_on {
                matches!(kind, GroupcastKind::Off)
            } else {
                matches!(
                    kind,
                    GroupcastKind::On | GroupcastKind::Level { with_on_off: true }
                )
            }
        };
        for &gid in groups.as_slice() {
            if self
                .pending_groupcasts
                .iter()
                .any(|q| q.group_id == gid && kind_opposes(q.kind))
            {
                return true;
            }
            if self.broadcast_queue.iter().any(|q| {
                matches!(
                    q.groupcast,
                    Some(GroupcastSemantics { group_id, kind })
                        if group_id == gid && kind_opposes(kind)
                ) || matches!(
                    q.group_state_mutation,
                    Some((group_id, expected_on))
                        if group_id == gid && expected_on.is_none_or(|t| t != target_on)
                )
            }) {
                return true;
            }
        }
        false
    }

    /// O(M + T) two-pointer safety check over sorted `members` and sorted `targets`:
    /// every group member must be either in `targets` or freshly known (within `state_ttl_us`)
    /// to be in `target_on` and NOT commanded to the opposite polarity in the same window.
    fn group_safe_two_pointer(
        &self,
        members: &[u16],
        targets: &[u16],
        opposite_targets: &[u16],
        target_on: bool,
        now_us: u64,
    ) -> bool {
        let mut mi = 0;
        let mut ti = 0;
        while mi < members.len() {
            let m = members[mi];
            while ti < targets.len() && targets[ti] < m {
                ti += 1;
            }
            if ti < targets.len() && targets[ti] == m {
                ti += 1;
            } else {
                if !opposite_targets.is_empty() && opposite_targets.binary_search(&m).is_ok() {
                    return false;
                }
                let Some(&(state, updated_at_us)) = self.known_light_states.get(&m) else {
                    return false;
                };
                if self.config.state_ttl_us == 0
                    || state != target_on
                    || now_us.saturating_sub(updated_at_us) >= self.config.state_ttl_us
                {
                    return false;
                }
                if self.has_opposing_queued_groupcast(m, target_on) {
                    return false;
                }
                if self.unicast_queue.iter().any(|tx| {
                    tx.dst_addr == m
                        && ((tx.cluster_id == CLUSTER_ON_OFF && tx.dst_ep == 1)
                            || Self::is_level_with_on_off_cmd(tx))
                }) {
                    return false;
                }
                if self.in_flight.range((m, 0)..=(m, u8::MAX)).any(|(_, tx)| {
                    Self::is_state_mutating_on_off_or_level(tx.cluster_id, tx.dst_ep, &tx.payload)
                }) {
                    return false;
                }
                if self
                    .pending_verifications
                    .iter()
                    .any(|v| v.dst_addr == m && v.expected_on != target_on)
                {
                    return false;
                }
                if self.pending_zcl.iter().any(|(addr, _, cmd)| {
                    *addr == m
                        && cmd.cluster_id == CLUSTER_LEVEL_CONTROL
                        && cmd.cmd_id == ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF
                        && cmd.payload_len >= 1
                        && (cmd.payload[0] > 0) != target_on
                }) {
                    return false;
                }
            }
            mi += 1;
        }
        true
    }

    #[inline]
    fn is_fresh_state_match(&self, short_addr: u16, target_on: bool, now_us: u64) -> bool {
        if self.config.state_ttl_us == 0 || self.known_light_states.is_empty() {
            return false;
        }
        if !matches!(
            self.known_light_states.get(&short_addr),
            Some(&(state, updated_at_us))
                if state == target_on
                    && now_us.saturating_sub(updated_at_us) < self.config.state_ttl_us
        ) {
            return false;
        }
        if self.has_opposing_queued_groupcast(short_addr, target_on) {
            return false;
        }
        let on_off_barrier = self.unicast_barrier_start(short_addr, 1, CLUSTER_ON_OFF);
        if self.unicast_queue.iter().enumerate().any(|(idx, tx)| {
            tx.dst_addr == short_addr
                && if idx < on_off_barrier {
                    Self::is_state_mutating_on_off_or_level(tx.cluster_id, tx.dst_ep, &tx.payload)
                } else {
                    Self::is_uncancelled_state_mutating_tx(tx)
                }
        }) {
            return false;
        }
        if self
            .in_flight
            .range((short_addr, 0)..=(short_addr, u8::MAX))
            .any(|(_, tx)| {
                Self::is_state_mutating_on_off_or_level(tx.cluster_id, tx.dst_ep, &tx.payload)
            })
        {
            return false;
        }
        true
    }

    fn unicast_barrier_start_in(
        unicast_queue: &VecDeque<UnicastTx>,
        dst_addr: u16,
        dst_ep: u8,
        cluster_id: u16,
    ) -> usize {
        unicast_queue
            .iter()
            .rposition(|u| {
                if u.dst_addr != dst_addr || u.dst_ep != dst_ep {
                    return false;
                }
                if u.cluster_id == cluster_id {
                    return !Self::is_coalesceable_actuator_zcl(u.cluster_id, &u.payload);
                }
                if ((cluster_id == CLUSTER_LEVEL_CONTROL && u.cluster_id == CLUSTER_ON_OFF)
                    || (cluster_id == CLUSTER_ON_OFF && u.cluster_id == CLUSTER_LEVEL_CONTROL))
                    && !Self::is_coalesceable_actuator_zcl(u.cluster_id, &u.payload)
                {
                    return true;
                }
                if ((cluster_id == CLUSTER_ON_OFF
                    && matches!(u.cluster_id, CLUSTER_LEVEL_CONTROL | CLUSTER_COLOR_CONTROL))
                    || (cluster_id == CLUSTER_LEVEL_CONTROL
                        && u.cluster_id == CLUSTER_COLOR_CONTROL))
                    && u.payload.len() >= 3
                    && (u.payload[0] & 0x03) == 0x01
                {
                    return true;
                }
                u.payload.len() >= 3
                    && (u.payload[0] & 0x0F) == 0x01
                    && match u.cluster_id {
                        CLUSTER_ON_OFF => {
                            matches!(u.payload[2], 0x00 | 0x01 | 0x02 | 0x40 | 0x41 | 0x42)
                        }
                        CLUSTER_LEVEL_CONTROL => matches!(u.payload[2], 0x04 | 0x05 | 0x06),
                        _ => false,
                    }
            })
            .map_or(0, |idx| idx + 1)
    }

    #[inline]
    fn unicast_barrier_start(&self, dst_addr: u16, dst_ep: u8, cluster_id: u16) -> usize {
        Self::unicast_barrier_start_in(&self.unicast_queue, dst_addr, dst_ep, cluster_id)
    }

    #[allow(clippy::too_many_arguments)]
    fn cancel_actuator_unicasts_in(
        unicast_queue: &mut VecDeque<UnicastTx>,
        in_flight: &mut FxHashMap<(u16, u8), UnicastTx>,
        next_in_flight_timeout_us: &mut u64,
        canceled_aps_confirms: &mut Vec<(u16, u8, bool)>,
        short_addr: u16,
        cluster_id: u16,
        pred: impl Fn(&UnicastTx) -> bool,
    ) {
        let barrier_start =
            Self::unicast_barrier_start_in(unicast_queue, short_addr, 1, cluster_id);
        if barrier_start == 0 {
            remove_in_flight_for_addr(
                in_flight,
                next_in_flight_timeout_us,
                canceled_aps_confirms,
                true,
                short_addr,
                |tx| {
                    tx.dst_ep == 1
                        && tx.cluster_id == cluster_id
                        && Self::is_coalesceable_actuator_zcl(tx.cluster_id, &tx.payload)
                        && pred(tx)
                },
            );
        }
        if barrier_start < unicast_queue.len() {
            let mut i = barrier_start;
            while i < unicast_queue.len() {
                let remove = {
                    let tx = &unicast_queue[i];
                    tx.dst_addr == short_addr
                        && tx.dst_ep == 1
                        && tx.cluster_id == cluster_id
                        && Self::is_coalesceable_actuator_zcl(tx.cluster_id, &tx.payload)
                        && pred(tx)
                };
                if remove {
                    if let Some(removed) = unicast_queue.remove(i) {
                        if removed.ack_request {
                            record_canceled_aps_confirm(
                                canceled_aps_confirms,
                                removed.dst_addr,
                                removed.aps_counter,
                                true,
                            );
                        }
                    }
                } else {
                    i += 1;
                }
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn cancel_actuator_unicasts_multi_in(
        unicast_queue: &mut VecDeque<UnicastTx>,
        in_flight: &mut FxHashMap<(u16, u8), UnicastTx>,
        next_in_flight_timeout_us: &mut u64,
        canceled_aps_confirms: &mut Vec<(u16, u8, bool)>,
        short_addr: u16,
        pred: impl Fn(&UnicastTx) -> bool,
    ) {
        let cluster_bit = |cluster_id: u16| -> u8 {
            match cluster_id {
                CLUSTER_ON_OFF => 1 << 0,
                CLUSTER_LEVEL_CONTROL => 1 << 1,
                CLUSTER_COLOR_CONTROL => 1 << 2,
                _ => 0,
            }
        };
        let mut all_blocked = false;
        let mut blocked_clusters: u8 = 0;
        let mut idx = unicast_queue.len();
        while idx > 0 {
            idx -= 1;
            let is_target = {
                let tx = &unicast_queue[idx];
                tx.dst_addr == short_addr && tx.dst_ep == 1
            };
            if !is_target {
                continue;
            }
            let (cbit, is_coalesceable, is_mutating_onoff_level, is_cluster_specific, matches_pred) = {
                let tx = &unicast_queue[idx];
                let coal = Self::is_coalesceable_actuator_zcl(tx.cluster_id, &tx.payload);
                let mut_ol =
                    Self::is_state_mutating_on_off_or_level(tx.cluster_id, tx.dst_ep, &tx.payload);
                let cluster_specific = tx.payload.len() >= 3 && (tx.payload[0] & 0x03) == 0x01;
                (
                    cluster_bit(tx.cluster_id),
                    coal,
                    mut_ol,
                    cluster_specific,
                    coal && pred(tx),
                )
            };
            let blocked = (blocked_clusters & cbit) != 0
                || ((blocked_clusters & (1 << 0)) != 0 && is_mutating_onoff_level);
            if matches_pred && !blocked {
                if let Some(removed) = unicast_queue.remove(idx) {
                    if removed.ack_request {
                        record_canceled_aps_confirm(
                            canceled_aps_confirms,
                            removed.dst_addr,
                            removed.aps_counter,
                            true,
                        );
                    }
                }
            } else if is_mutating_onoff_level {
                all_blocked = true;
                break;
            } else {
                if !is_coalesceable && cbit != 0 {
                    if (cbit & ((1 << 0) | (1 << 1))) != 0 {
                        blocked_clusters |= (1 << 0) | (1 << 1);
                    } else {
                        blocked_clusters |= cbit;
                    }
                }
                if (cbit & ((1 << 1) | (1 << 2))) != 0 && is_cluster_specific {
                    blocked_clusters |= 1 << 0;
                }
            }
        }
        if !all_blocked {
            remove_in_flight_for_addr(
                in_flight,
                next_in_flight_timeout_us,
                canceled_aps_confirms,
                true,
                short_addr,
                |tx| {
                    tx.dst_ep == 1
                        && (blocked_clusters & cluster_bit(tx.cluster_id)) == 0
                        && !((blocked_clusters & (1 << 0)) != 0
                            && Self::is_state_mutating_on_off_or_level(
                                tx.cluster_id,
                                tx.dst_ep,
                                &tx.payload,
                            ))
                        && Self::is_coalesceable_actuator_zcl(tx.cluster_id, &tx.payload)
                        && pred(tx)
                },
            );
        }
    }

    #[inline]
    fn cancel_actuator_unicasts_for_cluster(
        &mut self,
        short_addr: u16,
        cluster_id: u16,
        pred: impl Fn(&UnicastTx) -> bool,
    ) {
        Self::cancel_actuator_unicasts_in(
            &mut self.unicast_queue,
            &mut self.in_flight,
            &mut self.next_in_flight_timeout_us,
            &mut self.canceled_aps_confirms,
            short_addr,
            cluster_id,
            pred,
        );
    }

    fn cancel_off_superseded_unicasts(&mut self, short_addr: u16) {
        Self::cancel_actuator_unicasts_multi_in(
            &mut self.unicast_queue,
            &mut self.in_flight,
            &mut self.next_in_flight_timeout_us,
            &mut self.canceled_aps_confirms,
            short_addr,
            |tx| {
                matches!(
                    tx.cluster_id,
                    CLUSTER_ON_OFF | CLUSTER_LEVEL_CONTROL | CLUSTER_COLOR_CONTROL
                )
            },
        );
    }

    fn cancel_on_superseded_unicasts(&mut self, short_addr: u16) {
        Self::cancel_actuator_unicasts_multi_in(
            &mut self.unicast_queue,
            &mut self.in_flight,
            &mut self.next_in_flight_timeout_us,
            &mut self.canceled_aps_confirms,
            short_addr,
            |tx| {
                tx.cluster_id == CLUSTER_ON_OFF
                    || (tx.cluster_id == CLUSTER_LEVEL_CONTROL
                        && tx.payload[2] == ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF
                        && tx.payload.get(3) == Some(&0))
            },
        );
    }

    fn cancel_pending_verifications_for(
        &mut self,
        short_addr: u16,
        pred: impl Fn(&PendingVerification) -> bool,
    ) {
        if self.pending_verifications.is_empty() {
            return;
        }
        let before = self.pending_verifications.len();
        let in_flight = &mut self.in_flight;
        let next_timeout = &mut self.next_in_flight_timeout_us;
        self.pending_verifications.retain(|v| {
            let remove = v.dst_addr == short_addr && pred(v);
            if remove {
                if let Some(cnt) = v.probe_aps_counter {
                    if matches!(
                        in_flight.get(&(short_addr, cnt)),
                        Some(tx) if tx.cluster_id == CLUSTER_ON_OFF && tx.dst_ep == 1
                    ) {
                        in_flight.remove(&(short_addr, cnt));
                        if in_flight.is_empty() {
                            *next_timeout = u64::MAX;
                        }
                    }
                }
            }
            !remove
        });
        if self.pending_verifications.len() != before {
            self.refresh_verification_wakeup();
        }
    }

    fn cancel_group_verifications_if(
        &mut self,
        group_id: u16,
        pred: impl Fn(&PendingVerification) -> bool,
    ) {
        if self.pending_verifications.is_empty() {
            return;
        }
        let Some(members) = self.groups.get(&group_id) else {
            return;
        };
        let before = self.pending_verifications.len();
        let in_flight = &mut self.in_flight;
        let next_timeout = &mut self.next_in_flight_timeout_us;
        self.pending_verifications.retain(|v| {
            let remove = members.contains(&v.dst_addr) && pred(v);
            if remove {
                if let Some(cnt) = v.probe_aps_counter {
                    if matches!(
                        in_flight.get(&(v.dst_addr, cnt)),
                        Some(tx) if tx.cluster_id == CLUSTER_ON_OFF && tx.dst_ep == 1
                    ) {
                        in_flight.remove(&(v.dst_addr, cnt));
                        if in_flight.is_empty() {
                            *next_timeout = u64::MAX;
                        }
                    }
                }
            }
            !remove
        });
        if self.pending_verifications.len() != before {
            self.refresh_verification_wakeup();
        }
    }

    #[inline]
    fn is_state_mutating_on_off_or_level(cluster_id: u16, dst_ep: u8, payload: &[u8]) -> bool {
        if dst_ep != 1 || payload.len() < 3 || (payload[0] & 0x0F) != 0x01 {
            return false;
        }
        let cmd_id = payload[2];
        match cluster_id {
            CLUSTER_ON_OFF => matches!(cmd_id, 0x00 | 0x01 | 0x02 | 0x40 | 0x41 | 0x42),
            CLUSTER_LEVEL_CONTROL => matches!(cmd_id, 0x04 | 0x05 | 0x06),
            _ => false,
        }
    }

    #[inline]
    fn is_coalesceable_actuator_cmd(cluster_id: u16, cmd_id: u8) -> bool {
        match cluster_id {
            CLUSTER_ON_OFF => matches!(cmd_id, 0x00 | 0x01 | 0x40),
            CLUSTER_LEVEL_CONTROL => matches!(cmd_id, 0x00 | 0x04),
            CLUSTER_COLOR_CONTROL => ColorSubKind::from_cmd_id(cmd_id).is_some(),
            _ => false,
        }
    }

    fn has_supersedeable_queued_unicast(
        &self,
        dst_addr: u16,
        dst_ep: u8,
        src_ep: u8,
        cluster_id: u16,
        profile_id: u16,
        incoming_cmd_id: u8,
    ) -> bool {
        if profile_id == PROFILE_ZDO
            || dst_ep == 0
            || !Self::is_coalesceable_actuator_cmd(cluster_id, incoming_cmd_id)
        {
            return false;
        }
        let barrier_start = self.unicast_barrier_start(dst_addr, dst_ep, cluster_id);
        self.unicast_queue.iter().skip(barrier_start).any(|u| {
            u.dst_addr == dst_addr
                && u.dst_ep == dst_ep
                && u.src_ep == src_ep
                && u.cluster_id == cluster_id
                && u.profile_id == profile_id
                && Self::is_coalesceable_actuator_zcl(u.cluster_id, &u.payload)
                && Self::zcl_cmd_supersedes(cluster_id, incoming_cmd_id, u.payload[2])
        })
    }

    /// Enqueue a light `OnOff` command into the coalescing window.
    ///
    /// Returns `false` if deduplicated because the light is freshly known (within `state_ttl_us`)
    /// to be in state `on`.
    #[inline]
    pub fn enqueue_light_on_off(&mut self, short_addr: u16, on: bool, now_us: u64) -> bool {
        let fresh_match = self.is_fresh_state_match(short_addr, on, now_us);
        if !fresh_match && !self.member_to_groups.contains_key(&short_addr) {
            // Ungrouped lights can never coalesce into an APS Groupcast: bypass the
            // 100 ms coalesce window and enqueue directly to the paced unicast queue.
            // Check capacity first so a full queue with nothing to cancel/supersede
            // returns `false` without mutating state. Otherwise cancel superseded
            // cross-cluster unicasts BEFORE `enqueue_unicast` so `barrier_start` no
            // longer blocks same-cluster OnOff superseding.
            let incoming_cmd_id = if on { 0x01 } else { 0x00 };
            let level_barrier = self.unicast_barrier_start(short_addr, 1, CLUSTER_LEVEL_CONTROL);
            let color_barrier = if !on {
                self.unicast_barrier_start(short_addr, 1, CLUSTER_COLOR_CONTROL)
            } else {
                self.unicast_queue.len()
            };
            let has_slot = self.unicast_queue.len() < self.config.max_unicast_queue
                || if !on {
                    self.unicast_queue.iter().skip(level_barrier).any(|tx| {
                        tx.dst_addr == short_addr
                            && tx.dst_ep == 1
                            && tx.cluster_id == CLUSTER_LEVEL_CONTROL
                            && Self::is_coalesceable_actuator_zcl(tx.cluster_id, &tx.payload)
                    }) || self.unicast_queue.iter().skip(color_barrier).any(|tx| {
                        tx.dst_addr == short_addr
                            && tx.dst_ep == 1
                            && tx.cluster_id == CLUSTER_COLOR_CONTROL
                            && Self::is_coalesceable_actuator_zcl(tx.cluster_id, &tx.payload)
                    })
                } else {
                    self.unicast_queue.iter().skip(level_barrier).any(|tx| {
                        tx.dst_addr == short_addr
                            && tx.dst_ep == 1
                            && tx.cluster_id == CLUSTER_LEVEL_CONTROL
                            && Self::is_coalesceable_actuator_zcl(tx.cluster_id, &tx.payload)
                            && tx.payload[2] == ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF
                            && tx.payload.get(3) == Some(&0)
                    })
                }
                || self.has_supersedeable_queued_unicast(
                    short_addr,
                    1,
                    1,
                    CLUSTER_ON_OFF,
                    PROFILE_HA,
                    incoming_cmd_id,
                );
            if !has_slot {
                return false;
            }
            if !on {
                if !self.pending_zcl.is_empty() {
                    let before = self.pending_zcl.len();
                    self.pending_zcl.retain(|(addr, _, _)| *addr != short_addr);
                    self.stats.deduped_commands += (before - self.pending_zcl.len()) as u64;
                }
                self.cancel_off_superseded_unicasts(short_addr);
            } else {
                if !self.pending_zcl.is_empty() {
                    let before = self.pending_zcl.len();
                    self.pending_zcl.retain(|(addr, _, cmd)| {
                        !(*addr == short_addr
                            && cmd.cluster_id == CLUSTER_LEVEL_CONTROL
                            && cmd.cmd_id == ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF
                            && cmd.payload_len >= 1
                            && cmd.payload[0] == 0)
                    });
                    self.stats.deduped_commands += (before - self.pending_zcl.len()) as u64;
                }
                self.cancel_on_superseded_unicasts(short_addr);
            }
            let tsn = self.alloc_zcl_tsn();
            let cmd = if on { OnOffCmd::On } else { OnOffCmd::Off };
            let zcl = build_zcl_on_off(tsn, cmd);
            return self.enqueue_unicast(short_addr, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, zcl);
        }
        if !on {
            if !self.pending_zcl.is_empty() {
                let before = self.pending_zcl.len();
                self.pending_zcl.retain(|(addr, _, _)| *addr != short_addr);
                self.stats.deduped_commands += (before - self.pending_zcl.len()) as u64;
            }
            self.cancel_off_superseded_unicasts(short_addr);
        } else {
            if !self.pending_zcl.is_empty() {
                let before = self.pending_zcl.len();
                self.pending_zcl.retain(|(addr, _, cmd)| {
                    !(*addr == short_addr
                        && cmd.cluster_id == CLUSTER_LEVEL_CONTROL
                        && cmd.cmd_id == ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF
                        && cmd.payload_len >= 1
                        && cmd.payload[0] == 0)
                });
                self.stats.deduped_commands += (before - self.pending_zcl.len()) as u64;
            }
            self.cancel_on_superseded_unicasts(short_addr);
        }
        if fresh_match {
            self.cancel_pending_verifications_for(short_addr, |v| {
                v.expected_on != on || v.probe_sent
            });
            self.pending_on_off.remove(short_addr);
            if self.pending_on_off.is_empty() && self.pending_zcl.is_empty() {
                self.coalesce_window_start_us = None;
            }
            self.stats.deduped_commands += 1;
            return false;
        }
        self.cancel_pending_verifications_for(short_addr, |_| true);
        if self.coalesce_window_start_us.is_none() {
            self.coalesce_window_start_us = Some(now_us);
        }
        if self.pending_on_off.insert(short_addr, on) {
            self.stats.deduped_commands += 1;
        }
        true
    }

    /// Encode a cluster-specific ZCL command (`disable_default_response = true` per ZCL §2.5.12.2).
    fn encode_coalesced_zcl(&mut self, cmd: &CoalescedZclCmd) -> Vec<u8> {
        let tsn = self.alloc_zcl_tsn();
        let body = cmd.payload_slice();
        let mut hdr = [0u8; 5];
        let hdr_len = ZclHeader::cluster_cmd(tsn, cmd.cmd_id).encode_into(&mut hdr);
        let mut out = Vec::with_capacity(hdr_len + body.len());
        out.extend_from_slice(&hdr[..hdr_len]);
        out.extend_from_slice(body);
        out
    }

    fn invalidate_state_for_level_with_on_off(&mut self, short_addr: u16, cmd: &CoalescedZclCmd) {
        if cmd.cluster_id == CLUSTER_LEVEL_CONTROL
            && cmd.cmd_id == ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF
            && cmd.payload_len >= 1
        {
            let implied_on = cmd.payload[0] > 0;
            if matches!(
                self.known_light_states.get(&short_addr),
                Some(&(st, _)) if st != implied_on
            ) {
                self.known_light_states.remove(&short_addr);
            }
            self.cancel_pending_verifications_for(short_addr, |v| v.expected_on != implied_on);
        }
    }

    /// Enqueue a light Level (`0x0008`) or Color (`0x0300`) cluster command into the
    /// full-group coalescing window.
    ///
    /// Coalesces into an APS Groupcast (`disable_default_response = true`) ONLY when 100% of
    /// a registered group's members (`matched == members.len()`, `matched >= 2`) receive the
    /// exact same `(src_ep, cmd)` within the coalescing window. Ungrouped lights bypass the
    /// window and enqueue directly to the paced unicast queue.
    pub fn enqueue_light_zcl(
        &mut self,
        short_addr: u16,
        src_ep: u8,
        cmd: CoalescedZclCmd,
        now_us: u64,
    ) -> bool {
        if !self.member_to_groups.contains_key(&short_addr) {
            let is_level_with_on_off = cmd.cluster_id == CLUSTER_LEVEL_CONTROL
                && cmd.cmd_id == ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF
                && cmd.payload_len >= 1;
            let on_off_barrier = if is_level_with_on_off {
                self.unicast_barrier_start(short_addr, 1, CLUSTER_ON_OFF)
            } else {
                self.unicast_queue.len()
            };
            let has_slot = self.unicast_queue.len() < self.config.max_unicast_queue
                || (is_level_with_on_off
                    && self.unicast_queue.iter().skip(on_off_barrier).any(|tx| {
                        tx.dst_addr == short_addr
                            && tx.cluster_id == CLUSTER_ON_OFF
                            && tx.dst_ep == 1
                            && Self::is_coalesceable_actuator_zcl(tx.cluster_id, &tx.payload)
                            && if cmd.payload[0] > 0 {
                                matches!(tx.payload[2], 0x00 | 0x40)
                            } else {
                                tx.payload[2] == 0x01
                            }
                    }))
                || self.has_supersedeable_queued_unicast(
                    short_addr,
                    1,
                    src_ep,
                    cmd.cluster_id,
                    PROFILE_HA,
                    cmd.cmd_id,
                );
            if !has_slot {
                return false;
            }
            self.invalidate_state_for_level_with_on_off(short_addr, &cmd);
            if is_level_with_on_off {
                let is_on = cmd.payload[0] > 0;
                if is_on {
                    if self.pending_on_off.remove_if_off(short_addr) {
                        self.stats.deduped_commands += 1;
                    }
                } else {
                    self.pending_on_off.remove(short_addr);
                }
                Self::cancel_actuator_unicasts_multi_in(
                    &mut self.unicast_queue,
                    &mut self.in_flight,
                    &mut self.next_in_flight_timeout_us,
                    &mut self.canceled_aps_confirms,
                    short_addr,
                    |tx| {
                        (tx.cluster_id == CLUSTER_ON_OFF
                            && if is_on {
                                matches!(tx.payload[2], 0x00 | 0x40)
                            } else {
                                tx.payload[2] == 0x01
                            })
                            || (tx.cluster_id == CLUSTER_LEVEL_CONTROL
                                && Self::zcl_cmd_supersedes(
                                    CLUSTER_LEVEL_CONTROL,
                                    cmd.cmd_id,
                                    tx.payload[2],
                                ))
                    },
                );
            }
            let zcl = self.encode_coalesced_zcl(&cmd);
            return self.enqueue_unicast(short_addr, 1, src_ep, cmd.cluster_id, PROFILE_HA, zcl);
        }
        self.invalidate_state_for_level_with_on_off(short_addr, &cmd);
        let is_level_with_on_off = cmd.cluster_id == CLUSTER_LEVEL_CONTROL
            && cmd.cmd_id == ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF
            && cmd.payload_len >= 1;
        if is_level_with_on_off {
            let is_on = cmd.payload[0] > 0;
            if is_on {
                if self.pending_on_off.remove_if_off(short_addr) {
                    self.stats.deduped_commands += 1;
                }
            } else {
                self.pending_on_off.remove(short_addr);
            }
            Self::cancel_actuator_unicasts_multi_in(
                &mut self.unicast_queue,
                &mut self.in_flight,
                &mut self.next_in_flight_timeout_us,
                &mut self.canceled_aps_confirms,
                short_addr,
                |tx| {
                    (tx.cluster_id == CLUSTER_ON_OFF
                        && if is_on {
                            matches!(tx.payload[2], 0x00 | 0x40)
                        } else {
                            tx.payload[2] == 0x01
                        })
                        || (tx.cluster_id == CLUSTER_LEVEL_CONTROL
                            && Self::zcl_cmd_supersedes(
                                CLUSTER_LEVEL_CONTROL,
                                cmd.cmd_id,
                                tx.payload[2],
                            ))
                },
            );
        } else {
            // Supersede any stale in-flight or queued unicast for the same (short_addr, ep=1, cluster)
            // whose command axis is superseded by `cmd` (preserving orthogonal Hue vs Saturation),
            // respecting per-endpoint ordering barriers.
            self.cancel_actuator_unicasts_for_cluster(short_addr, cmd.cluster_id, |tx| {
                Self::zcl_cmd_supersedes(cmd.cluster_id, cmd.cmd_id, tx.payload[2])
            });
        }
        if self.coalesce_window_start_us.is_none() {
            self.coalesce_window_start_us = Some(now_us);
        }
        let mut replaced = false;
        let mut write = 0usize;
        for read in 0..self.pending_zcl.len() {
            let entry = self.pending_zcl[read];
            if entry.0 == short_addr
                && ((entry.1 == src_ep && entry.2 == cmd)
                    || (entry.2.cluster_id == cmd.cluster_id
                        && Self::zcl_cmd_supersedes(cmd.cluster_id, cmd.cmd_id, entry.2.cmd_id)))
            {
                if !replaced {
                    self.pending_zcl[write] = (short_addr, src_ep, cmd);
                    write += 1;
                    replaced = true;
                }
                self.stats.deduped_commands += 1;
            } else {
                self.pending_zcl[write] = entry;
                write += 1;
            }
        }
        self.pending_zcl.truncate(write);
        if !replaced {
            self.pending_zcl.push((short_addr, src_ep, cmd));
        }
        true
    }

    /// Purge all buffered, in-flight, coalescing, verification, and cached-state entries
    /// associated with `short_addr` (e.g., when a device leaves or its short address is reassigned).
    pub fn purge_device(&mut self, short_addr: u16) {
        if let Some(gids) = self.member_to_groups.remove(&short_addr) {
            for &gid in gids.as_slice() {
                let mut remove_group = false;
                if let Some(members) = self.groups.get_mut(&gid) {
                    if let Ok(pos) = members.binary_search(&short_addr) {
                        members.remove(pos);
                    }
                    remove_group = members.is_empty();
                }
                if remove_group {
                    self.groups.remove(&gid);
                }
            }
        }
        self.known_light_states.remove(&short_addr);
        self.pending_on_off.remove(short_addr);
        if !self.pending_zcl.is_empty() {
            self.pending_zcl.retain(|(addr, _, _)| *addr != short_addr);
        }
        if self.pending_on_off.is_empty() && self.pending_zcl.is_empty() {
            self.coalesce_window_start_us = None;
        }
        if !self.unicast_queue.is_empty() {
            let canceled = &mut self.canceled_aps_confirms;
            self.unicast_queue.retain(|tx| {
                let remove = tx.dst_addr == short_addr;
                if remove && tx.ack_request {
                    record_canceled_aps_confirm(canceled, tx.dst_addr, tx.aps_counter, false);
                }
                !remove
            });
        }
        remove_in_flight_for_addr(
            &mut self.in_flight,
            &mut self.next_in_flight_timeout_us,
            &mut self.canceled_aps_confirms,
            false,
            short_addr,
            |_| true,
        );
        self.recompute_next_in_flight_timeout(self.last_tick_us);
        if !self.pending_verifications.is_empty() {
            let before = self.pending_verifications.len();
            self.pending_verifications
                .retain(|v| v.dst_addr != short_addr);
            if self.pending_verifications.len() != before {
                self.refresh_verification_wakeup();
            }
        }
    }

    /// Check whether `payload` is a coalesceable absolute ZCL actuator command.
    ///
    /// Per ZCL `07-5123-08` §2.4.1.1 (Figure 2-3, PDF p. 60), §2.4.1.1.4 (PDF p. 61), and
    /// §2.5.12.2 (PDF p. 81), bit 4 (`0x10`) is `Disable Default Response`. Commands with
    /// `Disable Default Response == 0` expect a ZCL Default Response matching their TSN and
    /// MUST NOT be silently overwritten or cancelled when superseded.
    #[inline]
    fn is_coalesceable_actuator_zcl(cluster_id: u16, payload: &[u8]) -> bool {
        // Cluster-specific (bits 0..1 = 01), non-manufacturer (bit 2 = 0),
        // client-to-server (bit 3 = 0), Disable Default Response = 1 (bit 4 = 1) => 0x11.
        if payload.len() < 3 || (payload[0] & 0x1F) != 0x11 {
            return false;
        }
        let cmd_id = payload[2];
        match cluster_id {
            CLUSTER_ON_OFF => matches!(cmd_id, 0x00 | 0x01 | 0x40),
            CLUSTER_LEVEL_CONTROL => matches!(cmd_id, 0x00 | 0x04),
            CLUSTER_COLOR_CONTROL => ColorSubKind::from_cmd_id(cmd_id).is_some(),
            _ => false,
        }
    }

    /// Return `true` if `incoming_cmd_id` semantically supersedes `existing_cmd_id` on `cluster_id`.
    ///
    /// For `ColorControl` (`0x0300`), `MoveToHue` (`0x00`) and `MoveToSaturation` (`0x03`) are
    /// orthogonal axes (`07-5123-08` §5.2.2.3.4 / §5.2.2.3.7, PDF pp. 386–390) and MUST NOT
    /// supersede each other.
    #[inline]
    fn zcl_cmd_supersedes(cluster_id: u16, incoming_cmd_id: u8, existing_cmd_id: u8) -> bool {
        if cluster_id == CLUSTER_COLOR_CONTROL {
            match (
                ColorSubKind::from_cmd_id(incoming_cmd_id),
                ColorSubKind::from_cmd_id(existing_cmd_id),
            ) {
                (Some(inc), Some(ext)) => inc.supersedes(ext),
                _ => false,
            }
        } else if cluster_id == CLUSTER_LEVEL_CONTROL {
            !(incoming_cmd_id == 0x00 && existing_cmd_id == ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF)
        } else {
            true
        }
    }

    /// Enqueue an APS unicast frame with deduplication restricted to cluster-specific actuator
    /// commands (`OnOff`, `LevelControl`, `ColorControl`) with `Disable Default Response == 1`
    /// matching `(dst_addr, dst_ep, src_ep, cluster_id, profile_id)` on the same command axis.
    ///
    /// ZDO requests, ZCL Global commands (`ReadAttributes`, `WriteAttributes`,
    /// `ConfigureReporting`, etc.), commands awaiting a ZCL Default Response
    /// (`Disable Default Response == 0`), orthogonal Color Control commands (`MoveToHue` vs
    /// `MoveToSaturation`), and non-actuator clusters (`Basic`, `Groups`, `OTA`, `GreenPower`,
    /// etc.) are never superseded or overwritten so distinct pipelined transactions are preserved.
    ///
    /// Returns `true` on dedup or push, and `false` (backpressure, without evicting older queued
    /// frames) when `unicast_queue.len() >= max_unicast_queue`.
    pub fn enqueue_unicast(
        &mut self,
        dst_addr: u16,
        dst_ep: u8,
        src_ep: u8,
        cluster_id: u16,
        profile_id: u16,
        payload: Vec<u8>,
    ) -> bool {
        self.enqueue_unicast_with_options(
            dst_addr, dst_ep, src_ep, cluster_id, profile_id, true, 30, payload,
        )
        .is_some()
    }

    /// Prune only those pending coalescer entries for `dst_addr` that are semantically
    /// superseded by a cluster-specific ZCL unicast `(cluster_id, payload)` on EP 1.
    ///
    /// Global ZCL commands (e.g., `ReadAttributes`, `ConfigureReporting`, `WriteAttributes`)
    /// and unrelated clusters MUST NOT wipe pending `OnOff` / `LevelControl` / `ColorControl`
    /// coalescer entries.
    fn prune_coalesced_for_unicast(
        &mut self,
        dst_addr: u16,
        dst_ep: u8,
        cluster_id: u16,
        payload: &[u8],
    ) {
        if dst_ep != 1
            || payload.len() < 3
            || (payload[0] & 0x0F) != 0x01
            || (self.pending_on_off.is_empty() && self.pending_zcl.is_empty())
        {
            return;
        }
        let cmd_id = payload[2];
        match cluster_id {
            CLUSTER_ON_OFF => match cmd_id {
                0x00 | 0x40 => {
                    self.pending_on_off.remove(dst_addr);
                    if !self.pending_zcl.is_empty() {
                        self.pending_zcl.retain(|(addr, _, _)| *addr != dst_addr);
                    }
                }
                0x01 | 0x41 | 0x42 => {
                    self.pending_on_off.remove(dst_addr);
                    if !self.pending_zcl.is_empty() {
                        self.pending_zcl.retain(|(addr, _, cmd)| {
                            !(*addr == dst_addr
                                && cmd.cluster_id == CLUSTER_LEVEL_CONTROL
                                && cmd.cmd_id == ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF
                                && cmd.payload_slice().first().copied() == Some(0))
                        });
                    }
                }
                0x02 => {
                    self.pending_on_off.remove(dst_addr);
                }
                _ => return,
            },
            CLUSTER_LEVEL_CONTROL => match cmd_id {
                0x04 if payload.len() >= 4 => {
                    if payload[3] > 0 {
                        self.pending_on_off.remove_if_off(dst_addr);
                    } else {
                        self.pending_on_off.remove(dst_addr);
                    }
                    if !self.pending_zcl.is_empty() {
                        self.pending_zcl.retain(|(addr, _, cmd)| {
                            !(*addr == dst_addr
                                && cmd.cluster_id == CLUSTER_LEVEL_CONTROL
                                && Self::zcl_cmd_supersedes(
                                    CLUSTER_LEVEL_CONTROL,
                                    cmd_id,
                                    cmd.cmd_id,
                                ))
                        });
                    }
                }
                0x00 => {
                    if !self.pending_zcl.is_empty() {
                        self.pending_zcl.retain(|(addr, _, cmd)| {
                            !(*addr == dst_addr
                                && cmd.cluster_id == CLUSTER_LEVEL_CONTROL
                                && Self::zcl_cmd_supersedes(
                                    CLUSTER_LEVEL_CONTROL,
                                    cmd_id,
                                    cmd.cmd_id,
                                ))
                        });
                    }
                }
                0x05 | 0x06 => {
                    self.pending_on_off.remove(dst_addr);
                    if !self.pending_zcl.is_empty() {
                        self.pending_zcl.retain(|(addr, _, cmd)| {
                            !(*addr == dst_addr && cmd.cluster_id == CLUSTER_LEVEL_CONTROL)
                        });
                    }
                }
                _ => return,
            },
            CLUSTER_COLOR_CONTROL => {
                if ColorSubKind::from_cmd_id(cmd_id).is_some() && !self.pending_zcl.is_empty() {
                    self.pending_zcl.retain(|(addr, _, cmd)| {
                        !(*addr == dst_addr
                            && cmd.cluster_id == CLUSTER_COLOR_CONTROL
                            && Self::zcl_cmd_supersedes(CLUSTER_COLOR_CONTROL, cmd_id, cmd.cmd_id))
                    });
                } else {
                    return;
                }
            }
            _ => return,
        }
        if self.pending_on_off.is_empty() && self.pending_zcl.is_empty() {
            self.coalesce_window_start_us = None;
        }
    }

    fn prune_group_members_for_groupcast(&mut self, sem: GroupcastSemantics) {
        let Some(members) = self.groups.get(&sem.group_id) else {
            return;
        };
        let mut deduped = 0u64;
        match sem.kind {
            GroupcastKind::Off => {
                if !self.pending_on_off.is_empty() {
                    let before = self.pending_on_off.len();
                    for &member in members {
                        self.pending_on_off.remove(member);
                    }
                    deduped += before.saturating_sub(self.pending_on_off.len()) as u64;
                }
                if !self.pending_zcl.is_empty() {
                    let before = self.pending_zcl.len();
                    self.pending_zcl
                        .retain(|(addr, _, _)| members.binary_search(addr).is_err());
                    deduped += before.saturating_sub(self.pending_zcl.len()) as u64;
                }
                for &member in members {
                    Self::cancel_actuator_unicasts_multi_in(
                        &mut self.unicast_queue,
                        &mut self.in_flight,
                        &mut self.next_in_flight_timeout_us,
                        &mut self.canceled_aps_confirms,
                        member,
                        |tx| {
                            matches!(
                                tx.cluster_id,
                                CLUSTER_ON_OFF | CLUSTER_LEVEL_CONTROL | CLUSTER_COLOR_CONTROL
                            )
                        },
                    );
                }
                self.cancel_group_verifications_if(sem.group_id, |v| v.expected_on);
            }
            GroupcastKind::On => {
                if !self.pending_on_off.is_empty() {
                    let before = self.pending_on_off.len();
                    for &member in members {
                        self.pending_on_off.remove(member);
                    }
                    deduped += before.saturating_sub(self.pending_on_off.len()) as u64;
                }
                if !self.pending_zcl.is_empty() {
                    let before = self.pending_zcl.len();
                    self.pending_zcl.retain(|(addr, _, cmd)| {
                        !(members.binary_search(addr).is_ok()
                            && cmd.cluster_id == CLUSTER_LEVEL_CONTROL
                            && cmd.cmd_id == ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF
                            && cmd.payload_len >= 1
                            && cmd.payload[0] == 0)
                    });
                    deduped += before.saturating_sub(self.pending_zcl.len()) as u64;
                }
                for &member in members {
                    Self::cancel_actuator_unicasts_multi_in(
                        &mut self.unicast_queue,
                        &mut self.in_flight,
                        &mut self.next_in_flight_timeout_us,
                        &mut self.canceled_aps_confirms,
                        member,
                        |tx| {
                            tx.cluster_id == CLUSTER_ON_OFF
                                || (tx.cluster_id == CLUSTER_LEVEL_CONTROL
                                    && tx.payload[2] == ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF
                                    && tx.payload.get(3) == Some(&0))
                        },
                    );
                }
                self.cancel_group_verifications_if(sem.group_id, |v| !v.expected_on);
            }
            GroupcastKind::Level { with_on_off: true } => {
                if !self.pending_on_off.is_empty() {
                    for &member in members {
                        if self.pending_on_off.remove_if_off(member) {
                            deduped += 1;
                        }
                    }
                }
                if !self.pending_zcl.is_empty() {
                    let before = self.pending_zcl.len();
                    self.pending_zcl.retain(|(addr, _, cmd)| {
                        !(members.binary_search(addr).is_ok()
                            && cmd.cluster_id == CLUSTER_LEVEL_CONTROL)
                    });
                    deduped += before.saturating_sub(self.pending_zcl.len()) as u64;
                }
                for &member in members {
                    Self::cancel_actuator_unicasts_multi_in(
                        &mut self.unicast_queue,
                        &mut self.in_flight,
                        &mut self.next_in_flight_timeout_us,
                        &mut self.canceled_aps_confirms,
                        member,
                        |tx| {
                            (tx.cluster_id == CLUSTER_ON_OFF
                                && matches!(tx.payload[2], 0x00 | 0x40))
                                || tx.cluster_id == CLUSTER_LEVEL_CONTROL
                        },
                    );
                }
                self.cancel_group_verifications_if(sem.group_id, |v| !v.expected_on);
            }
            GroupcastKind::Level { with_on_off: false } => {
                if !self.pending_zcl.is_empty() {
                    let before = self.pending_zcl.len();
                    self.pending_zcl.retain(|(addr, _, cmd)| {
                        !(members.binary_search(addr).is_ok()
                            && cmd.cluster_id == CLUSTER_LEVEL_CONTROL
                            && cmd.cmd_id == 0x00)
                    });
                    deduped += before.saturating_sub(self.pending_zcl.len()) as u64;
                }
                for &member in members {
                    Self::cancel_actuator_unicasts_in(
                        &mut self.unicast_queue,
                        &mut self.in_flight,
                        &mut self.next_in_flight_timeout_us,
                        &mut self.canceled_aps_confirms,
                        member,
                        CLUSTER_LEVEL_CONTROL,
                        |tx| tx.payload[2] == 0x00,
                    );
                }
            }
            GroupcastKind::Color(sub) => {
                if !self.pending_zcl.is_empty() {
                    let before = self.pending_zcl.len();
                    self.pending_zcl.retain(|(addr, _, cmd)| {
                        !(members.binary_search(addr).is_ok()
                            && cmd.cluster_id == CLUSTER_COLOR_CONTROL
                            && ColorSubKind::from_cmd_id(cmd.cmd_id)
                                .is_some_and(|ext| sub.supersedes(ext)))
                    });
                    deduped += before.saturating_sub(self.pending_zcl.len()) as u64;
                }
                for &member in members {
                    Self::cancel_actuator_unicasts_in(
                        &mut self.unicast_queue,
                        &mut self.in_flight,
                        &mut self.next_in_flight_timeout_us,
                        &mut self.canceled_aps_confirms,
                        member,
                        CLUSTER_COLOR_CONTROL,
                        |tx| {
                            ColorSubKind::from_cmd_id(tx.payload[2])
                                .is_some_and(|ext| sub.supersedes(ext))
                        },
                    );
                }
            }
        }
        self.stats.deduped_commands += deduped;
        if self.pending_on_off.is_empty() && self.pending_zcl.is_empty() {
            self.coalesce_window_start_us = None;
        }
    }

    fn prune_group_members_for_state_mutation(&mut self, gid: u16, expected_on: Option<bool>) {
        let Some(members) = self.groups.get(&gid) else {
            return;
        };
        let mut deduped = 0u64;
        if !self.pending_on_off.is_empty() {
            let before = self.pending_on_off.len();
            for &member in members {
                self.pending_on_off.remove(member);
            }
            deduped += before.saturating_sub(self.pending_on_off.len()) as u64;
        }
        if expected_on == Some(true) {
            if !self.pending_zcl.is_empty() {
                let before = self.pending_zcl.len();
                self.pending_zcl.retain(|(addr, _, cmd)| {
                    !(members.binary_search(addr).is_ok()
                        && cmd.cluster_id == CLUSTER_LEVEL_CONTROL
                        && cmd.cmd_id == ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF
                        && cmd.payload_len >= 1
                        && cmd.payload[0] == 0)
                });
                deduped += before.saturating_sub(self.pending_zcl.len()) as u64;
            }
            for &member in members {
                Self::cancel_actuator_unicasts_multi_in(
                    &mut self.unicast_queue,
                    &mut self.in_flight,
                    &mut self.next_in_flight_timeout_us,
                    &mut self.canceled_aps_confirms,
                    member,
                    |tx| {
                        tx.cluster_id == CLUSTER_ON_OFF
                            || (tx.cluster_id == CLUSTER_LEVEL_CONTROL
                                && tx.payload[2] == ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF
                                && tx.payload.get(3) == Some(&0))
                    },
                );
            }
        }
        if let Some(exp) = expected_on {
            self.cancel_group_verifications_if(gid, |v| v.expected_on != exp);
        } else {
            self.cancel_group_verifications_if(gid, |_| true);
        }
        self.stats.deduped_commands += deduped;
        if self.pending_on_off.is_empty() && self.pending_zcl.is_empty() {
            self.coalesce_window_start_us = None;
        }
    }

    /// Enqueue an APS unicast frame with explicit `ack_request` and NWK `radius` options,
    /// returning the assigned `aps_counter` on success or `None` on queue-full backpressure.
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_unicast_with_options(
        &mut self,
        dst_addr: u16,
        dst_ep: u8,
        src_ep: u8,
        cluster_id: u16,
        profile_id: u16,
        ack_request: bool,
        radius: u8,
        payload: Vec<u8>,
    ) -> Option<u8> {
        let effective_radius = if radius == 0 { 30 } else { radius };
        let is_zdo = profile_id == PROFILE_ZDO || dst_ep == 0;
        let can_supersede = !is_zdo
            && payload.len() >= 3
            && (payload[0] & 0x0F) == 0x01
            && Self::is_coalesceable_actuator_cmd(cluster_id, payload[2]);
        if can_supersede {
            let incoming_cmd_id = payload[2];
            let barrier_start = self.unicast_barrier_start(dst_addr, dst_ep, cluster_id);
            let existing_idx = self
                .unicast_queue
                .iter()
                .skip(barrier_start)
                .position(|u| {
                    u.dst_addr == dst_addr
                        && u.dst_ep == dst_ep
                        && u.src_ep == src_ep
                        && u.cluster_id == cluster_id
                        && u.profile_id == profile_id
                        && Self::is_coalesceable_actuator_zcl(u.cluster_id, &u.payload)
                        && Self::zcl_cmd_supersedes(cluster_id, incoming_cmd_id, u.payload[2])
                })
                .map(|rel| barrier_start + rel);
            if existing_idx.is_none() && self.unicast_queue.len() >= self.config.max_unicast_queue {
                return None;
            }
            // Supersede any un-ACKed in-flight actuator command to the same tuple & axis so stale
            // retries cannot rubber-band sliders or reverse newer commands, unless a queued barrier
            // for this endpoint separates the in-flight command from this newer command (L4-3).
            if barrier_start == 0 {
                remove_in_flight_for_addr(
                    &mut self.in_flight,
                    &mut self.next_in_flight_timeout_us,
                    &mut self.canceled_aps_confirms,
                    true,
                    dst_addr,
                    |tx| {
                        tx.dst_ep == dst_ep
                            && tx.src_ep == src_ep
                            && tx.cluster_id == cluster_id
                            && tx.profile_id == profile_id
                            && Self::is_coalesceable_actuator_zcl(tx.cluster_id, &tx.payload)
                            && Self::zcl_cmd_supersedes(cluster_id, incoming_cmd_id, tx.payload[2])
                    },
                );
            }
            if !is_zdo
                && Self::is_state_mutating_on_off_or_level(cluster_id, dst_ep, &payload)
                && !self.pending_verifications.is_empty()
            {
                self.cancel_pending_verifications_for(dst_addr, |_| true);
            }

            if !is_zdo {
                self.prune_coalesced_for_unicast(dst_addr, dst_ep, cluster_id, &payload);
            }
            // Deduplicate against queued (untransmitted) actuator unicast to the same tuple & axis.
            if let Some(idx) = existing_idx {
                if self.unicast_queue[idx].ack_request {
                    let old_counter = self.unicast_queue[idx].aps_counter;
                    record_canceled_aps_confirm(
                        &mut self.canceled_aps_confirms,
                        dst_addr,
                        old_counter,
                        true,
                    );
                    if ack_request {
                        self.unicast_queue[idx].aps_counter = self.alloc_aps_counter_for(dst_addr);
                    }
                }
                self.unicast_queue[idx].payload = payload;
                self.unicast_queue[idx].ack_request = ack_request;
                self.unicast_queue[idx].radius = effective_radius;
                self.stats.deduped_commands += 1;
                // If a Full color command superseded both Hue and Saturation in queue, or
                // MoveToLevelWithOnOff superseded both WithOnOff and non-WithOnOff level
                // commands in queue, prune any additional superseded entries after `idx`.
                if (cluster_id == CLUSTER_COLOR_CONTROL
                    && ColorSubKind::from_cmd_id(incoming_cmd_id) == Some(ColorSubKind::Full))
                    || (cluster_id == CLUSTER_LEVEL_CONTROL
                        && incoming_cmd_id == ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF)
                {
                    let mut i = idx + 1;
                    while i < self.unicast_queue.len() {
                        let u = &self.unicast_queue[i];
                        if u.dst_addr == dst_addr
                            && u.dst_ep == dst_ep
                            && u.src_ep == src_ep
                            && u.cluster_id == cluster_id
                            && u.profile_id == profile_id
                            && Self::is_coalesceable_actuator_zcl(u.cluster_id, &u.payload)
                            && Self::zcl_cmd_supersedes(cluster_id, incoming_cmd_id, u.payload[2])
                        {
                            if let Some(removed) = self.unicast_queue.remove(i) {
                                if removed.ack_request {
                                    record_canceled_aps_confirm(
                                        &mut self.canceled_aps_confirms,
                                        removed.dst_addr,
                                        removed.aps_counter,
                                        true,
                                    );
                                }
                            }
                            self.stats.deduped_commands += 1;
                        } else {
                            i += 1;
                        }
                    }
                }
                return Some(self.unicast_queue[idx].aps_counter);
            }
        }

        if self.unicast_queue.len() >= self.config.max_unicast_queue {
            return None;
        }
        if !is_zdo {
            self.prune_coalesced_for_unicast(dst_addr, dst_ep, cluster_id, &payload);
        }
        if !is_zdo
            && Self::is_state_mutating_on_off_or_level(cluster_id, dst_ep, &payload)
            && !self.pending_verifications.is_empty()
        {
            self.cancel_pending_verifications_for(dst_addr, |_| true);
        }
        let aps_counter = self.alloc_aps_counter_for(dst_addr);
        self.unicast_queue.push_back(UnicastTx {
            dst_addr,
            dst_ep,
            src_ep,
            cluster_id,
            profile_id,
            aps_counter,
            ack_request,
            radius: effective_radius,
            payload,
            retries: 0,
            last_tx_us: 0,
        });
        Some(aps_counter)
    }

    #[inline]
    fn coalesceable_nwk_bcast_kind(tx: &BroadcastTx) -> Option<u8> {
        if !tx.is_nwk_command {
            return None;
        }
        match tx.payload.first().copied() {
            Some(NWK_CMD_LINK_STATUS) => Some(NWK_CMD_LINK_STATUS),
            // Coalesce MTORR (`many_to_one != 0`), NOT targeted unicast Route Request (`many_to_one == 0`).
            Some(NWK_CMD_ROUTE_REQUEST)
                if tx
                    .payload
                    .get(1)
                    .is_some_and(|&opts| ((opts >> 3) & 0x03) != 0) =>
            {
                Some(NWK_CMD_ROUTE_REQUEST)
            }
            _ => None,
        }
    }

    #[inline]
    fn is_link_status_1hop(tx: &BroadcastTx) -> bool {
        tx.is_nwk_command
            && tx.radius == 1
            && tx.payload.first().copied() == Some(NWK_CMD_LINK_STATUS)
    }

    #[inline]
    fn classify_groupcast_semantics(tx: &BroadcastTx) -> Option<GroupcastSemantics> {
        if tx.is_nwk_command {
            return None;
        }
        let (aps, aps_len) = ApsHeader::parse(&tx.payload).ok()?;
        if aps.frame_type != ApsFrameType::Data
            || aps.delivery_mode != ApsDeliveryMode::Group
            || aps.security
        {
            return None;
        }
        let group_id = aps.group_id?;
        let cluster_id = aps.cluster_id?;
        let zcl = tx.payload.get(aps_len..)?;
        // Non-manufacturer-specific, client-to-server, cluster-specific ZCL frame:
        // bit 0..1 = 01 (cluster-specific), bit 2 = 0 (non-mfr), bit 3 = 0 (client->server).
        if zcl.len() < 3 || (zcl[0] & 0x0F) != 0x01 {
            return None;
        }
        let cmd_id = zcl[2];
        let kind = match cluster_id {
            CLUSTER_ON_OFF => match cmd_id {
                0x00 | 0x40 => GroupcastKind::Off,
                0x01 => GroupcastKind::On,
                _ => return None,
            },
            CLUSTER_LEVEL_CONTROL => match cmd_id {
                0x00 => GroupcastKind::Level { with_on_off: false },
                0x04 => {
                    if zcl.get(3).copied() == Some(0) {
                        GroupcastKind::Off
                    } else {
                        GroupcastKind::Level { with_on_off: true }
                    }
                }
                _ => return None,
            },
            CLUSTER_COLOR_CONTROL => GroupcastKind::Color(ColorSubKind::from_cmd_id(cmd_id)?),
            _ => return None,
        };
        Some(GroupcastSemantics { group_id, kind })
    }

    #[inline]
    fn non_coalesceable_groupcast_id(tx: &BroadcastTx) -> Option<u16> {
        if tx.is_nwk_command {
            return None;
        }
        let (aps, _) = ApsHeader::parse(&tx.payload).ok()?;
        if aps.frame_type == ApsFrameType::Data
            && aps.delivery_mode == ApsDeliveryMode::Group
            && !aps.security
        {
            aps.group_id
        } else {
            None
        }
    }

    #[inline]
    fn classify_non_coalesceable_group_state_mutation(
        tx: &BroadcastTx,
    ) -> Option<(u16, Option<bool>)> {
        if tx.is_nwk_command {
            return None;
        }
        let (aps, aps_len) = ApsHeader::parse(&tx.payload).ok()?;
        if aps.frame_type != ApsFrameType::Data
            || aps.delivery_mode != ApsDeliveryMode::Group
            || aps.security
        {
            return None;
        }
        let group_id = aps.group_id?;
        let cluster_id = aps.cluster_id?;
        let zcl = tx.payload.get(aps_len..)?;
        if zcl.len() < 3 || (zcl[0] & 0x0F) != 0x01 {
            return None;
        }
        let cmd_id = zcl[2];
        match (cluster_id, cmd_id) {
            (CLUSTER_ON_OFF, 0x02) => Some((group_id, None)),
            (CLUSTER_ON_OFF, 0x41 | 0x42) => Some((group_id, Some(true))),
            (CLUSTER_LEVEL_CONTROL, 0x05 | 0x06) => Some((group_id, None)),
            _ => None,
        }
    }

    #[inline]
    fn classify_broadcast(
        tx: &BroadcastTx,
        groupcast: Option<GroupcastSemantics>,
    ) -> BroadcastClass {
        if Self::is_link_status_1hop(tx) {
            return BroadcastClass::LinkStatus1Hop;
        }
        match groupcast {
            Some(g) if g.is_priority() => BroadcastClass::Priority,
            Some(_) => BroadcastClass::Interactive,
            None => BroadcastClass::General,
        }
    }

    /// Prune expired timestamps (`now_us - ts >= BTT_WINDOW_US`) from `btt_tx_us`.
    #[inline]
    fn prune_btt(&mut self, now_us: u64) {
        let mut first_valid = 0usize;
        while first_valid < self.btt_tx_len
            && now_us.saturating_sub(self.btt_tx_us[first_valid]) >= BTT_WINDOW_US
        {
            first_valid += 1;
        }
        if first_valid > 0 {
            self.btt_tx_us.copy_within(first_valid..self.btt_tx_len, 0);
            self.btt_tx_len -= first_valid;
        }
    }

    /// Return the slice of `btt_tx_us` timestamps still active within the last `BTT_WINDOW_US`.
    #[inline]
    fn active_btt_slice(&self, now_us: u64) -> &[u64] {
        let mut first_valid = 0usize;
        while first_valid < self.btt_tx_len
            && now_us.saturating_sub(self.btt_tx_us[first_valid]) >= BTT_WINDOW_US
        {
            first_valid += 1;
        }
        &self.btt_tx_us[first_valid..self.btt_tx_len]
    }

    /// Record a coordinator multi-hop broadcast transmission in the 9 s BTT sliding window.
    #[inline]
    fn record_multihop_bcast(&mut self, now_us: u64) {
        self.prune_btt(now_us);
        if self.btt_tx_len >= BTT_MAX_ACTIVE {
            self.btt_tx_us.copy_within(1..BTT_MAX_ACTIVE, 0);
            self.btt_tx_len = BTT_MAX_ACTIVE - 1;
        }
        self.btt_tx_us[self.btt_tx_len] = now_us;
        self.btt_tx_len += 1;
        self.last_multihop_bcast_us = Some(now_us);
        self.last_any_bcast_us = Some(now_us);
    }

    /// Compute the exact timestamp at which a broadcast of `class` becomes eligible to transmit
    /// under the Two-Gear 9-second BTT sliding-window governor.
    ///
    /// Returns a value `<= now_us` if and only if it can transmit immediately at `now_us`.
    fn btt_eligible_at_us(
        &self,
        class: BroadcastClass,
        enqueued_at_us: Option<u64>,
        now_us: u64,
    ) -> u64 {
        match class {
            BroadcastClass::LinkStatus1Hop => self
                .last_any_bcast_us
                .map_or(0, |last| last.saturating_add(LINK_STATUS_SPACING_US)),
            BroadcastClass::Priority => {
                let active = self.active_btt_slice(now_us);
                let spacing_at = self
                    .last_multihop_bcast_us
                    .map_or(0, |last| last.saturating_add(PRIORITY_BCAST_SPACING_US));
                if active.len() < BTT_MAX_ACTIVE {
                    spacing_at
                } else {
                    let slot_free_at =
                        active[active.len() - BTT_MAX_ACTIVE].saturating_add(BTT_WINDOW_US);
                    spacing_at.max(slot_free_at)
                }
            }
            BroadcastClass::Interactive => {
                let active = self.active_btt_slice(now_us);
                let gear1_at = self
                    .last_multihop_bcast_us
                    .map_or(0, |last| last.saturating_add(INTERACTIVE_GEAR1_SPACING_US));
                let gear2_at = self
                    .last_multihop_bcast_us
                    .map_or(0, |last| last.saturating_add(INTERACTIVE_GEAR2_SPACING_US));
                let enq = enqueued_at_us.unwrap_or(now_us);
                let settle_at = enq.saturating_add(INTERACTIVE_SETTLE_IDLE_US).max(gear1_at);
                match active.len() {
                    0..=3 => gear1_at,
                    4 | 5 => {
                        let drop_to_3 = active[active.len() - 4]
                            .saturating_add(BTT_WINDOW_US)
                            .max(gear1_at);
                        gear2_at.min(drop_to_3)
                    }
                    6 => {
                        let drop_to_5 = active[0].saturating_add(BTT_WINDOW_US).max(gear2_at);
                        let drop_to_3 = active[active.len() - 4]
                            .saturating_add(BTT_WINDOW_US)
                            .max(gear1_at);
                        settle_at.min(drop_to_5).min(drop_to_3)
                    }
                    _ => {
                        let drop_to_6 =
                            active[active.len() - BTT_MAX_ACTIVE].saturating_add(BTT_WINDOW_US);
                        let drop_to_5 = active[active.len() - 6]
                            .saturating_add(BTT_WINDOW_US)
                            .max(gear2_at);
                        let drop_to_3 = active[active.len() - 4]
                            .saturating_add(BTT_WINDOW_US)
                            .max(gear1_at);
                        drop_to_6.max(settle_at).min(drop_to_5).min(drop_to_3)
                    }
                }
            }
            BroadcastClass::General => {
                let active = self.active_btt_slice(now_us);
                let spacing_at = self
                    .last_multihop_bcast_us
                    .map_or(0, |last| last.saturating_add(GENERAL_BCAST_SPACING_US));
                if active.len() < GENERAL_BCAST_MAX_ACTIVE {
                    spacing_at
                } else {
                    let slot_free_at = active[active.len() - GENERAL_BCAST_MAX_ACTIVE]
                        .saturating_add(BTT_WINDOW_US);
                    spacing_at.max(slot_free_at)
                }
            }
        }
    }

    #[inline]
    fn broadcast_item_eligible_at_us(&self, item: &QueuedBroadcast, now_us: u64) -> u64 {
        self.btt_eligible_at_us(item.class, item.enqueued_at_us, now_us)
    }

    /// Return `true` if `class` is currently blocked by BTT budget (spacing satisfied, but
    /// sliding-window cap prevents emission).
    #[inline]
    fn is_btt_throttled(&self, class: BroadcastClass, now_us: u64) -> bool {
        let active_len = self.active_btt_slice(now_us).len();
        let since_last = self
            .last_multihop_bcast_us
            .map_or(u64::MAX, |last| now_us.saturating_sub(last));
        match class {
            BroadcastClass::LinkStatus1Hop => false,
            BroadcastClass::Priority => {
                active_len >= BTT_MAX_ACTIVE && since_last >= PRIORITY_BCAST_SPACING_US
            }
            BroadcastClass::Interactive => {
                active_len >= BTT_MAX_ACTIVE && since_last >= INTERACTIVE_GEAR1_SPACING_US
            }
            BroadcastClass::General => {
                active_len >= GENERAL_BCAST_MAX_ACTIVE && since_last >= GENERAL_BCAST_SPACING_US
            }
        }
    }

    #[inline]
    fn is_broadcast_btt_throttled(&self, item: &QueuedBroadcast, now_us: u64) -> bool {
        self.is_btt_throttled(item.class, now_us)
    }

    #[inline]
    fn next_bcast_seq(&mut self) -> u64 {
        self.bcast_seq = self.bcast_seq.wrapping_add(1);
        self.bcast_seq
    }

    fn enqueue_coalesced_groupcast(
        &mut self,
        group_id: u16,
        payload: CoalescedGroupcastPayload,
        now_us: u64,
    ) -> bool {
        let kind = match payload {
            CoalescedGroupcastPayload::OnOff { on } => {
                if on {
                    GroupcastKind::On
                } else {
                    GroupcastKind::Off
                }
            }
            CoalescedGroupcastPayload::Zcl { cmd, .. } => match cmd.cluster_id {
                CLUSTER_LEVEL_CONTROL if cmd.cmd_id == ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF => {
                    if cmd.payload_len >= 1 && cmd.payload[0] == 0 {
                        GroupcastKind::Off
                    } else {
                        GroupcastKind::Level { with_on_off: true }
                    }
                }
                CLUSTER_LEVEL_CONTROL => GroupcastKind::Level { with_on_off: false },
                _ => GroupcastKind::Color(
                    ColorSubKind::from_cmd_id(cmd.cmd_id).unwrap_or(ColorSubKind::Full),
                ),
            },
        };
        let class = if matches!(kind, GroupcastKind::Off | GroupcastKind::On) {
            BroadcastClass::Priority
        } else {
            BroadcastClass::Interactive
        };

        let barrier_start = self
            .broadcast_queue
            .iter()
            .rposition(|q| q.is_group_barrier_for(group_id))
            .map_or(0, |idx| idx + 1);
        let min_cancel_pg_seq = if barrier_start > 0 {
            self.broadcast_queue[barrier_start - 1].seq
        } else {
            0
        };

        if self.pending_groupcasts.len() >= self.config.max_broadcast_queue {
            let will_replace_or_remove_in_pg = match kind {
                GroupcastKind::Off => self
                    .pending_groupcasts
                    .iter()
                    .any(|q| q.group_id == group_id && q.seq > min_cancel_pg_seq),
                GroupcastKind::On => self.pending_groupcasts.iter().any(|q| {
                    q.group_id == group_id
                        && q.seq > min_cancel_pg_seq
                        && matches!(q.kind, GroupcastKind::Off | GroupcastKind::On)
                }),
                GroupcastKind::Level { with_on_off: true } => {
                    self.pending_groupcasts.iter().any(|q| {
                        q.group_id == group_id
                            && q.seq > min_cancel_pg_seq
                            && matches!(q.kind, GroupcastKind::Off | GroupcastKind::Level { .. })
                    })
                }
                GroupcastKind::Level { with_on_off: false } => {
                    self.pending_groupcasts.iter().any(|q| {
                        q.group_id == group_id
                            && q.seq > min_cancel_pg_seq
                            && matches!(q.kind, GroupcastKind::Level { with_on_off: false })
                    })
                }
                GroupcastKind::Color(sub) => self.pending_groupcasts.iter().any(|q| {
                    q.group_id == group_id
                        && q.seq > min_cancel_pg_seq
                        && matches!(q.kind, GroupcastKind::Color(ext) if sub.supersedes(ext))
                }),
            };
            if !will_replace_or_remove_in_pg {
                self.stats.broadcasts_throttled += 1;
                return false;
            }
        }

        let seq = self.next_bcast_seq();

        match kind {
            GroupcastKind::Off => {
                // Cross-cancel any stale Level, Color, or On/Off in broadcast_queue after `barrier_start`.
                let mut i = barrier_start;
                while i < self.broadcast_queue.len() {
                    if matches!(
                        self.broadcast_queue[i].groupcast,
                        Some(GroupcastSemantics { group_id: gid, .. }) if gid == group_id
                    ) {
                        self.broadcast_queue.remove(i);
                        self.stats.deduped_commands += 1;
                    } else {
                        i += 1;
                    }
                }
                let before = self.pending_groupcasts.len();
                self.pending_groupcasts.retain(|q| {
                    !(q.group_id == group_id
                        && q.seq > min_cancel_pg_seq
                        && matches!(
                            q.kind,
                            GroupcastKind::Level { .. } | GroupcastKind::Color(_)
                        ))
                });
                self.stats.deduped_commands += (before - self.pending_groupcasts.len()) as u64;
                if let Some(existing) = self.pending_groupcasts.iter_mut().find(|q| {
                    q.group_id == group_id
                        && q.seq > min_cancel_pg_seq
                        && matches!(q.kind, GroupcastKind::Off | GroupcastKind::On)
                }) {
                    existing.payload = payload;
                    existing.class = class;
                    existing.kind = kind;
                    existing.enqueued_at_us = now_us;
                    existing.seq = seq;
                    self.stats.deduped_commands += 1;
                    return true;
                }
            }
            GroupcastKind::On => {
                // Cross-cancel any stale On/Off in broadcast_queue after `barrier_start` (never Level/Color).
                let mut i = barrier_start;
                while i < self.broadcast_queue.len() {
                    if matches!(
                        self.broadcast_queue[i].groupcast,
                        Some(GroupcastSemantics {
                            group_id: gid,
                            kind: GroupcastKind::Off | GroupcastKind::On,
                        }) if gid == group_id
                    ) {
                        self.broadcast_queue.remove(i);
                        self.stats.deduped_commands += 1;
                    } else {
                        i += 1;
                    }
                }
                if let Some(existing) = self.pending_groupcasts.iter_mut().find(|q| {
                    q.group_id == group_id
                        && q.seq > min_cancel_pg_seq
                        && matches!(q.kind, GroupcastKind::Off | GroupcastKind::On)
                }) {
                    existing.payload = payload;
                    existing.class = class;
                    existing.kind = kind;
                    existing.enqueued_at_us = now_us;
                    existing.seq = seq;
                    self.stats.deduped_commands += 1;
                    return true;
                }
            }
            GroupcastKind::Level { with_on_off: true } => {
                // Cross-cancel any stale Off or Level in broadcast_queue after `barrier_start`.
                let mut i = barrier_start;
                while i < self.broadcast_queue.len() {
                    if matches!(
                        self.broadcast_queue[i].groupcast,
                        Some(GroupcastSemantics {
                            group_id: gid,
                            kind: GroupcastKind::Off | GroupcastKind::Level { .. },
                        }) if gid == group_id
                    ) {
                        self.broadcast_queue.remove(i);
                        self.stats.deduped_commands += 1;
                    } else {
                        i += 1;
                    }
                }
                let before = self.pending_groupcasts.len();
                self.pending_groupcasts.retain(|q| {
                    !(q.group_id == group_id
                        && q.seq > min_cancel_pg_seq
                        && matches!(q.kind, GroupcastKind::Off))
                });
                self.stats.deduped_commands += (before - self.pending_groupcasts.len()) as u64;
                if let Some(idx) = self.pending_groupcasts.iter().position(|q| {
                    q.group_id == group_id
                        && q.seq > min_cancel_pg_seq
                        && matches!(q.kind, GroupcastKind::Level { .. })
                }) {
                    let existing = &mut self.pending_groupcasts[idx];
                    existing.payload = payload;
                    existing.class = class;
                    existing.kind = kind;
                    existing.enqueued_at_us = now_us;
                    existing.seq = seq;
                    self.stats.deduped_commands += 1;
                    let mut i = idx + 1;
                    while i < self.pending_groupcasts.len() {
                        let q = &self.pending_groupcasts[i];
                        if q.group_id == group_id
                            && q.seq > min_cancel_pg_seq
                            && matches!(q.kind, GroupcastKind::Level { .. })
                        {
                            self.pending_groupcasts.remove(i);
                            self.stats.deduped_commands += 1;
                        } else {
                            i += 1;
                        }
                    }
                    return true;
                }
            }
            GroupcastKind::Level { with_on_off: false } => {
                let mut i = barrier_start;
                while i < self.broadcast_queue.len() {
                    if matches!(
                        self.broadcast_queue[i].groupcast,
                        Some(GroupcastSemantics {
                            group_id: gid,
                            kind: GroupcastKind::Level { with_on_off: false },
                        }) if gid == group_id
                    ) {
                        self.broadcast_queue.remove(i);
                        self.stats.deduped_commands += 1;
                    } else {
                        i += 1;
                    }
                }
                if let Some(existing) = self.pending_groupcasts.iter_mut().find(|q| {
                    q.group_id == group_id
                        && q.seq > min_cancel_pg_seq
                        && matches!(q.kind, GroupcastKind::Level { with_on_off: false })
                }) {
                    existing.payload = payload;
                    existing.class = class;
                    existing.kind = kind;
                    existing.enqueued_at_us = now_us;
                    existing.seq = seq;
                    self.stats.deduped_commands += 1;
                    return true;
                }
            }
            GroupcastKind::Color(sub) => {
                let mut i = barrier_start;
                while i < self.broadcast_queue.len() {
                    if matches!(
                        self.broadcast_queue[i].groupcast,
                        Some(GroupcastSemantics {
                            group_id: gid,
                            kind: GroupcastKind::Color(ext),
                        }) if gid == group_id && sub.supersedes(ext)
                    ) {
                        self.broadcast_queue.remove(i);
                        self.stats.deduped_commands += 1;
                    } else {
                        i += 1;
                    }
                }
                if let Some(idx) = self.pending_groupcasts.iter().position(|q| {
                    q.group_id == group_id
                        && q.seq > min_cancel_pg_seq
                        && matches!(q.kind, GroupcastKind::Color(ext) if sub.supersedes(ext))
                }) {
                    self.pending_groupcasts[idx].payload = payload;
                    self.pending_groupcasts[idx].class = class;
                    self.pending_groupcasts[idx].kind = kind;
                    self.pending_groupcasts[idx].enqueued_at_us = now_us;
                    self.pending_groupcasts[idx].seq = seq;
                    self.stats.deduped_commands += 1;
                    if sub == ColorSubKind::Full {
                        let mut i = idx + 1;
                        while i < self.pending_groupcasts.len() {
                            if self.pending_groupcasts[i].group_id == group_id
                                && self.pending_groupcasts[i].seq > min_cancel_pg_seq
                                && matches!(
                                    self.pending_groupcasts[i].kind,
                                    GroupcastKind::Color(_)
                                )
                            {
                                self.pending_groupcasts.remove(i);
                                self.stats.deduped_commands += 1;
                            } else {
                                i += 1;
                            }
                        }
                    }
                    return true;
                }
            }
        }

        if self.pending_groupcasts.len() >= self.config.max_broadcast_queue {
            self.stats.broadcasts_throttled += 1;
            return false;
        }
        let item = QueuedGroupcast {
            group_id,
            payload,
            class,
            kind,
            enqueued_at_us: now_us,
            throttled_counted: false,
            seq,
        };
        if class == BroadcastClass::Priority {
            let insert_pos = self
                .pending_groupcasts
                .iter()
                .position(|q| q.class != BroadcastClass::Priority)
                .unwrap_or(self.pending_groupcasts.len());
            self.pending_groupcasts.insert(insert_pos, item);
        } else {
            self.pending_groupcasts.push_back(item);
        }
        true
    }

    /// Return the exact next timestamp (in microseconds) when [`Self::tick`] will have
    /// scheduled work to perform (broadcast eligibility, coalescing flush, unicast pacing,
    /// in-flight retry timeout, or verification probe/expiry), or `None` when completely idle.
    pub fn next_wakeup_us(&self, now_us: u64) -> Option<u64> {
        let mut earliest: Option<u64> = None;
        let mut consider = |ts: u64| {
            earliest = Some(match earliest {
                Some(cur) => cur.min(ts),
                None => ts,
            });
        };

        if let Some(start) = self.coalesce_window_start_us {
            consider(start.saturating_add(self.config.coalesce_window_us));
        }
        for item in &self.pending_groupcasts {
            let blocked_by_barrier = self
                .broadcast_queue
                .iter()
                .any(|q| q.is_group_barrier_for(item.group_id) && q.seq < item.seq);
            if !blocked_by_barrier {
                consider(self.btt_eligible_at_us(item.class, Some(item.enqueued_at_us), now_us));
            }
        }
        for (idx, item) in self.broadcast_queue.iter().enumerate() {
            let blocked_by_barrier = item.groupcast.is_some_and(|sem| {
                self.broadcast_queue
                    .iter()
                    .take(idx)
                    .any(|q| q.is_group_barrier_for(sem.group_id))
            }) || item.group_barrier_id().is_some_and(|gid| {
                self.pending_groupcasts
                    .iter()
                    .any(|pg| pg.group_id == gid && pg.seq < item.seq)
                    || self.broadcast_queue.iter().take(idx).any(|q| {
                        q.groupcast.is_some_and(|sem| sem.group_id == gid)
                            || q.is_group_barrier_for(gid)
                    })
            });
            if !blocked_by_barrier {
                consider(self.broadcast_item_eligible_at_us(item, now_us));
            }
        }
        if !self.unicast_queue.is_empty() {
            let unicast_at = self.last_unicast_tx_us.map_or(now_us, |last| {
                last.saturating_add(self.config.unicast_pacing_us)
            });
            consider(unicast_at);
        }
        if self.next_in_flight_timeout_us != u64::MAX {
            consider(self.next_in_flight_timeout_us);
        }
        if self.unsent_verifications > 0 && self.next_verification_due_us != u64::MAX {
            let unicast_at = self
                .last_unicast_tx_us
                .map_or(0, |last| last.saturating_add(self.config.unicast_pacing_us));
            consider(self.next_verification_due_us.max(unicast_at));
        }
        if self.next_verification_expiry_us != u64::MAX {
            consider(self.next_verification_expiry_us);
        }

        earliest.map(|ts| ts.max(now_us))
    }

    /// Return the number of coordinator multi-hop broadcasts currently active in the
    /// 9-second BTT sliding window at `now_us`.
    pub fn active_btt_count(&self, now_us: u64) -> usize {
        self.active_btt_slice(now_us).len()
    }

    /// Enqueue a NWK broadcast frame subject to the Two-Gear 9-second BTT governor and
    /// absolute-only semantic APS Groupcast coalescing.
    ///
    /// Duplicate queued `Link Status` (`0x08`), `MTORR` (`0x01` with `many_to_one != 0`),
    /// and absolute APS Groupcast actuator commands (`Off`, `On`, `MoveToLevel`,
    /// `MoveToLevelWithOnOff`, absolute `ColorControl`) coalesce in place and return `true`
    /// even when the queue is at `max_broadcast_queue`.
    pub fn enqueue_broadcast(&mut self, tx: BroadcastTx) -> bool {
        self.enqueue_broadcast_inner(tx, None)
    }

    /// Timestamped variant of [`Self::enqueue_broadcast`] that records `enqueued_at_us = Some(now_us)`
    /// immediately (for exact finger-lift settle timing and `next_wakeup_us` before the next `tick`).
    pub fn enqueue_broadcast_at(&mut self, tx: BroadcastTx, now_us: u64) -> bool {
        self.enqueue_broadcast_inner(tx, Some(now_us))
    }

    fn enqueue_broadcast_inner(&mut self, tx: BroadcastTx, enqueued_at_us: Option<u64>) -> bool {
        if let Some(kind) = Self::coalesceable_nwk_bcast_kind(&tx) {
            if let Some(idx) = self
                .broadcast_queue
                .iter()
                .position(|q| Self::coalesceable_nwk_bcast_kind(&q.tx) == Some(kind))
            {
                let seq = self.next_bcast_seq();
                let existing = &mut self.broadcast_queue[idx];
                existing.tx = tx;
                existing.enqueued_at_us = enqueued_at_us;
                existing.seq = seq;
                return true;
            }
        }

        let groupcast = Self::classify_groupcast_semantics(&tx);
        let group_state_mutation = if groupcast.is_none() {
            Self::classify_non_coalesceable_group_state_mutation(&tx)
        } else {
            None
        };
        let non_coalesceable_group_id = if groupcast.is_none() {
            Self::non_coalesceable_groupcast_id(&tx)
        } else {
            None
        };
        let class = Self::classify_broadcast(&tx, groupcast);

        if let Some(sem) = groupcast {
            let barrier_start = self
                .broadcast_queue
                .iter()
                .rposition(|q| q.is_group_barrier_for(sem.group_id))
                .map_or(0, |idx| idx + 1);
            let min_cancel_pg_seq = if barrier_start > 0 {
                self.broadcast_queue[barrier_start - 1].seq
            } else {
                0
            };
            // If `broadcast_queue` is full and this incoming groupcast will neither replace
            // nor evict an entry in `broadcast_queue[barrier_start..]`, reject immediately
            // BEFORE pruning `pending_groupcasts` so a throttled broadcast cannot silently
            // drop queued work.
            if self.broadcast_queue.len() >= self.config.max_broadcast_queue {
                let will_replace_or_remove_in_bq = match sem.kind {
                    GroupcastKind::Off => {
                        self.broadcast_queue.iter().skip(barrier_start).any(|q| {
                            matches!(
                                q.groupcast,
                                Some(GroupcastSemantics { group_id, .. }) if group_id == sem.group_id
                            )
                        })
                    }
                    GroupcastKind::On => {
                        self.broadcast_queue.iter().skip(barrier_start).any(|q| {
                            matches!(
                                q.groupcast,
                                Some(GroupcastSemantics {
                                    group_id,
                                    kind: GroupcastKind::Off | GroupcastKind::On,
                                }) if group_id == sem.group_id
                            )
                        })
                    }
                    GroupcastKind::Level { with_on_off: true } => {
                        self.broadcast_queue.iter().skip(barrier_start).any(|q| {
                            matches!(
                                q.groupcast,
                                Some(GroupcastSemantics {
                                    group_id,
                                    kind: GroupcastKind::Off | GroupcastKind::Level { .. },
                                }) if group_id == sem.group_id
                            )
                        })
                    }
                    GroupcastKind::Level { with_on_off: false } => {
                        self.broadcast_queue.iter().skip(barrier_start).any(|q| {
                            matches!(
                                q.groupcast,
                                Some(GroupcastSemantics {
                                    group_id,
                                    kind: GroupcastKind::Level { with_on_off: false },
                                }) if group_id == sem.group_id
                            )
                        })
                    }
                    GroupcastKind::Color(sub) => {
                        self.broadcast_queue.iter().skip(barrier_start).any(|q| {
                            matches!(
                                q.groupcast,
                                Some(GroupcastSemantics {
                                    group_id,
                                    kind: GroupcastKind::Color(ext),
                                }) if group_id == sem.group_id && sub.supersedes(ext)
                            )
                        })
                    }
                };
                if !will_replace_or_remove_in_bq {
                    self.stats.broadcasts_throttled += 1;
                    return false;
                }
            }
            self.prune_group_members_for_groupcast(sem);
            let seq = self.next_bcast_seq();
            match sem.kind {
                GroupcastKind::Off => {
                    // Cross-cancel any stale queued Level, Color, or On/Off in pending_groupcasts
                    // that were enqueued after the latest group barrier.
                    if !self.pending_groupcasts.is_empty() {
                        let before_pg = self.pending_groupcasts.len();
                        self.pending_groupcasts
                            .retain(|q| !(q.group_id == sem.group_id && q.seq > min_cancel_pg_seq));
                        self.stats.deduped_commands +=
                            before_pg.saturating_sub(self.pending_groupcasts.len()) as u64;
                    }
                    // Remove any stale queued Level AND Color groupcasts after `barrier_start`.
                    let mut i = barrier_start;
                    while i < self.broadcast_queue.len() {
                        if matches!(
                            self.broadcast_queue[i].groupcast,
                            Some(GroupcastSemantics {
                                group_id,
                                kind: GroupcastKind::Level { .. } | GroupcastKind::Color(_),
                            }) if group_id == sem.group_id
                        ) {
                            self.broadcast_queue.remove(i);
                            self.stats.deduped_commands += 1;
                        } else {
                            i += 1;
                        }
                    }

                    // Replace any existing queued OnOff (Off or On) after `barrier_start` in place.
                    if let Some(existing) = self
                        .broadcast_queue
                        .iter_mut()
                        .skip(barrier_start)
                        .find(|q| {
                            matches!(
                                q.groupcast,
                                Some(GroupcastSemantics {
                                    group_id,
                                    kind: GroupcastKind::Off | GroupcastKind::On,
                                }) if group_id == sem.group_id
                            )
                        })
                    {
                        existing.tx = tx;
                        existing.class = class;
                        existing.groupcast = groupcast;
                        existing.enqueued_at_us = enqueued_at_us;
                        existing.seq = seq;
                        self.stats.deduped_commands += 1;
                        return true;
                    }
                }
                GroupcastKind::On => {
                    // NEVER cancel queued Level or Color!
                    // Cross-cancel any stale queued On/Off in pending_groupcasts after the latest barrier.
                    if !self.pending_groupcasts.is_empty() {
                        let before_pg = self.pending_groupcasts.len();
                        self.pending_groupcasts.retain(|q| {
                            !(q.group_id == sem.group_id
                                && q.seq > min_cancel_pg_seq
                                && matches!(q.kind, GroupcastKind::Off | GroupcastKind::On))
                        });
                        self.stats.deduped_commands +=
                            before_pg.saturating_sub(self.pending_groupcasts.len()) as u64;
                    }
                    // Replace any existing queued OnOff (Off or On) after `barrier_start` in place.
                    if let Some(existing) = self
                        .broadcast_queue
                        .iter_mut()
                        .skip(barrier_start)
                        .find(|q| {
                            matches!(
                                q.groupcast,
                                Some(GroupcastSemantics {
                                    group_id,
                                    kind: GroupcastKind::Off | GroupcastKind::On,
                                }) if group_id == sem.group_id
                            )
                        })
                    {
                        existing.tx = tx;
                        existing.class = class;
                        existing.groupcast = groupcast;
                        existing.enqueued_at_us = enqueued_at_us;
                        existing.seq = seq;
                        self.stats.deduped_commands += 1;
                        return true;
                    }
                }
                GroupcastKind::Level { with_on_off: true } => {
                    // Cross-cancel any stale Off or Level in pending_groupcasts after the latest barrier.
                    if !self.pending_groupcasts.is_empty() {
                        let before_pg = self.pending_groupcasts.len();
                        self.pending_groupcasts.retain(|q| {
                            !(q.group_id == sem.group_id
                                && q.seq > min_cancel_pg_seq
                                && matches!(
                                    q.kind,
                                    GroupcastKind::Off | GroupcastKind::Level { .. }
                                ))
                        });
                        self.stats.deduped_commands +=
                            before_pg.saturating_sub(self.pending_groupcasts.len()) as u64;
                    }
                    // Cancel any stale queued Off after `barrier_start` (prevents dark-flash
                    // reversal when dragging back up from 0%).
                    let mut i = barrier_start;
                    while i < self.broadcast_queue.len() {
                        if matches!(
                            self.broadcast_queue[i].groupcast,
                            Some(GroupcastSemantics {
                                group_id,
                                kind: GroupcastKind::Off,
                            }) if group_id == sem.group_id
                        ) {
                            self.broadcast_queue.remove(i);
                            self.stats.deduped_commands += 1;
                        } else {
                            i += 1;
                        }
                    }

                    // Replace any existing queued Level after `barrier_start` in place,
                    // and prune any additional trailing Level entries for the same group_id.
                    if let Some(rel) =
                        self.broadcast_queue
                            .iter()
                            .skip(barrier_start)
                            .position(|q| {
                                matches!(
                                    q.groupcast,
                                    Some(GroupcastSemantics {
                                        group_id,
                                        kind: GroupcastKind::Level { .. },
                                    }) if group_id == sem.group_id
                                )
                            })
                    {
                        let idx = barrier_start + rel;
                        let existing = &mut self.broadcast_queue[idx];
                        existing.tx = tx;
                        existing.class = class;
                        existing.groupcast = groupcast;
                        existing.enqueued_at_us = enqueued_at_us;
                        existing.seq = seq;
                        self.stats.deduped_commands += 1;
                        let mut i = idx + 1;
                        while i < self.broadcast_queue.len() {
                            if matches!(
                                self.broadcast_queue[i].groupcast,
                                Some(GroupcastSemantics {
                                    group_id,
                                    kind: GroupcastKind::Level { .. },
                                }) if group_id == sem.group_id
                            ) {
                                self.broadcast_queue.remove(i);
                                self.stats.deduped_commands += 1;
                            } else {
                                i += 1;
                            }
                        }
                        return true;
                    }
                }
                GroupcastKind::Level { with_on_off: false } => {
                    if !self.pending_groupcasts.is_empty() {
                        let before_pg = self.pending_groupcasts.len();
                        self.pending_groupcasts.retain(|q| {
                            !(q.group_id == sem.group_id
                                && q.seq > min_cancel_pg_seq
                                && matches!(q.kind, GroupcastKind::Level { with_on_off: false }))
                        });
                        self.stats.deduped_commands +=
                            before_pg.saturating_sub(self.pending_groupcasts.len()) as u64;
                    }
                    if let Some(existing) = self
                        .broadcast_queue
                        .iter_mut()
                        .skip(barrier_start)
                        .find(|q| {
                            matches!(
                                q.groupcast,
                                Some(GroupcastSemantics {
                                    group_id,
                                    kind: GroupcastKind::Level { with_on_off: false },
                                }) if group_id == sem.group_id
                            )
                        })
                    {
                        existing.tx = tx;
                        existing.class = class;
                        existing.groupcast = groupcast;
                        existing.enqueued_at_us = enqueued_at_us;
                        existing.seq = seq;
                        self.stats.deduped_commands += 1;
                        return true;
                    }
                }
                GroupcastKind::Color(sub) => {
                    if !self.pending_groupcasts.is_empty() {
                        let before_pg = self.pending_groupcasts.len();
                        self.pending_groupcasts.retain(|q| {
                            !(q.group_id == sem.group_id
                                && q.seq > min_cancel_pg_seq
                                && matches!(q.kind, GroupcastKind::Color(ext) if sub.supersedes(ext)))
                        });
                        self.stats.deduped_commands +=
                            before_pg.saturating_sub(self.pending_groupcasts.len()) as u64;
                    }
                    if let Some(rel) =
                        self.broadcast_queue
                            .iter()
                            .skip(barrier_start)
                            .position(|q| {
                                matches!(
                                    q.groupcast,
                                    Some(GroupcastSemantics {
                                        group_id,
                                        kind: GroupcastKind::Color(ext),
                                    }) if group_id == sem.group_id && sub.supersedes(ext)
                                )
                            })
                    {
                        let idx = barrier_start + rel;
                        self.broadcast_queue[idx].tx = tx;
                        self.broadcast_queue[idx].class = class;
                        self.broadcast_queue[idx].groupcast = groupcast;
                        self.broadcast_queue[idx].enqueued_at_us = enqueued_at_us;
                        self.broadcast_queue[idx].seq = seq;
                        self.stats.deduped_commands += 1;
                        if sub == ColorSubKind::Full {
                            let mut i = idx + 1;
                            while i < self.broadcast_queue.len() {
                                if matches!(
                                    self.broadcast_queue[i].groupcast,
                                    Some(GroupcastSemantics {
                                        group_id,
                                        kind: GroupcastKind::Color(_),
                                    }) if group_id == sem.group_id
                                ) {
                                    self.broadcast_queue.remove(i);
                                    self.stats.deduped_commands += 1;
                                } else {
                                    i += 1;
                                }
                            }
                        }
                        return true;
                    }
                }
            }
        }

        if self.broadcast_queue.len() >= self.config.max_broadcast_queue {
            self.stats.broadcasts_throttled += 1;
            return false;
        }
        if let Some((gid, expected_on)) = group_state_mutation {
            self.prune_group_members_for_state_mutation(gid, expected_on);
        }

        let seq = self.next_bcast_seq();
        let item = QueuedBroadcast {
            tx,
            class,
            groupcast,
            group_state_mutation,
            non_coalesceable_group_id,
            enqueued_at_us,
            throttled_counted: false,
            seq,
        };

        if class == BroadcastClass::Priority {
            // Jump ahead of non-priority queued broadcasts, behind any earlier priority broadcasts,
            // and strictly after any earlier group ordering barrier for the same group_id.
            let mut insert_pos = self
                .broadcast_queue
                .iter()
                .position(|q| q.class != BroadcastClass::Priority)
                .unwrap_or(self.broadcast_queue.len());
            if let Some(sem) = item.groupcast {
                if let Some(last_barrier_idx) = self
                    .broadcast_queue
                    .iter()
                    .rposition(|q| q.is_group_barrier_for(sem.group_id))
                {
                    insert_pos = insert_pos.max(last_barrier_idx + 1);
                }
            }
            self.broadcast_queue.insert(insert_pos, item);
        } else {
            self.broadcast_queue.push_back(item);
        }
        true
    }

    /// Notify the shaper that an APS Data ACK arrived from `src_addr`, verifying that
    /// `cluster_id`, `src_endpoint == tx.dst_ep`, and `dst_endpoint == tx.src_ep` match
    /// the in-flight transaction before clearing it.
    pub fn on_aps_data_ack_at(
        &mut self,
        src_addr: u16,
        aps_counter: u8,
        cluster_id: u16,
        src_endpoint: u8,
        dst_endpoint: u8,
        now_us: u64,
    ) -> bool {
        let matches_tx = matches!(
            self.in_flight.get(&(src_addr, aps_counter)),
            Some(tx)
                if tx.cluster_id == cluster_id
                    && tx.dst_ep == src_endpoint
                    && tx.src_ep == dst_endpoint
        );
        if !matches_tx {
            return false;
        }
        self.on_aps_ack_at(src_addr, aps_counter, now_us)
    }

    /// Notify the shaper that an APS ACK arrived from `src_addr` for `aps_counter` at `now_us`.
    pub fn on_aps_ack_at(&mut self, src_addr: u16, aps_counter: u8, now_us: u64) -> bool {
        let ts = now_us.max(self.last_tick_us);
        if self.in_flight.remove(&(src_addr, aps_counter)).is_some() {
            if !self.pending_verifications.is_empty() {
                let expiry = ts.saturating_add(DEFAULT_VERIFICATION_TIMEOUT_US);
                for v in &mut self.pending_verifications {
                    if v.dst_addr == src_addr && v.probe_aps_counter == Some(aps_counter) {
                        v.probe_aps_counter = None;
                        v.probe_sent_at_us = ts;
                        self.next_verification_expiry_us =
                            self.next_verification_expiry_us.min(expiry);
                    }
                }
            }
            if self.in_flight.is_empty() {
                self.next_in_flight_timeout_us = u64::MAX;
            }
            self.stats.aps_acks_received += 1;
            true
        } else {
            false
        }
    }

    /// Notify the shaper that an APS ACK arrived from `src_addr` for `aps_counter`.
    pub fn on_aps_ack(&mut self, src_addr: u16, aps_counter: u8) -> bool {
        self.on_aps_ack_at(src_addr, aps_counter, self.last_tick_us)
    }

    /// Borrow an in-flight unicast transaction by `(dst_addr, aps_counter)` without cloning.
    #[inline]
    pub(crate) fn get_in_flight(&self, dst_addr: u16, aps_counter: u8) -> Option<&UnicastTx> {
        self.in_flight.get(&(dst_addr, aps_counter))
    }

    /// Abort an in-flight unicast transaction immediately (e.g. unbuildable oversized frame)
    /// without waiting for APS retry timeouts.
    pub(crate) fn abort_in_flight(&mut self, dst_addr: u16, aps_counter: u8) -> bool {
        if self.in_flight.remove(&(dst_addr, aps_counter)).is_some() {
            if !self.pending_verifications.is_empty() {
                let before = self.pending_verifications.len();
                self.pending_verifications.retain(|v| {
                    !(v.dst_addr == dst_addr && v.probe_aps_counter == Some(aps_counter))
                });
                if self.pending_verifications.len() != before {
                    self.refresh_verification_wakeup();
                }
            }
            self.recompute_next_in_flight_timeout(self.last_tick_us);
            true
        } else {
            false
        }
    }

    fn recompute_next_in_flight_timeout(&mut self, now_us: u64) {
        if self.in_flight.is_empty() {
            self.next_in_flight_timeout_us = u64::MAX;
            return;
        }
        let ack_timeout_us = self.config.aps_ack_timeout_us;
        let pacing_us = self.config.unicast_pacing_us;
        let last_tx = self.last_unicast_tx_us;
        self.next_in_flight_timeout_us = self
            .in_flight
            .values()
            .map(|entry| {
                let raw = entry.last_tx_us.saturating_add(ack_timeout_us);
                if raw <= now_us {
                    last_tx.map_or(raw, |last| raw.max(last.saturating_add(pacing_us)))
                } else {
                    raw
                }
            })
            .min()
            .unwrap_or(u64::MAX);
    }

    /// Defer an in-flight APS unicast retry that was suppressed because the frame is still
    /// buffered in a sleepy end device's indirect TX queue, restoring its retry count and
    /// resetting its timeout window from `now_us`.
    pub fn defer_in_flight_retry(&mut self, dst_addr: u16, aps_counter: u8, now_us: u64) {
        if let Some(tx) = self.in_flight.get_mut(&(dst_addr, aps_counter)) {
            if tx.retries > 0 {
                tx.retries -= 1;
                self.stats.aps_retries_sent = self.stats.aps_retries_sent.saturating_sub(1);
            }
            tx.last_tx_us = now_us;
            self.recompute_next_in_flight_timeout(now_us);
        }
    }

    /// Advance the shaper to `now_us` and append all frames ready for transmission into `out`.
    pub fn tick_into(&mut self, now_us: u64, out: &mut Vec<ScheduledTx>) {
        self.tick_core(now_us, out);
    }

    /// Zero-clone tick path for [`crate::ZigbeeHost::tick`].
    pub(crate) fn tick_host_into(&mut self, now_us: u64, out: &mut Vec<HostScheduledTx>) {
        self.tick_core(now_us, out);
    }

    fn tick_core<S: ScheduledSink>(&mut self, now_us: u64, out: &mut S) {
        self.last_tick_us = now_us;

        // 0. Expire stale post-Groupcast PendingVerification entries whose APS ACK arrived
        //    but whose ZCL ReadAttributesResponse was lost over the air (> 2 s), so they never
        //    permanently block `group_safe_two_pointer`. Gated in O(1) on `next_verification_expiry_us`.
        if now_us >= self.next_verification_expiry_us {
            let mut next_expiry = u64::MAX;
            self.pending_verifications.retain(|v| {
                if v.probe_sent && v.probe_aps_counter.is_none() {
                    if now_us.saturating_sub(v.probe_sent_at_us) >= DEFAULT_VERIFICATION_TIMEOUT_US
                    {
                        return false;
                    }
                    next_expiry = next_expiry.min(
                        v.probe_sent_at_us
                            .saturating_add(DEFAULT_VERIFICATION_TIMEOUT_US),
                    );
                }
                true
            });
            self.next_verification_expiry_us = next_expiry;
        }

        // 1. Flush multi-bulb coalescing window if elapsed (before retry timeout checks so
        //    any superseded CLUSTER_ON_OFF in-flight unicast is cancelled before retrying).
        if let Some(start) = self.coalesce_window_start_us {
            if now_us.saturating_sub(start) >= self.config.coalesce_window_us {
                self.flush_coalescer(now_us);
            }
        }

        // 2. Check in-flight APS unicasts for retry timeouts in a single pass (O(1) gated),
        //    pacing retries via `can_send_unicast` (at most 1 retry per tick) so bursts never
        //    starve concurrent Thread CSL windows.
        let mut can_send_unicast = match self.last_unicast_tx_us {
            None => true,
            Some(last) => now_us.saturating_sub(last) >= self.config.unicast_pacing_us,
        };
        if !self.in_flight.is_empty() && now_us >= self.next_in_flight_timeout_us {
            let ack_timeout_us = self.config.aps_ack_timeout_us;
            let unicast_pacing_us = self.config.unicast_pacing_us;
            let max_retries = self.config.max_aps_retries;
            let stats = &mut self.stats;
            let pending_verifications = &mut self.pending_verifications;
            let last_unicast_tx_us = &mut self.last_unicast_tx_us;
            let mut next_timeout = u64::MAX;
            self.in_flight.retain(|_, tx| {
                if now_us.saturating_sub(tx.last_tx_us) >= ack_timeout_us {
                    if tx.retries < max_retries {
                        if can_send_unicast {
                            tx.retries += 1;
                            tx.last_tx_us = now_us;
                            *last_unicast_tx_us = Some(now_us);
                            can_send_unicast = false;
                            next_timeout = next_timeout.min(now_us.saturating_add(ack_timeout_us));
                            stats.aps_retries_sent += 1;
                            if tx.retries >= 2 {
                                out.on_route_failover(tx.dst_addr);
                            }
                            out.push_unicast_retry(tx);
                        } else {
                            let retry_ready_at = (*last_unicast_tx_us)
                                .map_or(now_us, |last| last.saturating_add(unicast_pacing_us));
                            next_timeout = next_timeout.min(retry_ready_at);
                        }
                        true
                    } else {
                        stats.aps_tx_failures += 1;
                        out.on_route_failover(tx.dst_addr);
                        out.on_aps_tx_failed(tx.dst_addr, tx.aps_counter);
                        if tx.cluster_id == CLUSTER_ON_OFF
                            && tx.dst_ep == 1
                            && !pending_verifications.is_empty()
                        {
                            let dst = tx.dst_addr;
                            let cnt = tx.aps_counter;
                            pending_verifications.retain(|v| {
                                !(v.dst_addr == dst && v.probe_aps_counter == Some(cnt))
                            });
                        }
                        false
                    }
                } else {
                    next_timeout = next_timeout.min(tx.last_tx_us.saturating_add(ack_timeout_us));
                    true
                }
            });
            self.next_in_flight_timeout_us = next_timeout;
        }

        // 2.5 & 3. Arbitrate BTT-governed coalesced APS Groupcasts (`pending_groupcasts`) and
        //          NWK broadcasts (`broadcast_queue`) under the Two-Gear 9-second BTT governor
        //          so a `Priority` (`Off`/`On`) item in `broadcast_queue` is never preempted by
        //          an `Interactive` (`Level`/`Color`) item in `pending_groupcasts`.
        if !self.pending_groupcasts.is_empty() || !self.broadcast_queue.is_empty() {
            self.prune_btt(now_us);
            for item in &mut self.broadcast_queue {
                if item.enqueued_at_us.is_none() {
                    item.enqueued_at_us = Some(now_us);
                }
            }
            #[inline]
            fn class_rank(class: BroadcastClass) -> u8 {
                match class {
                    BroadcastClass::Priority => 0,
                    BroadcastClass::Interactive => 1,
                    BroadcastClass::General => 2,
                    BroadcastClass::LinkStatus1Hop => 3,
                }
            }

            let pg_eligible = self.pending_groupcasts.iter().position(|item| {
                let blocked_by_barrier = self
                    .broadcast_queue
                    .iter()
                    .any(|q| q.is_group_barrier_for(item.group_id) && q.seq < item.seq);
                !blocked_by_barrier
                    && self.btt_eligible_at_us(item.class, Some(item.enqueued_at_us), now_us)
                        <= now_us
            });
            let mut bq_eligible: Option<(usize, u8)> = None;
            for (idx, item) in self.broadcast_queue.iter().enumerate() {
                let blocked_by_barrier = item.groupcast.is_some_and(|sem| {
                    self.broadcast_queue
                        .iter()
                        .take(idx)
                        .any(|q| q.is_group_barrier_for(sem.group_id))
                }) || item.group_barrier_id().is_some_and(|gid| {
                    self.pending_groupcasts
                        .iter()
                        .any(|pg| pg.group_id == gid && pg.seq < item.seq)
                        || self.broadcast_queue.iter().take(idx).any(|q| {
                            q.groupcast.is_some_and(|sem| sem.group_id == gid)
                                || q.is_group_barrier_for(gid)
                        })
                });
                if !blocked_by_barrier && self.broadcast_item_eligible_at_us(item, now_us) <= now_us
                {
                    let rank = class_rank(item.class);
                    if bq_eligible.is_none_or(|(_, best_rank)| rank < best_rank) {
                        bq_eligible = Some((idx, rank));
                        if rank == 0 {
                            break;
                        }
                    }
                }
            }
            let bq_eligible = bq_eligible.map(|(idx, _)| idx);

            let pick_bq = match (pg_eligible, bq_eligible) {
                (Some(pi), Some(bi)) => {
                    let bq_rank = class_rank(self.broadcast_queue[bi].class);
                    let pg_rank = class_rank(self.pending_groupcasts[pi].class);
                    bq_rank < pg_rank
                        || (bq_rank == pg_rank
                            && self.broadcast_queue[bi].seq < self.pending_groupcasts[pi].seq)
                }
                (None, Some(_)) => true,
                _ => false,
            };

            if pick_bq {
                if let Some(bi) = bq_eligible {
                    if let Some(item) = self.broadcast_queue.remove(bi) {
                        if item.class == BroadcastClass::LinkStatus1Hop {
                            self.last_any_bcast_us = Some(now_us);
                        } else {
                            self.record_multihop_bcast(now_us);
                        }
                        if let Some(sem) = item.groupcast {
                            let target_on = match sem.kind {
                                GroupcastKind::Off => Some(false),
                                GroupcastKind::On | GroupcastKind::Level { with_on_off: true } => {
                                    Some(true)
                                }
                                GroupcastKind::Level { with_on_off: false }
                                | GroupcastKind::Color(_) => None,
                            };
                            if let Some(expected_on) = target_on {
                                if let Some(members) = self.groups.get(&sem.group_id) {
                                    for &member in members {
                                        if matches!(
                                            self.known_light_states.get(&member),
                                            Some(&(st, _)) if st != expected_on
                                        ) {
                                            self.known_light_states.remove(&member);
                                        }
                                    }
                                }
                                self.cancel_group_verifications_if(sem.group_id, |v| {
                                    v.expected_on != expected_on
                                });
                            }
                        } else if let Some((group_id, expected_on_opt)) = item.group_state_mutation
                        {
                            if let Some(expected_on) = expected_on_opt {
                                if let Some(members) = self.groups.get(&group_id) {
                                    for &member in members {
                                        if matches!(
                                            self.known_light_states.get(&member),
                                            Some(&(st, _)) if st != expected_on
                                        ) {
                                            self.known_light_states.remove(&member);
                                        }
                                    }
                                }
                                self.cancel_group_verifications_if(group_id, |v| {
                                    v.expected_on != expected_on
                                });
                            } else {
                                if let Some(members) = self.groups.get(&group_id) {
                                    for &member in members {
                                        self.known_light_states.remove(&member);
                                    }
                                }
                                self.cancel_group_verifications_if(group_id, |_| true);
                            }
                        }
                        self.stats.broadcasts_sent += 1;
                        out.push_broadcast(item.tx);
                    }
                }
            } else if let Some(pi) = pg_eligible {
                if let Some(item) = self.pending_groupcasts.remove(pi) {
                    self.record_multihop_bcast(now_us);
                    match item.payload {
                        CoalescedGroupcastPayload::OnOff { on } => {
                            if let Some(members) = self.groups.get(&item.group_id) {
                                for &member in members {
                                    if matches!(
                                        self.known_light_states.get(&member),
                                        Some(&(st, _)) if st != on
                                    ) {
                                        self.known_light_states.remove(&member);
                                    }
                                }
                            }
                            out.push_groupcast(item.group_id, on);
                            self.schedule_group_verifications(item.group_id, on, now_us);
                        }
                        CoalescedGroupcastPayload::Zcl { src_ep, cmd } => {
                            if cmd.cluster_id == CLUSTER_LEVEL_CONTROL
                                && cmd.cmd_id == ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF
                                && cmd.payload_len >= 1
                            {
                                let expected_on = cmd.payload[0] > 0;
                                self.cancel_group_verifications_if(item.group_id, |v| {
                                    v.expected_on != expected_on
                                });
                                if let Some(members) = self.groups.get(&item.group_id) {
                                    for &member in members {
                                        if matches!(
                                            self.known_light_states.get(&member),
                                            Some(&(st, _)) if st != expected_on
                                        ) {
                                            self.known_light_states.remove(&member);
                                        }
                                    }
                                }
                            }
                            out.push_groupcast_zcl(item.group_id, src_ep, cmd);
                        }
                    }
                }
            } else {
                for idx in 0..self.pending_groupcasts.len() {
                    let throttled = !self.pending_groupcasts[idx].throttled_counted
                        && self.is_btt_throttled(self.pending_groupcasts[idx].class, now_us);
                    if throttled {
                        self.pending_groupcasts[idx].throttled_counted = true;
                        self.stats.broadcasts_throttled += 1;
                    }
                }
                for idx in 0..self.broadcast_queue.len() {
                    let throttled = !self.broadcast_queue[idx].throttled_counted
                        && self.is_broadcast_btt_throttled(&self.broadcast_queue[idx], now_us);
                    if throttled {
                        self.broadcast_queue[idx].throttled_counted = true;
                        self.stats.broadcasts_throttled += 1;
                    }
                }
            }
        }

        // 4. Drain paced unicast queue (or emit a due post-Groupcast verification probe).
        let has_due_verification =
            self.unsent_verifications > 0 && now_us >= self.next_verification_due_us;
        if can_send_unicast && (!self.unicast_queue.is_empty() || has_due_verification) {
            if let Some(mut tx) = self.unicast_queue.pop_front() {
                if tx.dst_ep == 1 && tx.payload.len() >= 3 && (tx.payload[0] & 0x0F) == 0x01 {
                    let cmd_id = tx.payload[2];
                    let invalidate = match tx.cluster_id {
                        CLUSTER_ON_OFF => match cmd_id {
                            0x00 | 0x40 => matches!(
                                self.known_light_states.get(&tx.dst_addr),
                                Some(&(true, _))
                            ),
                            0x01 | 0x41 | 0x42 => matches!(
                                self.known_light_states.get(&tx.dst_addr),
                                Some(&(false, _))
                            ),
                            0x02 => true,
                            _ => false,
                        },
                        CLUSTER_LEVEL_CONTROL if cmd_id == 0x04 => {
                            if let Some(target_on) = tx.payload.get(3).map(|&lvl| lvl > 0) {
                                matches!(
                                    self.known_light_states.get(&tx.dst_addr),
                                    Some(&(st, _)) if st != target_on
                                )
                            } else {
                                false
                            }
                        }
                        CLUSTER_LEVEL_CONTROL if matches!(cmd_id, 0x05 | 0x06) => true,
                        _ => false,
                    };
                    if invalidate {
                        self.known_light_states.remove(&tx.dst_addr);
                    }
                    if Self::is_state_mutating_on_off_or_level(
                        tx.cluster_id,
                        tx.dst_ep,
                        &tx.payload,
                    ) {
                        self.cancel_pending_verifications_for(tx.dst_addr, |_| true);
                    }
                }
                tx.last_tx_us = now_us;
                self.last_unicast_tx_us = Some(now_us);
                self.stats.unicasts_sent += 1;
                if tx.ack_request {
                    self.next_in_flight_timeout_us = self
                        .next_in_flight_timeout_us
                        .min(now_us.saturating_add(self.config.aps_ack_timeout_us));
                    out.insert_and_push_unicast(&mut self.in_flight, tx);
                } else {
                    out.push_unicast_no_ack(tx);
                }
            } else if has_due_verification {
                let mut best_idx: Option<usize> = None;
                for (i, v) in self.pending_verifications.iter().enumerate() {
                    if !v.probe_sent && now_us >= v.due_at_us {
                        match best_idx {
                            None => best_idx = Some(i),
                            Some(bi) if v.due_at_us < self.pending_verifications[bi].due_at_us => {
                                best_idx = Some(i);
                            }
                            _ => {}
                        }
                    }
                }
                if let Some(idx) = best_idx {
                    let dst_addr = self.pending_verifications[idx].dst_addr;
                    let tsn = self.alloc_zcl_tsn();
                    let aps_counter = self.alloc_aps_counter_for(dst_addr);
                    self.pending_verifications[idx].probe_sent = true;
                    self.pending_verifications[idx].probe_sent_at_us = now_us;
                    self.pending_verifications[idx].probe_aps_counter = Some(aps_counter);
                    self.unsent_verifications = self.unsent_verifications.saturating_sub(1);
                    if self.unsent_verifications == 0 {
                        self.next_verification_due_us = u64::MAX;
                    } else {
                        self.refresh_verification_wakeup();
                    }
                    let payload = build_zcl_read_attributes(tsn, &[ZCL_ATTR_ON_OFF]);
                    let tx = UnicastTx {
                        dst_addr,
                        dst_ep: 1,
                        src_ep: 1,
                        cluster_id: CLUSTER_ON_OFF,
                        profile_id: PROFILE_HA,
                        aps_counter,
                        ack_request: true,
                        radius: 30,
                        payload,
                        retries: 0,
                        last_tx_us: now_us,
                    };
                    self.last_unicast_tx_us = Some(now_us);
                    self.stats.unicasts_sent += 1;
                    self.stats.verification_probes_sent += 1;
                    self.next_in_flight_timeout_us = self
                        .next_in_flight_timeout_us
                        .min(now_us.saturating_add(self.config.aps_ack_timeout_us));
                    out.insert_and_push_unicast(&mut self.in_flight, tx);
                }
            }
        }
    }

    /// Advance the shaper to `now_us` and return all frames ready for transmission.
    pub fn tick(&mut self, now_us: u64) -> Vec<ScheduledTx> {
        let mut out = Vec::new();
        self.tick_into(now_us, &mut out);
        out
    }

    fn schedule_group_verifications(&mut self, group_id: u16, expected_on: bool, now_us: u64) {
        if !self.config.verification_sweep_enabled {
            return;
        }
        let Some(members) = self.groups.get(&group_id) else {
            return;
        };
        let base_due = now_us.saturating_add(self.config.verification_delay_us);
        let stagger = self.config.verification_stagger_us;
        let mut need_refresh = false;
        let mut need_in_flight_recompute = false;
        for (idx, &dst_addr) in members.iter().enumerate() {
            let due_at_us = base_due.saturating_add((idx as u64).saturating_mul(stagger));
            if let Some(existing) = self
                .pending_verifications
                .iter_mut()
                .find(|v| v.dst_addr == dst_addr)
            {
                if let Some(old_cnt) = existing.probe_aps_counter {
                    if self.in_flight.remove(&(dst_addr, old_cnt)).is_some() {
                        need_in_flight_recompute = true;
                    }
                } else if existing.probe_sent {
                    need_refresh = true;
                }
                if existing.probe_sent {
                    self.unsent_verifications += 1;
                } else if existing.due_at_us == self.next_verification_due_us
                    && due_at_us > existing.due_at_us
                {
                    need_refresh = true;
                }
                existing.expected_on = expected_on;
                existing.due_at_us = due_at_us;
                existing.probe_sent = false;
                existing.probe_sent_at_us = 0;
                existing.probe_aps_counter = None;
                self.next_verification_due_us = self.next_verification_due_us.min(due_at_us);
            } else {
                self.pending_verifications.push(PendingVerification {
                    dst_addr,
                    expected_on,
                    due_at_us,
                    probe_sent: false,
                    probe_sent_at_us: 0,
                    probe_aps_counter: None,
                });
                self.unsent_verifications += 1;
                self.next_verification_due_us = self.next_verification_due_us.min(due_at_us);
            }
        }
        if need_in_flight_recompute {
            self.recompute_next_in_flight_timeout(now_us);
        }
        if need_refresh {
            self.refresh_verification_wakeup();
        }
    }

    fn flush_coalescer(&mut self, now_us: u64) {
        self.coalesce_window_start_us = None;

        if !self.pending_on_off.is_empty() {
            self.targets_off_scratch.clear();
            self.targets_on_scratch.clear();
            self.pending_on_off
                .drain_split(&mut self.targets_off_scratch, &mut self.targets_on_scratch);

            let mut targets_off = core::mem::take(&mut self.targets_off_scratch);
            let mut targets_on = core::mem::take(&mut self.targets_on_scratch);
            let mixed = !targets_off.is_empty() && !targets_on.is_empty();
            if mixed {
                insertion_sort_by_key(&mut targets_off, |&x| x);
                insertion_sort_by_key(&mut targets_on, |&x| x);
            }

            if mixed {
                let off_orig = targets_off.clone();
                self.coalesce_polarity(false, now_us, &mut targets_off, &targets_on, true);
                self.coalesce_polarity(true, now_us, &mut targets_on, &off_orig, true);
            } else if !targets_off.is_empty() {
                self.coalesce_polarity(false, now_us, &mut targets_off, &[], false);
            } else if !targets_on.is_empty() {
                self.coalesce_polarity(true, now_us, &mut targets_on, &[], false);
            }

            targets_off.clear();
            targets_on.clear();
            self.targets_off_scratch = targets_off;
            self.targets_on_scratch = targets_on;
        }

        if !self.pending_zcl.is_empty() {
            self.flush_pending_zcl(now_us);
        }
    }

    fn flush_pending_zcl(&mut self, now_us: u64) {
        let mut pending = core::mem::take(&mut self.pending_zcl);
        let mut bucket_targets = core::mem::take(&mut self.targets_off_scratch);
        while let Some((first_addr, src_ep, cmd)) = pending.first().copied() {
            bucket_targets.clear();
            bucket_targets.push(first_addr);
            let mut write = 0usize;
            for read in 1..pending.len() {
                let entry = pending[read];
                if entry.1 == src_ep && entry.2 == cmd {
                    bucket_targets.push(entry.0);
                } else {
                    pending[write] = entry;
                    write += 1;
                }
            }
            pending.truncate(write);

            let mut targets_sorted = false;
            loop {
                self.cand_scratch.clear();
                for &addr in bucket_targets.iter() {
                    if let Some(gids) = self.member_to_groups.get(&addr) {
                        for &gid in gids.as_slice() {
                            if let Some(last) = self.cand_scratch.last_mut() {
                                if last.0 == gid {
                                    last.1 += 1;
                                    continue;
                                }
                            } else {
                                self.cand_scratch.push((gid, 1));
                                continue;
                            }
                            match self.cand_scratch.binary_search_by_key(&gid, |&(g, _)| g) {
                                Ok(pos) => self.cand_scratch[pos].1 += 1,
                                Err(pos) => self.cand_scratch.insert(pos, (gid, 1)),
                            }
                        }
                    }
                }

                // Strict 100% full-group exact (src_ep, cmd) match only (matched == members.len(), matched >= 2).
                let mut best_group: Option<(usize, u16)> = None;
                for &(gid, matched) in &self.cand_scratch {
                    if matched < 2 {
                        continue;
                    }
                    if let Some((best_matched, _)) = best_group {
                        if matched < best_matched {
                            continue;
                        }
                    }
                    let Some(members) = self.groups.get(&gid) else {
                        continue;
                    };
                    if matched == members.len() {
                        best_group = Some((matched, gid));
                    }
                }

                match best_group {
                    Some((matched, gid)) => {
                        if !self.enqueue_coalesced_groupcast(
                            gid,
                            CoalescedGroupcastPayload::Zcl { src_ep, cmd },
                            now_us,
                        ) {
                            break;
                        }
                        self.stats.coalesced_groupcasts += 1;
                        self.stats.coalesced_commands_saved += (matched.saturating_sub(1)) as u64;
                        if matched == bucket_targets.len() {
                            bucket_targets.clear();
                            break;
                        }
                        if !targets_sorted {
                            insertion_sort_by_key(&mut bucket_targets, |&x| x);
                            targets_sorted = true;
                        }
                        if let Some(members) = self.groups.get(&gid) {
                            remove_sorted_in_place(&mut bucket_targets, members);
                        }
                    }
                    None => break,
                }
            }

            if !bucket_targets.is_empty() {
                if !targets_sorted {
                    insertion_sort_by_key(&mut bucket_targets, |&x| x);
                }
                for &addr in bucket_targets.iter() {
                    let zcl = self.encode_coalesced_zcl(&cmd);
                    let _ = self.enqueue_unicast(addr, 1, src_ep, cmd.cluster_id, PROFILE_HA, zcl);
                }
            }
        }
        bucket_targets.clear();
        self.targets_off_scratch = bucket_targets;
        pending.clear();
        self.pending_zcl = pending;
    }

    fn coalesce_polarity(
        &mut self,
        target_on: bool,
        now_us: u64,
        targets: &mut Vec<u16>,
        opposite_targets: &[u16],
        mut targets_sorted: bool,
    ) {
        // Greedily collapse matching registered groups (largest coverage first)
        // using the reverse member->groups index, O(1) full-group fast paths, and
        // O(M + T) two-pointer merges for partial groups.
        loop {
            self.cand_scratch.clear();
            for &addr in targets.iter() {
                if let Some(gids) = self.member_to_groups.get(&addr) {
                    for &gid in gids.as_slice() {
                        if let Some(last) = self.cand_scratch.last_mut() {
                            if last.0 == gid {
                                last.1 += 1;
                                continue;
                            }
                        } else {
                            self.cand_scratch.push((gid, 1));
                            continue;
                        }
                        match self.cand_scratch.binary_search_by_key(&gid, |&(g, _)| g) {
                            Ok(pos) => self.cand_scratch[pos].1 += 1,
                            Err(pos) => self.cand_scratch.insert(pos, (gid, 1)),
                        }
                    }
                }
            }

            let mut best_group: Option<(usize, u16)> = None;
            for &(gid, matched) in &self.cand_scratch {
                if matched < 2 {
                    continue;
                }
                if let Some((best_matched, _)) = best_group {
                    if matched < best_matched {
                        continue;
                    }
                }
                let Some(members) = self.groups.get(&gid) else {
                    continue;
                };
                let safe = if matched == members.len() {
                    true
                } else {
                    if !targets_sorted {
                        insertion_sort_by_key(targets, |&x| x);
                        targets_sorted = true;
                    }
                    self.group_safe_two_pointer(
                        members,
                        targets,
                        opposite_targets,
                        target_on,
                        now_us,
                    )
                };
                if safe {
                    best_group = Some((matched, gid));
                }
            }

            match best_group {
                Some((matched, gid)) => {
                    if !self.enqueue_coalesced_groupcast(
                        gid,
                        CoalescedGroupcastPayload::OnOff { on: target_on },
                        now_us,
                    ) {
                        break;
                    }
                    self.stats.coalesced_groupcasts += 1;
                    self.stats.coalesced_commands_saved += (matched.saturating_sub(1)) as u64;
                    if let Some(members) = self.groups.get(&gid) {
                        for &addr in members {
                            if matches!(self.known_light_states.get(&addr), Some(&(st, _)) if st != target_on)
                            {
                                self.known_light_states.remove(&addr);
                            }
                            Self::cancel_actuator_unicasts_in(
                                &mut self.unicast_queue,
                                &mut self.in_flight,
                                &mut self.next_in_flight_timeout_us,
                                &mut self.canceled_aps_confirms,
                                addr,
                                CLUSTER_ON_OFF,
                                |_| true,
                            );
                        }
                    }
                    if matched == targets.len() {
                        targets.clear();
                        break;
                    }
                    if !targets_sorted {
                        insertion_sort_by_key(targets, |&x| x);
                        targets_sorted = true;
                    }
                    if let Some(members) = self.groups.get(&gid) {
                        remove_sorted_in_place(targets, members);
                    }
                }
                None => break,
            }
        }

        // Remaining lights not covered by a groupcast go to the paced unicast queue
        // in deterministic sorted short-address order.
        if !targets.is_empty() {
            if !targets_sorted {
                insertion_sort_by_key(targets, |&x| x);
            }
            for &addr in targets.iter() {
                if matches!(self.known_light_states.get(&addr), Some(&(st, _)) if st != target_on) {
                    self.known_light_states.remove(&addr);
                }
                let tsn = self.alloc_zcl_tsn();
                let cmd = if target_on {
                    OnOffCmd::On
                } else {
                    OnOffCmd::Off
                };
                let zcl = build_zcl_on_off(tsn, cmd);
                let _ = self.enqueue_unicast(addr, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, zcl);
            }
        }
    }

    /// Allocate the next monotonic APS counter.
    pub fn alloc_aps_counter(&mut self) -> u8 {
        let c = self.next_aps_counter;
        self.next_aps_counter = self.next_aps_counter.wrapping_add(1);
        c
    }

    /// Allocate an APS counter for `dst_addr` that does not collide with any currently
    /// in-flight or queued unicast to `dst_addr` (probing up to 256 values).
    fn alloc_aps_counter_for(&mut self, dst_addr: u16) -> u8 {
        for _ in 0..256 {
            let c = self.next_aps_counter;
            self.next_aps_counter = self.next_aps_counter.wrapping_add(1);
            let busy = self.in_flight.contains_key(&(dst_addr, c))
                || self
                    .unicast_queue
                    .iter()
                    .any(|u| u.dst_addr == dst_addr && u.aps_counter == c);
            if !busy {
                return c;
            }
        }
        self.alloc_aps_counter()
    }

    /// Allocate the next monotonic ZCL transaction sequence number.
    pub fn alloc_zcl_tsn(&mut self) -> u8 {
        let t = self.next_zcl_tsn;
        self.next_zcl_tsn = self.next_zcl_tsn.wrapping_add(1);
        t
    }
}
