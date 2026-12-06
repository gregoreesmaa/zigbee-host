//! Zigbee Burst & Storm Shaper:
//! - Token-bucket NWK broadcast rate limiter (default: 1 broadcast / 2s, burst capacity 2)
//! - Multi-bulb Groupcast Coalescer (collapses e.g. 20-light Siri stampede within 100 ms into 1 APS Groupcast)
//! - State-aware command deduplication (skips lights already known to be in the target state)
//! - Paced unicast TX queue with APS ACK tracking, bounded retries (max 3 retries, 1,500 ms timeout), and dedup

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::aps_zcl::{
    build_zcl_on_off, build_zcl_read_attributes, OnOffCmd, ZclHeader, CLUSTER_LEVEL_CONTROL,
    CLUSTER_ON_OFF, PROFILE_HA, PROFILE_ZDO, ZCL_ATTR_ON_OFF,
    ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
};
use crate::fxhash::{insertion_sort_by_key, FxHashMap};
use crate::nwk::{NWK_CMD_LINK_STATUS, NWK_CMD_ROUTE_REQUEST};

/// Default TTL for cached light On/Off states used in command deduplication (`30_000_000` us = 30 s).
pub const DEFAULT_STATE_TTL_US: u64 = 30_000_000;
/// Default initial delay after a Groupcast before sending the first verification probe (`150_000` us = 150 ms).
pub const DEFAULT_VERIFICATION_DELAY_US: u64 = 150_000;
/// Default stagger interval between consecutive member verification probes (`25_000` us = 25 ms).
pub const DEFAULT_VERIFICATION_STAGGER_US: u64 = 25_000;
/// Maximum time to wait for a ZCL `ReadAttributesResponse` after a verification probe's APS ACK
/// before expiring the stale `PendingVerification` entry (`2_000_000` us = 2 s).
pub const DEFAULT_VERIFICATION_TIMEOUT_US: u64 = 2_000_000;
/// Minimum inter-broadcast spacing (`500_000` us = 500 ms = `nwkPassiveAckTimeout`).
pub const MIN_BROADCAST_SPACING_US: u64 = 500_000;

/// Configuration for [`StormShaper`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StormShaperConfig {
    /// Refill interval for 1 NWK broadcast token in microseconds (default: `2_000_000` us = 2 s).
    pub broadcast_refill_interval_us: u64,
    /// Maximum NWK broadcast burst capacity (default: `2`).
    pub broadcast_burst_capacity: u32,
    /// Coalescing window for multi-bulb `OnOff` bursts in microseconds (default: `100_000` us = 100 ms).
    pub coalesce_window_us: u64,
    /// Minimum pacing gap between consecutive unicast transmissions in microseconds (default: `20_000` us = 20 ms).
    pub unicast_pacing_us: u64,
    /// APS ACK timeout before retrying a unicast in microseconds (default: `1_500_000` us = 1,500 ms).
    pub aps_ack_timeout_us: u64,
    /// Maximum number of APS unicast retries after initial transmission (default: `3`).
    pub max_aps_retries: u8,
    /// Maximum queued NWK broadcasts awaiting tokens.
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
            broadcast_refill_interval_us: 2_000_000,
            broadcast_burst_capacity: 2,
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

/// Token-bucket rate limiter for Zigbee NWK broadcasts.
#[derive(Clone, Debug)]
pub struct BroadcastTokenBucket {
    refill_interval_us: u64,
    capacity: u32,
    tokens: u32,
    last_refill_us: u64,
}

impl BroadcastTokenBucket {
    pub const fn new(refill_interval_us: u64, capacity: u32) -> Self {
        Self {
            refill_interval_us,
            capacity,
            tokens: capacity,
            last_refill_us: 0,
        }
    }

    fn refill(&mut self, now_us: u64) {
        if self.tokens >= self.capacity {
            self.last_refill_us = now_us;
            return;
        }
        if self.refill_interval_us == 0 {
            self.tokens = self.capacity;
            self.last_refill_us = now_us;
            return;
        }
        let elapsed = now_us.saturating_sub(self.last_refill_us);
        let gained = (elapsed / self.refill_interval_us).min(u64::from(self.capacity)) as u32;
        if gained > 0 {
            self.tokens = self.tokens.saturating_add(gained).min(self.capacity);
            if self.tokens >= self.capacity {
                self.last_refill_us = now_us;
            } else {
                self.last_refill_us = self
                    .last_refill_us
                    .saturating_add(u64::from(gained) * self.refill_interval_us);
            }
        }
    }

    /// Attempt to consume 1 broadcast token at `now_us`.
    pub fn try_acquire(&mut self, now_us: u64) -> bool {
        self.refill(now_us);
        if self.tokens > 0 {
            if self.tokens == self.capacity {
                self.last_refill_us = now_us;
            }
            self.tokens -= 1;
            true
        } else {
            false
        }
    }

    /// Return currently available tokens at `now_us`.
    pub fn available_tokens(&mut self, now_us: u64) -> u32 {
        self.refill(now_us);
        self.tokens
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
    GroupcastOnOff { group_id: u16, on: bool },
    GroupcastZcl {
        group_id: u16,
        src_ep: u8,
        cmd: CoalescedZclCmd,
    },
    InFlightUnicast { dst_addr: u16, aps_counter: u8 },
    Broadcast(BroadcastTx),
    /// Trigger source-route failover for `dst_addr` (on APS retry >= 2 or TX exhaustion).
    RouteFailover(u16),
}

trait ScheduledSink {
    fn push_groupcast(&mut self, group_id: u16, on: bool);
    fn push_groupcast_zcl(&mut self, group_id: u16, src_ep: u8, cmd: CoalescedZclCmd);
    fn push_broadcast(&mut self, tx: BroadcastTx);
    fn push_unicast_retry(&mut self, tx: &UnicastTx);
    fn on_route_failover(&mut self, dst_addr: u16);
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
    fn on_route_failover(&mut self, _dst_addr: u16) {}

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
    fn on_route_failover(&mut self, dst_addr: u16) {
        self.push(HostScheduledTx::RouteFailover(dst_addr));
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

#[derive(Clone, Debug)]
struct QueuedBroadcast {
    tx: BroadcastTx,
    throttled_counted: bool,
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

/// O(M + T) two-pointer safety check over sorted `members` and sorted `targets`:
/// every group member must be either in `targets` or freshly known (within `state_ttl_us`)
/// to be in `target_on` and NOT commanded to the opposite polarity in the same window.
#[allow(clippy::too_many_arguments)]
fn group_safe_two_pointer(
    members: &[u16],
    targets: &[u16],
    opposite_targets: &[u16],
    known_light_states: &FxHashMap<u16, (bool, u64)>,
    unicast_queue: &VecDeque<UnicastTx>,
    in_flight: &FxHashMap<(u16, u8), UnicastTx>,
    pending_verifications: &[PendingVerification],
    target_on: bool,
    now_us: u64,
    state_ttl_us: u64,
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
            let Some(&(state, updated_at_us)) = known_light_states.get(&m) else {
                return false;
            };
            if state_ttl_us == 0
                || state != target_on
                || now_us.saturating_sub(updated_at_us) >= state_ttl_us
            {
                return false;
            }
            if unicast_queue
                .iter()
                .any(|tx| tx.dst_addr == m && tx.cluster_id == CLUSTER_ON_OFF && tx.dst_ep == 1)
            {
                return false;
            }
            if in_flight.range((m, 0)..=(m, u8::MAX)).any(|(_, tx)| {
                tx.cluster_id == CLUSTER_ON_OFF
                    && tx.dst_ep == 1
                    && tx.last_tx_us >= updated_at_us
            }) {
                return false;
            }
            if pending_verifications
                .iter()
                .any(|v| v.dst_addr == m && v.expected_on != target_on)
            {
                return false;
            }
        }
        mi += 1;
    }
    true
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

/// O(log N) removal of all `in_flight` entries for `addr` matching `pred` (zero heap allocs).
fn remove_in_flight_for_addr(
    in_flight: &mut FxHashMap<(u16, u8), UnicastTx>,
    next_in_flight_timeout_us: &mut u64,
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
            in_flight.remove(&(addr, cnt));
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
    broadcast_bucket: BroadcastTokenBucket,
    broadcast_queue: VecDeque<QueuedBroadcast>,
    last_broadcast_tx_us: Option<u64>,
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
}

impl StormShaper {
    pub fn new(config: StormShaperConfig) -> Self {
        Self {
            broadcast_bucket: BroadcastTokenBucket::new(
                config.broadcast_refill_interval_us,
                config.broadcast_burst_capacity,
            ),
            config,
            broadcast_queue: VecDeque::new(),
            last_broadcast_tx_us: None,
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
        }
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
                min_expiry = min_expiry
                    .min(v.probe_sent_at_us.saturating_add(DEFAULT_VERIFICATION_TIMEOUT_US));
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
                let _ = self.enqueue_unicast(short_addr, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, zcl);
                self.stats.verification_retries_enqueued += 1;
            }
        }
    }

    pub fn known_light_state(&self, short_addr: u16) -> Option<bool> {
        self.known_light_states.get(&short_addr).map(|&(on, _)| on)
    }

    #[inline]
    fn is_fresh_state_match(&self, short_addr: u16, target_on: bool, now_us: u64) -> bool {
        if self.config.state_ttl_us == 0 || self.known_light_states.is_empty() {
            return false;
        }
        matches!(
            self.known_light_states.get(&short_addr),
            Some(&(state, updated_at_us))
                if state == target_on
                    && now_us.saturating_sub(updated_at_us) < self.config.state_ttl_us
        )
    }

    fn cancel_on_off_unicasts(&mut self, short_addr: u16) {
        remove_in_flight_for_addr(
            &mut self.in_flight,
            &mut self.next_in_flight_timeout_us,
            short_addr,
            |tx| tx.cluster_id == CLUSTER_ON_OFF && tx.dst_ep == 1,
        );
        if !self.unicast_queue.is_empty() {
            self.unicast_queue.retain(|tx| {
                !(tx.dst_addr == short_addr && tx.cluster_id == CLUSTER_ON_OFF && tx.dst_ep == 1)
            });
        }
    }

    /// Enqueue a light `OnOff` command into the coalescing window.
    ///
    /// Returns `false` if deduplicated because the light is freshly known (within `state_ttl_us`)
    /// to be in state `on`.
    #[inline]
    pub fn enqueue_light_on_off(&mut self, short_addr: u16, on: bool, now_us: u64) -> bool {
        self.cancel_on_off_unicasts(short_addr);
        if !self.pending_verifications.is_empty() {
            let before = self.pending_verifications.len();
            self.pending_verifications
                .retain(|v| !(v.dst_addr == short_addr && (v.expected_on != on || v.probe_sent)));
            if self.pending_verifications.len() != before {
                self.refresh_verification_wakeup();
            }
        }
        if self.is_fresh_state_match(short_addr, on, now_us) {
            self.pending_on_off.remove(short_addr);
            if self.pending_on_off.is_empty() && self.pending_zcl.is_empty() {
                self.coalesce_window_start_us = None;
            }
            self.stats.deduped_commands += 1;
            return false;
        }
        if !self.pending_verifications.is_empty() {
            let before = self.pending_verifications.len();
            self.pending_verifications
                .retain(|v| v.dst_addr != short_addr);
            if self.pending_verifications.len() != before {
                self.refresh_verification_wakeup();
            }
        }
        if !self.member_to_groups.contains_key(&short_addr) {
            // Ungrouped lights can never coalesce into an APS Groupcast: bypass the
            // 100 ms coalesce window and enqueue directly to the paced unicast queue.
            // Do not evict contradicting `known_light_states` until actual TX so a
            // pre-TX cancellation back to the known state still deduplicates cleanly.
            let tsn = self.alloc_zcl_tsn();
            let cmd = if on { OnOffCmd::On } else { OnOffCmd::Off };
            let zcl = build_zcl_on_off(tsn, cmd);
            return self.enqueue_unicast(short_addr, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, zcl);
        }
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
            if !self.pending_verifications.is_empty() {
                let before = self.pending_verifications.len();
                self.pending_verifications
                    .retain(|v| !(v.dst_addr == short_addr && v.expected_on != implied_on));
                if self.pending_verifications.len() != before {
                    self.refresh_verification_wakeup();
                }
            }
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
        self.invalidate_state_for_level_with_on_off(short_addr, &cmd);
        if !self.member_to_groups.contains_key(&short_addr) {
            let zcl = self.encode_coalesced_zcl(&cmd);
            return self.enqueue_unicast(short_addr, 1, src_ep, cmd.cluster_id, PROFILE_HA, zcl);
        }
        // Supersede any stale in-flight or queued unicast for the same (short_addr, ep=1, cluster).
        remove_in_flight_for_addr(
            &mut self.in_flight,
            &mut self.next_in_flight_timeout_us,
            short_addr,
            |tx| tx.dst_ep == 1 && tx.cluster_id == cmd.cluster_id,
        );
        if !self.unicast_queue.is_empty() {
            self.unicast_queue.retain(|tx| {
                !(tx.dst_addr == short_addr && tx.dst_ep == 1 && tx.cluster_id == cmd.cluster_id)
            });
        }
        if self.coalesce_window_start_us.is_none() {
            self.coalesce_window_start_us = Some(now_us);
        }
        if let Some(existing) = self
            .pending_zcl
            .iter_mut()
            .find(|(addr, _, c)| *addr == short_addr && c.cluster_id == cmd.cluster_id)
        {
            existing.1 = src_ep;
            existing.2 = cmd;
            self.stats.deduped_commands += 1;
        } else {
            self.pending_zcl.push((short_addr, src_ep, cmd));
        }
        true
    }

    /// Enqueue an APS unicast frame with deduplication on `(dst_addr, dst_ep, cluster_id)`.
    ///
    /// ZDO requests (`profile_id == PROFILE_ZDO || dst_ep == 0`) are exempt from supersede/dedup
    /// so pipelined ZDO transactions (e.g. `Simple_Desc_req(ep=1)` + `Simple_Desc_req(ep=2)` or
    /// multiple `Bind_req`s to the same device) are never dropped.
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
        let is_zdo = profile_id == PROFILE_ZDO || dst_ep == 0;
        if !is_zdo {
            // Supersede any un-ACKed in-flight transaction to the same endpoint & cluster so stale
            // retries cannot rubber-band sliders or reverse newer commands.
            remove_in_flight_for_addr(
                &mut self.in_flight,
                &mut self.next_in_flight_timeout_us,
                dst_addr,
                |tx| tx.dst_ep == dst_ep && tx.cluster_id == cluster_id,
            );
            if cluster_id == CLUSTER_ON_OFF
                && dst_ep == 1
                && !self.pending_verifications.is_empty()
            {
                let before = self.pending_verifications.len();
                self.pending_verifications
                    .retain(|v| v.dst_addr != dst_addr);
                if self.pending_verifications.len() != before {
                    self.refresh_verification_wakeup();
                }
            }

            // Deduplicate against queued (untransmitted) unicast to the same endpoint & cluster.
            if let Some(existing) = self.unicast_queue.iter_mut().find(|u| {
                u.dst_addr == dst_addr && u.dst_ep == dst_ep && u.cluster_id == cluster_id
            }) {
                existing.payload = payload;
                self.stats.deduped_commands += 1;
                return true;
            }
        }

        if self.unicast_queue.len() >= self.config.max_unicast_queue {
            return false;
        }
        let aps_counter = self.alloc_aps_counter();
        self.unicast_queue.push_back(UnicastTx {
            dst_addr,
            dst_ep,
            src_ep,
            cluster_id,
            profile_id,
            aps_counter,
            payload,
            retries: 0,
            last_tx_us: 0,
        });
        true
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
                if tx.payload.get(1).is_some_and(|&opts| ((opts >> 3) & 0x03) != 0) =>
            {
                Some(NWK_CMD_ROUTE_REQUEST)
            }
            _ => None,
        }
    }

    /// Enqueue a NWK broadcast frame subject to the token-bucket rate limiter.
    ///
    /// Duplicate queued `Link Status` (`0x08`) and `MTORR` (`0x01` with `many_to_one != 0`)
    /// commands replace the stale queued entry in-place (preserving queue position) and return
    /// `true` even when the queue is at `max_broadcast_queue`.
    pub fn enqueue_broadcast(&mut self, tx: BroadcastTx) -> bool {
        if let Some(kind) = Self::coalesceable_nwk_bcast_kind(&tx) {
            if let Some(existing) = self
                .broadcast_queue
                .iter_mut()
                .find(|q| Self::coalesceable_nwk_bcast_kind(&q.tx) == Some(kind))
            {
                existing.tx = tx;
                return true;
            }
        }
        if self.broadcast_queue.len() >= self.config.max_broadcast_queue {
            self.stats.broadcasts_throttled += 1;
            return false;
        }
        self.broadcast_queue.push_back(QueuedBroadcast {
            tx,
            throttled_counted: false,
        });
        true
    }

    /// Notify the shaper that an APS ACK arrived from `src_addr` for `aps_counter`.
    pub fn on_aps_ack(&mut self, src_addr: u16, aps_counter: u8) -> bool {
        if self.in_flight.remove(&(src_addr, aps_counter)).is_some() {
            if !self.pending_verifications.is_empty() {
                let expiry = self
                    .last_tick_us
                    .saturating_add(DEFAULT_VERIFICATION_TIMEOUT_US);
                for v in &mut self.pending_verifications {
                    if v.dst_addr == src_addr && v.probe_aps_counter == Some(aps_counter) {
                        v.probe_aps_counter = None;
                        v.probe_sent_at_us = self.last_tick_us;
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

    /// Borrow an in-flight unicast transaction by `(dst_addr, aps_counter)` without cloning.
    #[inline]
    pub(crate) fn get_in_flight(&self, dst_addr: u16, aps_counter: u8) -> Option<&UnicastTx> {
        self.in_flight.get(&(dst_addr, aps_counter))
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
                    next_expiry = next_expiry
                        .min(v.probe_sent_at_us.saturating_add(DEFAULT_VERIFICATION_TIMEOUT_US));
                }
                true
            });
            self.next_verification_expiry_us = next_expiry;
        }

        // 1. Flush multi-bulb coalescing window if elapsed (before retry timeout checks so
        //    any superseded CLUSTER_ON_OFF in-flight unicast is cancelled before retrying).
        if let Some(start) = self.coalesce_window_start_us {
            if now_us.saturating_sub(start) >= self.config.coalesce_window_us {
                self.flush_coalescer(now_us, out);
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
                            next_timeout =
                                next_timeout.min(tx.last_tx_us.saturating_add(ack_timeout_us));
                        }
                        true
                    } else {
                        stats.aps_tx_failures += 1;
                        out.on_route_failover(tx.dst_addr);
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

        // 3. Drain NWK broadcast queue respecting token bucket and minimum inter-broadcast
        //    spacing (max 1 broadcast per tick, >= 500 ms = nwkPassiveAckTimeout).
        if !self.broadcast_queue.is_empty() {
            let can_send_broadcast = match self.last_broadcast_tx_us {
                None => true,
                Some(last) => now_us.saturating_sub(last) >= MIN_BROADCAST_SPACING_US,
            };
            if can_send_broadcast {
                if self.broadcast_bucket.try_acquire(now_us) {
                    if let Some(item) = self.broadcast_queue.pop_front() {
                        self.last_broadcast_tx_us = Some(now_us);
                        self.stats.broadcasts_sent += 1;
                        out.push_broadcast(item.tx);
                    }
                } else {
                    for item in &mut self.broadcast_queue {
                        if !item.throttled_counted {
                            item.throttled_counted = true;
                            self.stats.broadcasts_throttled += 1;
                        }
                    }
                }
            }
        }

        // 4. Drain paced unicast queue (or emit a due post-Groupcast verification probe).
        let has_due_verification =
            self.unsent_verifications > 0 && now_us >= self.next_verification_due_us;
        if can_send_unicast && (!self.unicast_queue.is_empty() || has_due_verification) {
            if let Some(mut tx) = self.unicast_queue.pop_front() {
                    if tx.cluster_id == CLUSTER_ON_OFF
                        && tx.dst_ep == 1
                        && tx.payload.len() == 3
                        && (tx.payload[0] & 0x03) == 0x01
                        && (tx.payload[2] == 0x00 || tx.payload[2] == 0x01)
                    {
                        let target_on = tx.payload[2] == 0x01;
                        if matches!(
                            self.known_light_states.get(&tx.dst_addr),
                            Some(&(st, _)) if st != target_on
                        ) {
                            self.known_light_states.remove(&tx.dst_addr);
                        }
                    }
                    tx.last_tx_us = now_us;
                    self.last_unicast_tx_us = Some(now_us);
                    self.stats.unicasts_sent += 1;
                    self.next_in_flight_timeout_us = self
                        .next_in_flight_timeout_us
                        .min(now_us.saturating_add(self.config.aps_ack_timeout_us));
                    out.insert_and_push_unicast(&mut self.in_flight, tx);
                } else if has_due_verification {
                    let mut best_idx: Option<usize> = None;
                    for (i, v) in self.pending_verifications.iter().enumerate() {
                        if !v.probe_sent && now_us >= v.due_at_us {
                            match best_idx {
                                None => best_idx = Some(i),
                                Some(bi)
                                    if v.due_at_us < self.pending_verifications[bi].due_at_us =>
                                {
                                    best_idx = Some(i);
                                }
                                _ => {}
                            }
                        }
                    }
                    if let Some(idx) = best_idx {
                        let dst_addr = self.pending_verifications[idx].dst_addr;
                        let tsn = self.alloc_zcl_tsn();
                        let aps_counter = self.alloc_aps_counter();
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
        for (idx, &dst_addr) in members.iter().enumerate() {
            let due_at_us = base_due.saturating_add((idx as u64).saturating_mul(stagger));
            if let Some(existing) = self
                .pending_verifications
                .iter_mut()
                .find(|v| v.dst_addr == dst_addr)
            {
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
        if need_refresh {
            self.refresh_verification_wakeup();
        }
    }

    fn flush_coalescer<S: ScheduledSink>(&mut self, now_us: u64, out: &mut S) {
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
                self.coalesce_polarity(false, now_us, &mut targets_off, &targets_on, true, out);
                self.coalesce_polarity(true, now_us, &mut targets_on, &off_orig, true, out);
            } else if !targets_off.is_empty() {
                self.coalesce_polarity(false, now_us, &mut targets_off, &[], false, out);
            } else if !targets_on.is_empty() {
                self.coalesce_polarity(true, now_us, &mut targets_on, &[], false, out);
            }

            targets_off.clear();
            targets_on.clear();
            self.targets_off_scratch = targets_off;
            self.targets_on_scratch = targets_on;
        }

        if !self.pending_zcl.is_empty() {
            self.flush_pending_zcl(out);
        }
    }

    fn flush_pending_zcl<S: ScheduledSink>(&mut self, out: &mut S) {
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
                        self.stats.coalesced_groupcasts += 1;
                        self.stats.coalesced_commands_saved += (matched.saturating_sub(1)) as u64;
                        out.push_groupcast_zcl(gid, src_ep, cmd);
                        if let Some(members) = self.groups.get(&gid) {
                            if !self.in_flight.is_empty() {
                                for &addr in members {
                                    remove_in_flight_for_addr(
                                        &mut self.in_flight,
                                        &mut self.next_in_flight_timeout_us,
                                        addr,
                                        |tx| tx.dst_ep == 1 && tx.cluster_id == cmd.cluster_id,
                                    );
                                }
                            }
                            if !self.unicast_queue.is_empty() {
                                self.unicast_queue.retain(|tx| {
                                    !(tx.dst_ep == 1
                                        && tx.cluster_id == cmd.cluster_id
                                        && members.binary_search(&tx.dst_addr).is_ok())
                                });
                            }
                        }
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
                    let _ =
                        self.enqueue_unicast(addr, 1, src_ep, cmd.cluster_id, PROFILE_HA, zcl);
                }
            }
        }
        bucket_targets.clear();
        self.targets_off_scratch = bucket_targets;
        pending.clear();
        self.pending_zcl = pending;
    }

    fn coalesce_polarity<S: ScheduledSink>(
        &mut self,
        target_on: bool,
        now_us: u64,
        targets: &mut Vec<u16>,
        opposite_targets: &[u16],
        mut targets_sorted: bool,
        out: &mut S,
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
                    group_safe_two_pointer(
                        members,
                        targets,
                        opposite_targets,
                        &self.known_light_states,
                        &self.unicast_queue,
                        &self.in_flight,
                        &self.pending_verifications,
                        target_on,
                        now_us,
                        self.config.state_ttl_us,
                    )
                };
                if safe {
                    best_group = Some((matched, gid));
                }
            }

            match best_group {
                Some((matched, gid)) => {
                    self.stats.coalesced_groupcasts += 1;
                    self.stats.coalesced_commands_saved += (matched.saturating_sub(1)) as u64;
                    out.push_groupcast(gid, target_on);
                    self.schedule_group_verifications(gid, target_on, now_us);
                    if let Some(members) = self.groups.get(&gid) {
                        for &addr in members {
                            if matches!(self.known_light_states.get(&addr), Some(&(st, _)) if st != target_on)
                            {
                                self.known_light_states.remove(&addr);
                            }
                        }
                        if !self.in_flight.is_empty() {
                            for &addr in members {
                                remove_in_flight_for_addr(
                                    &mut self.in_flight,
                                    &mut self.next_in_flight_timeout_us,
                                    addr,
                                    |tx| tx.cluster_id == CLUSTER_ON_OFF && tx.dst_ep == 1,
                                );
                            }
                        }
                        if !self.unicast_queue.is_empty() {
                            self.unicast_queue.retain(|tx| {
                                !(tx.cluster_id == CLUSTER_ON_OFF
                                    && tx.dst_ep == 1
                                    && members.binary_search(&tx.dst_addr).is_ok())
                            });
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

    /// Allocate the next monotonic ZCL transaction sequence number.
    pub fn alloc_zcl_tsn(&mut self) -> u8 {
        let t = self.next_zcl_tsn;
        self.next_zcl_tsn = self.next_zcl_tsn.wrapping_add(1);
        t
    }
}
