//! Zigbee PRO Network Layer Routing (`05-3474-23` §3.6.3, `specs/INDEX.md` #1):
//! - `Route Request` / `Route Reply`, `Route Record`, source routing & fallback routes.
//! - `Network Status` failover, `Link Status` periodic TX/RX, and `MTORR`.

use ieee802154_core::frame::Addr;

use crate::host::{HostError, ZigbeeHost, COORDINATOR_SHORT_ADDR, MAC_ASSOC_STATUS_SUCCESS};
use crate::nwk::{
    build_link_status_cmd, build_mtorr_cmd, build_rejoin_response_cmd, build_route_reply_cmd,
    find_link_status_entry_for_addr, parse_network_status_cmd, parse_route_record_cmd_into,
    parse_route_reply_cmd, parse_route_request_cmd, DeviceType, LinkStatusEntry, NeighborEntry,
    NwkHeader, RejoinResponseCmd, RouteReplyCmd, SourceRouteCache, LINK_STATUS_MAX_ENTRIES,
    LINK_STATUS_MAX_MISSED, LINK_STATUS_PERIOD_US, MAX_SOURCE_ROUTE_HOPS, NWK_BROADCAST_ROUTERS,
    NWK_STATUS_ADDRESS_CONFLICT, NWK_STATUS_LEGACY_LINK_FAILURE, NWK_STATUS_LINK_FAILURE,
    NWK_STATUS_MANY_TO_ONE_ROUTE_FAILURE, NWK_STATUS_NO_ROUTE_AVAILABLE,
    NWK_STATUS_SOURCE_ROUTE_FAILURE,
};
use crate::storm_shaper::BroadcastTx;

/// Source route stale expiration age (`30 min` = `1_800_000_000` us).
pub(in crate::host) const SOURCE_ROUTE_MAX_AGE_US: u64 = 1_800_000_000;

/// Bounded 16-entry NWK Route Discovery Table capacity & 10 s TTL (Zigbee PRO §3.6.3.5).
pub(in crate::host) const ROUTE_DISCOVERY_CAP: usize = 16;
pub(in crate::host) const ROUTE_DISCOVERY_TTL_US: u64 = 10_000_000;

/// when no cached source route remains for a destination (30 seconds).
pub(in crate::host) const ROUTE_FAILOVER_MTORR_COOLDOWN_US: u64 = 30_000_000;

#[derive(Clone, Copy, Debug, Default)]
struct RouteDiscoveryEntry {
    src_addr: u16,
    route_req_id: u8,
    best_path_cost: u16,
    occupied: bool,
    updated_at_us: u64,
}

#[derive(Clone, Debug)]
pub(in crate::host) struct RouteDiscoveryTable {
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
    pub(in crate::host) fn should_reply(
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
pub(in crate::host) const fn lqi_to_link_cost(lqi: u8) -> u8 {
    match lqi {
        193..=255 => 1,
        129..=192 => 2,
        97..=128 => 3,
        65..=96 => 4,
        33..=64 => 5,
        17..=32 => 6,
        0..=16 => 7,
    }
}

impl ZigbeeHost {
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

    pub(in crate::host) fn compute_next_link_status_due(&self, now_us: u64) -> u64 {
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
        for nb in self.neighbors.iter() {
            if nb.device_type == DeviceType::Router
                && nb.age > LINK_STATUS_MAX_MISSED
                && nb.outgoing_cost == 0
            {
                if let Some(costs) = self.neighbor_link_costs.get_mut(&nb.short_addr) {
                    costs.0 = 0;
                    costs.1 = 0;
                }
            }
        }
        // Age out direct end-device children whose last_seen_us exceeded their negotiated
        // End Device Timeout (Zigbee PRO §3.6.11).
        self.tick_child_aging(now_us);
        self.enqueue_link_status()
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

    /// Configure or disable periodic concentrator Many-to-One Route Request (`MTORR`) broadcasts
    /// in [`Self::tick`] (`05-3474-23` §3.6.4.5.1 / `nwkConcentratorDiscoveryTime`).
    pub fn set_periodic_mtorr_us(&mut self, period_us: Option<u64>) {
        self.config.mtorr_period_us = period_us;
        if period_us.is_none_or(|p| p == 0) {
            self.next_mtorr_due_us = None;
        }
    }

    /// Schedule the next periodic `MTORR` deadline explicitly (e.g., to defer periodic
    /// `MTORR` until after a one-shot post-boot `MTORR` has fired).
    pub fn set_next_mtorr_due_us(&mut self, due_us: u64) {
        self.next_mtorr_due_us = Some(due_us);
    }

    /// Advance the periodic concentrator `MTORR` timer (`05-3474-23` §3.6.4.5.1):
    /// enqueues an `MTORR` broadcast when `mtorr_period_us` is configured (`Some(p)` with `p > 0`)
    /// and due. Returns `true` if an `MTORR` was enqueued.
    pub fn tick_mtorr(&mut self, now_us: u64) -> bool {
        let Some(period_us) = self.config.mtorr_period_us.filter(|&p| p > 0) else {
            return false;
        };
        if let Some(due_us) = self.next_mtorr_due_us {
            if now_us < due_us {
                return false;
            }
        }
        if self.enqueue_mtorr(true) {
            self.next_mtorr_due_us = Some(now_us.saturating_add(period_us));
            true
        } else {
            false
        }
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
    pub(in crate::host) fn maybe_enqueue_failover_mtorr(&mut self, now_us: u64) {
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

    pub(in crate::host) fn fill_fallback_source_route_from_parent(
        &self,
        parent_short: u16,
        child_short: u16,
        out: &mut [u16; MAX_SOURCE_ROUTE_HOPS],
    ) -> usize {
        if parent_short == COORDINATOR_SHORT_ADDR
            || parent_short >= 0xFFF8
            || child_short == COORDINATOR_SHORT_ADDR
            || child_short >= 0xFFF8
            || parent_short == child_short
        {
            return 0;
        }
        if let Some(parent_relays) = self.source_routes.get_relays(parent_short) {
            let total = 1 + parent_relays.len();
            if total <= MAX_SOURCE_ROUTE_HOPS && !parent_relays.contains(&child_short) {
                out[0] = parent_short;
                out[1..total].copy_from_slice(parent_relays);
                return total;
            }
            if self.neighbors.get(parent_short).is_some() {
                out[0] = parent_short;
                return 1;
            }
            return 0;
        }
        out[0] = parent_short;
        1
    }

    /// Seed a fallback source route for `child_short` behind `parent_short` by prepending
    /// `parent_short` to `parent_short`'s cached source route (or `[parent_short]` if
    /// `parent_short` is a known 1-hop neighbor router).
    // EDGE-CASE: Fallback source-route seeding from mac.src_short on routed incoming frames and
    // on Update-Device (prepending parent16) so the coordinator can reach a newly joined/roamed
    // child before the parent sends an explicit NWK Route Record.
    pub(in crate::host) fn seed_fallback_source_route_from_parent(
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
            if self.neighbors.get(parent_short).is_some() {
                self.source_routes
                    .insert_slice(child_short, &[parent_short], now_us);
            }
            return;
        }
        self.source_routes
            .insert_slice(child_short, &[parent_short], now_us);
    }

    /// Handle incoming NWK `Route Record` (`0x05`) per `05-3474-23` §3.4.5.
    pub(in crate::host) fn handle_nwk_route_record_rx(
        &mut self,
        src_addr: u16,
        mac_src: Addr,
        auth_src_ieee: u64,
        nwk_src_ieee: Option<u64>,
        nwk_payload: &[u8],
        now_us: u64,
    ) -> Result<(), HostError> {
        let Addr::Short(mac_hop) = mac_src else {
            return Ok(());
        };
        if self.short_to_ieee.get(&mac_hop) != Some(&auth_src_ieee) {
            return Ok(());
        }
        if nwk_src_ieee.is_some_and(|e| self.short_to_ieee.get(&src_addr).is_some_and(|&b| b != e))
        {
            return Ok(());
        }
        let mut relays = [0u16; MAX_SOURCE_ROUTE_HOPS];
        let count = parse_route_record_cmd_into(nwk_payload, &mut relays)?;
        let last_hop_matches = if count == 0 {
            src_addr == mac_hop
        } else {
            relays[count - 1] == mac_hop
        };
        if !last_hop_matches {
            return Ok(());
        }
        let permit_open = self.is_permit_join_open(now_us);
        if !permit_open
            && (!self.short_to_ieee.contains_key(&src_addr)
                || !relays[..count]
                    .iter()
                    .all(|r| self.short_to_ieee.contains_key(r)))
        {
            return Ok(());
        }
        if src_addr != COORDINATOR_SHORT_ADDR
            && src_addr < 0xFFF8
            && relays[..count]
                .iter()
                .all(|&r| r != COORDINATOR_SHORT_ADDR && r < 0xFFF8 && r != src_addr)
            && (0..count).all(|i| !relays[i + 1..count].contains(&relays[i]))
        {
            self.source_routes
                .insert_slice(src_addr, &relays[..count], now_us);
            for i in 0..count {
                self.source_routes
                    .insert_slice(relays[i], &relays[i + 1..count], now_us);
            }
        }

        Ok(())
    }

    /// Handle incoming NWK `Route Request` (`0x01`) per `05-3474-23` §3.6.4.5.1.2 (R22 §3.6.3.5).
    ///
    /// Replies with `Route Reply` (`0x02`) when a unicast `Route Request` targets either the
    /// coordinator (`0x0000`) or one of its direct end-device children (`end_device_children`).
    pub(in crate::host) fn handle_nwk_route_request_rx(
        &mut self,
        nwk_header: &NwkHeader,
        mac_src: Addr,
        nwk_payload: &[u8],
        incoming_cost: u8,
        now_us: u64,
    ) -> Result<(), HostError> {
        let src_addr = nwk_header.src_addr;
        if src_addr >= 0xFFF8 {
            return Ok(());
        }
        let req = parse_route_request_cmd(nwk_payload)?;
        let is_many_to_one = (req.options & 0x18) != 0;
        if is_many_to_one {
            return Ok(());
        }
        if !self.current_rx_mac_src_ok {
            return Ok(());
        }
        let Addr::Short(nb_short) = mac_src else {
            return Ok(());
        };
        let outgoing_cost = if let Some(&(c, _)) = self.neighbor_link_costs.get(&nb_short) {
            c
        } else if let Some(nb) = self.neighbors.get(nb_short) {
            nb.outgoing_cost
        } else {
            return Ok(());
        };
        if outgoing_cost == 0 {
            return Ok(());
        }
        let link_cost = incoming_cost.max(outgoing_cost).max(1);
        let responder = if req.dst_addr == COORDINATOR_SHORT_ADDR {
            Some((COORDINATOR_SHORT_ADDR, self.config.ext_addr))
        } else if req.dst_addr < 0xFFF8 {
            self.short_to_ieee
                .get(&req.dst_addr)
                .copied()
                .filter(|ieee| self.end_device_children.contains(ieee))
                .map(|ieee| (req.dst_addr, ieee))
        } else {
            None
        };
        if let Some((responder_addr, responder_ieee_val)) = responder {
            let mac_dst = match mac_src {
                Addr::Short(s) => s,
                _ => src_addr,
            };
            if mac_dst == COORDINATOR_SHORT_ADDR || mac_dst >= 0xFFF8 {
                return Ok(());
            }
            const ROUTE_REPLY_WINDOW_US: u64 = 1_000_000;
            const ROUTE_REPLY_MAX_PER_SEC: u8 = 16;
            if !self.is_sleepy_reply_target(mac_dst, now_us)
                && self.immediate_tx.len() >= crate::host::MAX_IMMEDIATE_TX.saturating_sub(8)
            {
                return Ok(());
            }
            if now_us.saturating_sub(self.route_reply_window_start_us) >= ROUTE_REPLY_WINDOW_US {
                self.route_reply_window_start_us = now_us;
                self.route_reply_window_count = 0;
            }
            if self.route_reply_window_count >= ROUTE_REPLY_MAX_PER_SEC {
                return Ok(());
            }
            let total_cost = u16::from(req.path_cost) + u16::from(link_cost);
            if self
                .route_discovery
                .should_reply(src_addr, req.route_req_id, total_cost, now_us)
            {
                let originator_ieee = nwk_header
                    .src_ieee
                    .or_else(|| self.short_to_ieee.get(&src_addr).copied());
                let reply = RouteReplyCmd {
                    options: 0,
                    route_req_id: req.route_req_id,
                    originator_addr: src_addr,
                    responder_addr,
                    path_cost: link_cost,
                    originator_ieee,
                    responder_ieee: Some(responder_ieee_val),
                };
                let reply_bytes = build_route_reply_cmd(&reply);
                let dst_ieee = self
                    .short_to_ieee
                    .get(&mac_dst)
                    .copied()
                    .or_else(|| (mac_dst == src_addr).then_some(originator_ieee).flatten());
                if let Ok(frame) = self.build_encrypted_nwk_command_spinel_with_options(
                    mac_dst,
                    mac_dst,
                    dst_ieee,
                    Some(self.config.ext_addr),
                    30,
                    &reply_bytes,
                ) {
                    self.route_reply_window_count =
                        self.route_reply_window_count.saturating_add(1);
                    self.enqueue_reply_spinel(mac_dst, frame, now_us);
                }
            }
        }

        Ok(())
    }

    /// Handle incoming NWK `Route Reply` (`0x02`) per `05-3474-23` §3.4.2 & §3.6.4.5.2.
    pub(in crate::host) fn handle_nwk_route_reply_rx(
        &mut self,
        nwk_header: &NwkHeader,
        mac_src: Addr,
        auth_src_ieee: u64,
        nwk_payload: &[u8],
        now_us: u64,
    ) -> Result<(), HostError> {
        let reply = parse_route_reply_cmd(nwk_payload)?;
        let Addr::Short(mac_hop) = mac_src else {
            return Ok(());
        };
        if self.short_to_ieee.get(&mac_hop) != Some(&auth_src_ieee) {
            return Ok(());
        }
        let permit_open = self.is_permit_join_open(now_us);
        if reply.originator_addr == COORDINATOR_SHORT_ADDR
            && reply.responder_addr != COORDINATOR_SHORT_ADDR
            && reply.responder_addr < 0xFFF8
        {
            if !permit_open && !self.short_to_ieee.contains_key(&reply.responder_addr) {
                return Ok(());
            }
            if let Some(sr) = nwk_header.source_route.as_ref() {
                let mut relays = [0u16; MAX_SOURCE_ROUTE_HOPS];
                let mut count = 0usize;
                for &hop in sr.relays.iter().rev() {
                    if count >= MAX_SOURCE_ROUTE_HOPS {
                        return Ok(());
                    }
                    if hop == COORDINATOR_SHORT_ADDR
                        || hop >= 0xFFF8
                        || hop == reply.responder_addr
                        || relays[..count].contains(&hop)
                        || (!permit_open && !self.short_to_ieee.contains_key(&hop))
                    {
                        return Ok(());
                    }
                    relays[count] = hop;
                    count += 1;
                }
                if mac_hop != COORDINATOR_SHORT_ADDR
                    && mac_hop < 0xFFF8
                    && mac_hop != reply.responder_addr
                    && !relays[..count].contains(&mac_hop)
                {
                    if count >= MAX_SOURCE_ROUTE_HOPS {
                        return Ok(());
                    }
                    relays[count] = mac_hop;
                    count += 1;
                }
                if count > 0 {
                    self.source_routes
                        .insert_slice(reply.responder_addr, &relays[..count], now_us);
                }
            } else if self
                .source_routes
                .get_relays(reply.responder_addr)
                .is_none()
            {
                if mac_hop != COORDINATOR_SHORT_ADDR
                    && mac_hop < 0xFFF8
                    && mac_hop != reply.responder_addr
                {
                    self.source_routes
                        .insert_slice(reply.responder_addr, &[mac_hop], now_us);
                }
            }
        }
        Ok(())
    }

    /// Handle incoming NWK `Network Status` (`0x03`) per `05-3474-23` §3.4.3, §3.6.1.10.5 & §3.6.4.8.1.
    pub(in crate::host) fn handle_nwk_network_status_rx(
        &mut self,
        nwk_payload: &[u8],
        now_us: u64,
    ) -> Result<(), HostError> {
        let status = parse_network_status_cmd(nwk_payload)?;
        match status.status_code {
            NWK_STATUS_NO_ROUTE_AVAILABLE
            | NWK_STATUS_LEGACY_LINK_FAILURE
            | NWK_STATUS_LINK_FAILURE
            | NWK_STATUS_SOURCE_ROUTE_FAILURE
            | NWK_STATUS_MANY_TO_ONE_ROUTE_FAILURE => {
                if let Some(target_addr) = status.target_addr {
                    let has_backup = self.source_routes.failover(target_addr);
                    if status.status_code == NWK_STATUS_MANY_TO_ONE_ROUTE_FAILURE || !has_backup {
                        self.maybe_enqueue_failover_mtorr(now_us);
                    }
                }
            }
            NWK_STATUS_ADDRESS_CONFLICT => {
                if let Some(target_addr) = status.target_addr {
                    if target_addr != COORDINATOR_SHORT_ADDR && target_addr < 0xFFF8 {
                        // Invalidate stale source routes for the conflicting address and any
                        // routes relaying through it.
                        self.source_routes.invalidate_addr(target_addr);
                        // Per 05-3474-23 §3.6.1.10.5 (PDF p. 363), if the conflicting address
                        // belongs to a direct End-Device child, pick a new non-conflicting short
                        // address and send a NWK-encrypted unsolicited Rejoin Response (0x07).
                        let child_ieee = self
                            .short_to_ieee
                            .get(&target_addr)
                            .copied()
                            .filter(|ieee| self.end_device_children.contains(ieee));
                        if let Some(child_ieee) = child_ieee {
                            const ADDR_CONFLICT_COOLDOWN_US: u64 = 30_000_000;
                            const MAX_ADDR_CONFLICT_TRACKED: usize = 32;
                            let has_active_poll_alias =
                                self.rejoin_poll_aliases.values().any(|&e| e == child_ieee);
                            let in_cooldown = self
                                .addr_conflict_last_us
                                .get(&child_ieee)
                                .is_some_and(|&prev| {
                                    now_us.saturating_sub(prev) < ADDR_CONFLICT_COOLDOWN_US
                                });
                            if has_active_poll_alias || in_cooldown {
                                return Ok(());
                            }
                            if let Some(new_short) = self.alloc_router_short_addr() {
                                if self.addr_conflict_last_us.len() >= MAX_ADDR_CONFLICT_TRACKED {
                                    self.addr_conflict_last_us.retain(|_, &mut ts| {
                                        now_us.saturating_sub(ts) < ADDR_CONFLICT_COOLDOWN_US
                                    });
                                    if self.addr_conflict_last_us.len() >= MAX_ADDR_CONFLICT_TRACKED
                                    {
                                        if let Some(oldest) = self
                                            .addr_conflict_last_us
                                            .iter()
                                            .min_by_key(|(_, &ts)| ts)
                                            .map(|(&k, _)| k)
                                        {
                                            self.addr_conflict_last_us.remove(&oldest);
                                        }
                                    }
                                }
                                self.addr_conflict_last_us.insert(child_ieee, now_us);
                                let was_sleepy = self.sleepy_neighbors.contains(&target_addr);
                                let old_timeout =
                                    self.end_device_timeouts.get(&target_addr).copied();
                                let old_nb = self.neighbors.get(target_addr).copied();
                                if self.bind_short_to_ieee(new_short, child_ieee) {
                                    self.neighbors.remove(target_addr);
                                    self.neighbor_link_costs.remove(&target_addr);
                                    self.sleepy_neighbors.remove(&target_addr);
                                    self.end_device_timeouts.remove(&target_addr);
                                    if was_sleepy {
                                        self.sleepy_neighbors.insert(new_short);
                                    }
                                    if let Some(t) = old_timeout {
                                        self.end_device_timeouts.insert(new_short, t);
                                    }
                                    if let Some(mut nb) = old_nb {
                                        nb.short_addr = new_short;
                                        nb.last_seen_us = now_us;
                                        self.upsert_neighbor(nb);
                                    }
                                    let rsp_bytes = build_rejoin_response_cmd(&RejoinResponseCmd {
                                        network_addr: new_short,
                                        status: MAC_ASSOC_STATUS_SUCCESS,
                                    });
                                    if let Ok(frame) = self
                                        .build_encrypted_nwk_rejoin_response_spinel(
                                            target_addr,
                                            target_addr,
                                            child_ieee,
                                            &rsp_bytes,
                                        )
                                    {
                                        // Clear any stale indirect frames queued for `child_ieee`
                                        // under the conflicting short address before enqueueing
                                        // the unsolicited Rejoin Response (0x07).
                                        if self.indirect_tx_queue.remove(&child_ieee).is_some() {
                                            if self.indirect_tx_queue.is_empty() {
                                                self.next_indirect_tx_expiry_us = u64::MAX;
                                            }
                                            let rm_short = self.encode_spinel_remove(
                                                ieee802154_core::spinel::SpinelProp::MacSrcMatchShortEntries,
                                                &target_addr.to_le_bytes(),
                                            );
                                            self.push_immediate_tx(rm_short);
                                            if !was_sleepy {
                                                let rm_ext = self.encode_spinel_remove(
                                                    ieee802154_core::spinel::SpinelProp::MacSrcMatchExtEntries,
                                                    &child_ieee.to_be_bytes(),
                                                );
                                                self.push_immediate_tx(rm_ext);
                                                for alias_rm in self
                                                    .remove_rejoin_poll_aliases_for_ieee(child_ieee)
                                                {
                                                    self.push_immediate_tx(alias_rm);
                                                }
                                            }
                                        }
                                        self.enqueue_reply_spinel(new_short, frame, now_us);
                                        if was_sleepy && self.indirect_tx_len(child_ieee) > 0 {
                                            self.register_rejoin_poll_alias(
                                                target_addr,
                                                child_ieee,
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            _ => {}
        }

        Ok(())
    }

    /// Handle incoming NWK `Link Status` (`0x08`) per `05-3474-23` §3.4.8.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::host) fn handle_nwk_link_status_rx(
        &mut self,
        src_addr: u16,
        mac_src: Addr,
        auth_src_ieee: u64,
        nwk_payload: &[u8],
        rx_lqi: Option<u8>,
        incoming_cost: u8,
        lqi: u8,
        now_us: u64,
    ) -> Result<(), HostError> {
        let coord_entry = find_link_status_entry_for_addr(nwk_payload, COORDINATOR_SHORT_ADDR)?;
        let first_frame = (nwk_payload[1] & (1 << 5)) != 0;
        if mac_src == Addr::Short(src_addr)
            && src_addr != COORDINATOR_SHORT_ADDR
            && src_addr < 0xFFF8
            && self.short_to_ieee.get(&src_addr) == Some(&auth_src_ieee)
            && self.ieee_to_short(auth_src_ieee) == Some(src_addr)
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
                self.neighbor_link_costs
                    .insert(src_addr, (entry.incoming_cost, entry.outgoing_cost));
                if entry.outgoing_cost > 0 {
                    self.mark_sent_ext_nonce_short(src_addr);
                }
            } else if first_frame {
                self.neighbors.set_outgoing_cost(src_addr, 0);
                if let Some(costs) = self.neighbor_link_costs.get_mut(&src_addr) {
                    costs.0 = 0;
                    costs.1 = 0;
                }
            }
        }

        Ok(())
    }
}
