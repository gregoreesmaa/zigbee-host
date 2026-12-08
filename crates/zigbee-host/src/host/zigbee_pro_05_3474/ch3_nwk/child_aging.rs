//! Zigbee PRO End Device Child Aging (`05-3474-23` §3.6.11, `specs/INDEX.md` #1):
//! - `End_Device_Timeout_Req` / `End_Device_Timeout_Rsp` negotiation.
//! - Direct child table tracking, sleepy neighbor flags, and roamed-child cleanup.

use alloc::vec::Vec;

use ieee802154_core::frame::Addr;

use super::routing::lqi_to_link_cost;
use crate::host::{
    HostError, ZigbeeHost, AGED_OUT_LEAVE_COOLDOWN_US, AGED_OUT_LEAVE_MAX_PER_SEC,
    CHILD_AGING_TICK_INTERVAL_US, COORDINATOR_SHORT_ADDR, MAX_AGED_OUT_CHILDREN,
    MAX_DENIED_ASSOC_INDIRECT_DEVICES, MAX_INDIRECT_TX_DEVICES, PENDING_REJOIN_SLEEPY_TTL_US,
};
use crate::nwk::{
    build_end_device_timeout_rsp_cmd, build_leave_cmd, end_device_timeout_secs,
    parse_end_device_timeout_req_cmd, DeviceType, EndDeviceTimeoutRspCmd, LeaveCmd, NeighborEntry,
    NwkAuxSecHeader, NwkHeader, ED_TIMEOUT_PARENT_END_DEVICE_TIMEOUT_REQ_KEEPALIVE,
    ED_TIMEOUT_PARENT_MAC_DATA_POLL_KEEPALIVE, ED_TIMEOUT_STATUS_INCORRECT_VALUE,
    ED_TIMEOUT_STATUS_SUCCESS, ED_TIMEOUT_STATUS_UNSUPPORTED_FEATURE,
};

/// Default Zigbee PRO Table 3-54 End Device Timeout duration when not explicitly negotiated
/// (index `8` = `256` minutes = `15_360` seconds).
pub(in crate::host) const DEFAULT_END_DEVICE_TIMEOUT_SECS: u64 = 15_360;

impl ZigbeeHost {
    pub(in crate::host) fn add_end_device_child(&mut self, device_ieee: u64) -> bool {
        self.clear_aged_out_child(device_ieee);
        let inserted = if !self.end_device_children.contains(&device_ieee) {
            self.end_device_children.push(device_ieee);
            self.invalidate_export_order();
            true
        } else {
            false
        };
        self.current_end_device_children =
            self.end_device_children.len().min(u8::MAX as usize) as u8;
        inserted
    }

    pub(in crate::host) fn record_aged_out_child(&mut self, device_ieee: u64) {
        if self.aged_out_children.contains(&device_ieee) {
            return;
        }
        if self.aged_out_children.len() >= MAX_AGED_OUT_CHILDREN {
            self.aged_out_children.remove(0);
        }
        self.aged_out_children.push(device_ieee);
    }

    pub(in crate::host) fn clear_aged_out_child(&mut self, device_ieee: u64) {
        if let Some(pos) = self
            .aged_out_children
            .iter()
            .position(|&x| x == device_ieee)
        {
            self.aged_out_children.swap_remove(pos);
        }
        self.aged_out_leave_last_us.remove(&device_ieee);
    }

    pub(in crate::host) fn is_aged_out_child(&self, device_ieee: u64) -> bool {
        self.aged_out_children.contains(&device_ieee)
    }

    pub(in crate::host) fn can_send_orphan_leave(&mut self, device_ieee: u64, now_us: u64) -> bool {
        // S11-1 / AA11-4: Per-IEEE 30 s cooldown prevents NVS flash-wear and Leave TX amplification.
        if self
            .aged_out_leave_last_us
            .get(&device_ieee)
            .is_some_and(|&ts| now_us.saturating_sub(ts) < AGED_OUT_LEAVE_COOLDOWN_US)
        {
            return false;
        }
        // S11-1 / AA11-4: Global 2/s rate limit.
        if now_us.saturating_sub(self.aged_out_leave_window_start_us) >= 1_000_000 {
            self.aged_out_leave_window_start_us = now_us;
            self.aged_out_leave_window_count = 0;
        }
        self.aged_out_leave_window_count < AGED_OUT_LEAVE_MAX_PER_SEC
    }

    pub(in crate::host) fn record_orphan_leave_sent(&mut self, device_ieee: u64, now_us: u64) {
        if !self.aged_out_leave_last_us.contains_key(&device_ieee)
            && self.aged_out_leave_last_us.len() >= MAX_AGED_OUT_CHILDREN
        {
            self.aged_out_leave_last_us
                .retain(|_, &mut ts| now_us.saturating_sub(ts) < AGED_OUT_LEAVE_COOLDOWN_US);
            if self.aged_out_leave_last_us.len() >= MAX_AGED_OUT_CHILDREN {
                if let Some(oldest) = self
                    .aged_out_leave_last_us
                    .iter()
                    .min_by_key(|(_, &ts)| ts)
                    .map(|(&k, _)| k)
                {
                    self.aged_out_leave_last_us.remove(&oldest);
                }
            }
        }
        self.aged_out_leave_last_us.insert(device_ieee, now_us);
        self.aged_out_leave_window_count = self.aged_out_leave_window_count.saturating_add(1);
    }

    /// Enqueue an encrypted NWK `Leave(request=1, rejoin=1, remove_children=0, dst_ieee=None)`
    /// into `indirect_tx_queue` when an aged-out direct SED polls via MAC `Data Request`
    /// (`05-3474-23` R23.1 §3.6.10.4 & §3.6.10.4.1, p. 402; R21/R22 §3.6.11.2).
    pub(in crate::host) fn enqueue_aged_out_poll_leave(
        &mut self,
        device_ieee: u64,
        short_addr: u16,
        now_us: u64,
    ) {
        if short_addr == COORDINATOR_SHORT_ADDR || short_addr >= 0xFFF8 {
            return;
        }
        if !self.can_send_orphan_leave(device_ieee, now_us) {
            return;
        }
        // S11-1: Cap concurrent aged-out-leave indirect entries so they cannot exhaust
        // `MAX_INDIRECT_TX_DEVICES` (shares `is_denied = true` bounded evictable cap).
        let denied_count = self
            .indirect_tx_queue
            .values()
            .filter(|q| q.iter().any(|e| e.is_denied))
            .count();
        if self.indirect_tx_queue.contains_key(&device_ieee)
            || self.indirect_tx_queue.len() >= MAX_INDIRECT_TX_DEVICES
            || denied_count >= MAX_DENIED_ASSOC_INDIRECT_DEVICES
        {
            return;
        }
        let leave_bytes = build_leave_cmd(&LeaveCmd {
            remove_children: false,
            request: true,
            rejoin: true,
        });
        if let Ok(frame) = self.build_encrypted_nwk_command_spinel_with_options(
            short_addr,
            short_addr,
            None,
            Some(self.config.ext_addr),
            1,
            &leave_bytes,
        ) {
            self.record_orphan_leave_sent(device_ieee, now_us);
            self.enqueue_indirect_spinel_for_ieee_with_denied(device_ieee, frame, now_us, true);
        }
    }

    /// Consume `pending_rejoin_sleepy` on a direct-hop NWK-secured `Device_annce` so ZHA 1.2
    /// SEDs that perform unsecured TC Rejoin without sending `End_Device_Timeout_Req` (`0x0B`)
    /// still restore `end_device_children` + `sleepy_neighbors`.
    pub(in crate::host) fn restore_pending_rejoin_sleepy_on_device_annce(
        &mut self,
        device_ieee: u64,
        now_us: u64,
    ) -> bool {
        let Some(hint_us) = self.pending_rejoin_sleepy.remove(&device_ieee) else {
            return false;
        };
        if now_us.saturating_sub(hint_us) > PENDING_REJOIN_SLEEPY_TTL_US {
            return false;
        }
        if self.config.max_end_device_children == 0
            || self.end_device_children.len() >= usize::from(self.config.max_end_device_children)
        {
            return false;
        }
        self.add_end_device_child(device_ieee)
    }

    pub(in crate::host) fn remove_end_device_child(&mut self, device_ieee: u64) -> bool {
        self.child_keepalive_received.remove(&device_ieee);
        if let Some(pos) = self
            .end_device_children
            .iter()
            .position(|&x| x == device_ieee)
        {
            self.end_device_children.swap_remove(pos);
            self.current_end_device_children =
                self.end_device_children.len().min(u8::MAX as usize) as u8;
            self.invalidate_export_order();
            true
        } else {
            false
        }
    }

    pub(in crate::host) fn rebase_restored_children(&mut self, now_us: u64) {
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

    /// Return `true` iff `dst_short` should receive replies via `indirect_tx_queue`: either an
    /// established sleepy direct neighbor, or a non-router target with an active (non-expired)
    /// `pending_rejoin_sleepy` hint awaiting `Verify-Key` / `End_Device_Timeout_Req` (S12-1).
    pub fn is_sleepy_reply_target(&self, dst_short: u16, now_us: u64) -> bool {
        if self.is_sleepy_direct_neighbor(dst_short) {
            return true;
        }
        if self
            .neighbors
            .get(dst_short)
            .is_some_and(|n| n.device_type == DeviceType::Router)
        {
            return false;
        }
        self.short_to_ieee.get(&dst_short).is_some_and(|ieee| {
            self.pending_rejoin_sleepy
                .get(ieee)
                .is_some_and(|&ts| now_us.saturating_sub(ts) <= PENDING_REJOIN_SLEEPY_TTL_US)
        })
    }

    /// Age out direct end-device children whose `last_seen_us` exceeded their negotiated
    /// End Device Timeout (`05-3474-23` §3.6.11).
    pub(in crate::host) fn tick_child_aging(&mut self, now_us: u64) {
        self.rebase_restored_children(now_us);
        self.next_child_aging_due_us = now_us.saturating_add(CHILD_AGING_TICK_INTERVAL_US);
        if self.end_device_children.is_empty() {
            return;
        }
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
            self.record_aged_out_child(child_ieee);
            self.pending_rejoin_sleepy.remove(&child_ieee);
            if self.indirect_tx_queue.remove(&child_ieee).is_some() {
                if self.indirect_tx_queue.is_empty() {
                    self.next_indirect_tx_expiry_us = u64::MAX;
                }
                for frame in self.build_src_match_remove_frames(child_ieee) {
                    self.push_immediate_tx(frame);
                }
            }
            for frame in self.remove_rejoin_poll_aliases_for_ieee(child_ieee) {
                self.push_immediate_tx(frame);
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

    /// Clean up coordinator direct-child state when a device joins or rejoins under a remote
    /// router parent (`parent_short != COORDINATOR_SHORT_ADDR`).
    #[inline(never)]
    pub(in crate::host) fn handle_direct_child_roamed(
        &mut self,
        parent_short: u16,
        device_short: u16,
        device_ieee: u64,
    ) {
        if parent_short == COORDINATOR_SHORT_ADDR {
            return;
        }
        let old_short = self.ieee_to_short(device_ieee);
        let was_direct_child = self.remove_end_device_child(device_ieee);
        self.clear_aged_out_child(device_ieee);
        self.pending_rejoin_sleepy.remove(&device_ieee);
        let mut child_state_changed = was_direct_child;
        if self.indirect_tx_queue.remove(&device_ieee).is_some() {
            if self.indirect_tx_queue.is_empty() {
                self.next_indirect_tx_expiry_us = u64::MAX;
            }
            for frame in self.build_src_match_remove_frames(device_ieee) {
                self.push_immediate_tx(frame);
            }
        }
        for frame in self.remove_rejoin_poll_aliases_for_ieee(device_ieee) {
            self.push_immediate_tx(frame);
        }
        for short in old_short
            .into_iter()
            .chain((old_short != Some(device_short)).then_some(device_short))
        {
            if short != COORDINATOR_SHORT_ADDR
                && short < 0xFFF8
                && self
                    .short_to_ieee
                    .get(&short)
                    .is_none_or(|&e| e == device_ieee)
            {
                self.source_routes.remove(short);
                child_state_changed |= self.sleepy_neighbors.remove(&short);
                child_state_changed |= self.end_device_timeouts.remove(&short).is_some();
                if was_direct_child
                    || self
                        .neighbors
                        .get(short)
                        .is_some_and(|n| n.device_type == DeviceType::EndDevice)
                {
                    self.neighbors.remove(short);
                    self.neighbor_link_costs.remove(&short);
                }
            }
        }
        if child_state_changed {
            self.addr_table_dirty = true;
        }
    }

    /// Handle incoming NWK `End Device Timeout Request` (`0x0B`) per `05-3474-23` §3.6.11.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::host) fn handle_nwk_end_device_timeout_req_rx(
        &mut self,
        nwk_header: &NwkHeader,
        mac_src: Addr,
        aux: &NwkAuxSecHeader,
        auth_src_ieee: u64,
        nwk_payload: &[u8],
        had_pending_tc_rejoin: bool,
        rx_lqi: Option<u8>,
        incoming_cost: u8,
        lqi: u8,
        now_us: u64,
    ) -> Result<(), HostError> {
        let src_addr = nwk_header.src_addr;
        let req = parse_end_device_timeout_req_cmd(nwk_payload)?;
        let is_direct_hop = mac_src == Addr::Short(src_addr);
        let child_ieee = nwk_header
            .src_ieee
            .or_else(|| self.short_to_ieee.get(&src_addr).copied())
            .or(aux.source_ieee);
        if !is_direct_hop || child_ieee != Some(auth_src_ieee) {
            return Ok(());
        }
        let ieee = auth_src_ieee;
        if self.short_to_ieee.get(&src_addr) != Some(&ieee)
            || self.ieee_to_short(ieee) != Some(src_addr)
        {
            return Ok(());
        }
        let is_known_router = self
            .neighbors
            .get(src_addr)
            .is_some_and(|n| n.device_type == DeviceType::Router);
        if is_known_router {
            return Ok(());
        }
        let valid_req = req.requested_timeout <= 14 && req.end_device_config == 0;
        let is_aged_out = self.is_aged_out_child(ieee);
        if valid_req
            && (!is_aged_out || had_pending_tc_rejoin)
            && src_addr != COORDINATOR_SHORT_ADDR
            && src_addr < 0xFFF8
        {
            let already = self.end_device_children.contains(&ieee);
            let had_neighbor = self.neighbors.get(src_addr).is_some();
            if self.source_routes.get_relays(src_addr).is_some()
                && !(!had_neighbor && had_pending_tc_rejoin)
            {
                return Ok(());
            }
            if self.config.max_end_device_children > 0
                && (already
                    || ((self.is_known_joined_device(ieee) || self.is_permit_join_open(now_us))
                        && self.end_device_children.len()
                            < usize::from(self.config.max_end_device_children)))
            {
                self.add_end_device_child(ieee);
                if !had_neighbor {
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
                self.child_keepalive_received.insert(ieee);
                let mut child_state_changed = false;
                let had_pending_sleepy = self.pending_rejoin_sleepy.remove(&ieee).is_some();
                if !already && (!had_neighbor || had_pending_sleepy) {
                    // Re-admitting an untracked direct SED on 0x0B: mark sleepy so
                    // End_Device_Timeout_Rsp and future downlinks go via indirect_tx_queue
                    // (05-3474-23 R23.1 §3.6.10.2, pp. 400-401), without flipping an
                    // existing awake neighbor to sleepy.
                    child_state_changed |= self.set_neighbor_rx_on_when_idle(src_addr, false);
                }
                let prev = self
                    .end_device_timeouts
                    .insert(src_addr, req.requested_timeout);
                self.source_routes.remove(src_addr);
                if !already || prev != Some(req.requested_timeout) || child_state_changed {
                    self.addr_table_dirty = true;
                }
                self.neighbors.touch_with_lqi(
                    src_addr,
                    now_us,
                    rx_lqi.map(|l| (lqi_to_link_cost(l), l)),
                );
            }
        }
        if !self.end_device_children.contains(&ieee) {
            // 05-3474-23 R23.1 §3.6.10.2 step 2: silently drop if device is not a child.
            return Ok(());
        }
        let rsp = if req.requested_timeout > 14 {
            EndDeviceTimeoutRspCmd {
                status: ED_TIMEOUT_STATUS_INCORRECT_VALUE,
                parent_info: 0,
            }
        } else if req.end_device_config != 0 {
            // 05-3474-23 R23.1 Table 3-61 (p. 316) & §3.6.10.2 (pp. 400-401):
            // unsupported config bits return 0x02.
            EndDeviceTimeoutRspCmd {
                status: ED_TIMEOUT_STATUS_UNSUPPORTED_FEATURE,
                parent_info: 0,
            }
        } else {
            EndDeviceTimeoutRspCmd {
                status: ED_TIMEOUT_STATUS_SUCCESS,
                parent_info: ED_TIMEOUT_PARENT_MAC_DATA_POLL_KEEPALIVE
                    | ED_TIMEOUT_PARENT_END_DEVICE_TIMEOUT_REQ_KEEPALIVE,
            }
        };
        let rsp_bytes = build_end_device_timeout_rsp_cmd(&rsp);
        let mac_dst = match mac_src {
            Addr::Short(s) => s,
            _ => src_addr,
        };
        if mac_dst != COORDINATOR_SHORT_ADDR
            && mac_dst < 0xFFF8
            && (self.is_sleepy_reply_target(src_addr, now_us)
                || self.immediate_tx.len() < crate::host::MAX_IMMEDIATE_TX.saturating_sub(8))
        {
            if let Ok(frame) = self.build_encrypted_nwk_command_spinel_with_options(
                src_addr,
                mac_dst,
                Some(ieee),
                Some(self.config.ext_addr),
                1,
                &rsp_bytes,
            ) {
                self.enqueue_reply_spinel(src_addr, frame, now_us);
            }
        }

        Ok(())
    }

    /// Read-only `NWK End_Device_Timeout_Req` (`0x0B`) handler for direct-hop factory-reset SEDs
    /// during an active `pending_join_timeouts` + `pending_tc_rejoin_fc_reset` window (`S12-1`).
    /// Replies with `End_Device_Timeout_Rsp` without re-anchoring `incoming_nwk_fc` or mutating
    /// `end_device_children` / `end_device_timeouts` / `neighbors`.
    pub(in crate::host) fn handle_nwk_end_device_timeout_req_read_only_rx(
        &mut self,
        nwk_header: &NwkHeader,
        mac_src: Addr,
        auth_src_ieee: u64,
        nwk_payload: &[u8],
        now_us: u64,
    ) -> Result<(), HostError> {
        let src_addr = nwk_header.src_addr;
        let req = parse_end_device_timeout_req_cmd(nwk_payload)?;
        let is_known_router = self
            .neighbors
            .get(src_addr)
            .is_some_and(|n| n.device_type == DeviceType::Router);
        if is_known_router {
            return Ok(());
        }
        let rsp = if req.requested_timeout > 14 {
            EndDeviceTimeoutRspCmd {
                status: ED_TIMEOUT_STATUS_INCORRECT_VALUE,
                parent_info: 0,
            }
        } else if req.end_device_config != 0 {
            EndDeviceTimeoutRspCmd {
                status: ED_TIMEOUT_STATUS_UNSUPPORTED_FEATURE,
                parent_info: 0,
            }
        } else {
            EndDeviceTimeoutRspCmd {
                status: ED_TIMEOUT_STATUS_SUCCESS,
                parent_info: ED_TIMEOUT_PARENT_MAC_DATA_POLL_KEEPALIVE
                    | ED_TIMEOUT_PARENT_END_DEVICE_TIMEOUT_REQ_KEEPALIVE,
            }
        };
        let rsp_bytes = build_end_device_timeout_rsp_cmd(&rsp);
        let mac_dst = match mac_src {
            Addr::Short(s) => s,
            _ => src_addr,
        };
        let direct_pjt =
            self.direct_pending_join_reply_target(src_addr, mac_src, auth_src_ieee, now_us);
        let is_sleepy_direct_pjt =
            direct_pjt.is_some_and(|p| p.is_direct_end_device && !p.rx_on_when_idle);
        if mac_dst != COORDINATOR_SHORT_ADDR
            && mac_dst < 0xFFF8
            && (is_sleepy_direct_pjt
                || self.is_sleepy_reply_target(src_addr, now_us)
                || self.immediate_tx.len() < crate::host::MAX_IMMEDIATE_TX.saturating_sub(8))
        {
            if let Ok(frame) = self.build_encrypted_nwk_command_spinel_with_options(
                src_addr,
                mac_dst,
                Some(auth_src_ieee),
                Some(self.config.ext_addr),
                1,
                &rsp_bytes,
            ) {
                if is_sleepy_direct_pjt {
                    let is_denied = !self.end_device_children.contains(&auth_src_ieee);
                    let _ = self.enqueue_direct_pjt_indirect_spinel(
                        auth_src_ieee,
                        frame,
                        now_us,
                        is_denied,
                    );
                } else {
                    self.enqueue_reply_spinel(src_addr, frame, now_us);
                }
            }
        }
        Ok(())
    }
}
