//! IEEE 802.15.4 MAC & Zigbee PRO Annex D (`05-3474-23` Annex D, `specs/INDEX.md` #1):
//! - MAC command RX (`Beacon Request`, `Association Request`, `Data Request`).
//! - Indirect TX queue (`MAC_TRANSACTION_PERSISTENCE_TIME_US`) and rejoin poll aliases.
//! - Association Response and Beacon Spinel frame builders.

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use ieee802154_core::crc::ieee802154_fcs;
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    ParsedFrame, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{SpinelCmd, SpinelProp};

use super::ch3_nwk::routing::lqi_to_link_cost;
use crate::fxhash::insertion_sort_by_key;
use crate::host::{
    HostError, HostEvent, RxApsMeta, ZigbeeHost, BEACON_COOLDOWN_CLOSED_US,
    BEACON_COOLDOWN_OPEN_US, COORDINATOR_SHORT_ADDR, DEV_FLAG_HAS_APS_FC, DEV_FLAG_HAS_NWK_FC,
    MAC_ASSOC_STATUS_PAN_ACCESS_DENIED, MAC_ASSOC_STATUS_PAN_AT_CAPACITY, MAC_ASSOC_STATUS_SUCCESS,
    MAC_BROADCAST_ADDR, MAC_CMD_ASSOCIATION_REQUEST, MAC_CMD_ASSOCIATION_RESPONSE,
    MAC_CMD_BEACON_REQUEST, MAC_CMD_COORDINATOR_REALIGNMENT, MAC_CMD_DATA_REQUEST,
    MAC_CMD_DISASSOCIATION_NOTIFICATION, MAC_CMD_ORPHAN_NOTIFICATION,
    MAC_TRANSACTION_PERSISTENCE_TIME_US, MAX_DENIED_ASSOC_INDIRECT_DEVICES,
    MAX_DENIED_INDIRECT_TX_PER_DEVICE, MAX_INDIRECT_BROADCAST_PER_DEVICE, MAX_INDIRECT_TX_DEVICES,
    MAX_INDIRECT_TX_PER_DEVICE, MAX_REJOIN_POLL_ALIASES, PENDING_REJOIN_SLEEPY_TTL_US,
};
use crate::nwk::{encode_zigbee_beacon_payload, DeviceType, NeighborEntry, ZigbeeBeaconPayload};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::host) struct IndirectTxEntry {
    pub(in crate::host) enqueued_at_us: u64,
    pub(in crate::host) aps_counter: Option<u8>,
    pub(in crate::host) is_denied: bool,
    pub(in crate::host) is_broadcast: bool,
    pub(in crate::host) psdu: Vec<u8>,
}

impl ZigbeeHost {
    /// Return `true` iff `mac` is addressed to the coordinator, including Annex D Table D-1
    /// omitted `DstPANId`/`DstAddr` (`Addr::None` + `src_pan_id == Some(pan_id)`).
    #[inline]
    fn is_addressed_to_coord(&self, mac: &ParsedFrame<'_>) -> bool {
        (mac.prefix.dst_pan_id == Some(self.config.pan_id)
            && (matches!(mac.prefix.dst_addr, Addr::Short(COORDINATOR_SHORT_ADDR))
                || mac.prefix.dst_addr == Addr::Extended(self.config.ext_addr)))
            || (matches!(mac.prefix.dst_addr, Addr::None)
                && mac.prefix.src_pan_id == Some(self.config.pan_id))
    }

    /// Handle an incoming IEEE 802.15.4 MAC Command frame (`Beacon Request`,
    /// `Association Request`, or `Data Request`) per IEEE 802.15.4 & `05-3474-23` Annex D.
    pub(in crate::host) fn handle_mac_command_rx(
        &mut self,
        mac: &ParsedFrame<'_>,
        rx_lqi: Option<u8>,
        incoming_cost: u8,
        lqi: u8,
        now_us: u64,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        if mac.payload.first() == Some(&MAC_CMD_BEACON_REQUEST) {
            if mac.prefix.dst_pan_id != Some(MAC_BROADCAST_ADDR)
                || !matches!(mac.prefix.dst_addr, Addr::Short(MAC_BROADCAST_ADDR))
            {
                return Ok((HostEvent::IgnoredMacFrame(FrameType::MacCommand), None));
            }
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
            self.push_immediate_tx(beacon_spinel);
            return Ok((HostEvent::BeaconRequestReplied { beacon }, None));
        }
        if mac.payload.first() == Some(&MAC_CMD_ASSOCIATION_REQUEST)
            && mac.payload.len() >= 2
            && self.is_addressed_to_coord(mac)
        {
            if let Addr::Extended(device_ieee) = mac.prefix.src_addr {
                if device_ieee == self.config.ext_addr
                    || device_ieee == 0
                    || device_ieee == u64::MAX
                {
                    return Ok((HostEvent::IgnoredMacFrame(FrameType::MacCommand), None));
                }
                let mut preserve_verified_existing = false;
                let (assigned_short, status) = if !self.is_permit_join_open(now_us)
                    || (self.join_uses_install_code_key
                        && !self.install_code_keys.contains_key(&device_ieee))
                {
                    const DENIED_ASSOC_WINDOW_US: u64 = 1_000_000;
                    const DENIED_ASSOC_MAX_PER_WINDOW: u8 = 4;
                    if now_us.saturating_sub(self.denied_assoc_window_start_us)
                        >= DENIED_ASSOC_WINDOW_US
                    {
                        self.denied_assoc_window_start_us = now_us;
                        self.denied_assoc_window_count = 0;
                    }
                    if self.denied_assoc_window_count >= DENIED_ASSOC_MAX_PER_WINDOW {
                        return Ok((HostEvent::IgnoredMacFrame(FrameType::MacCommand), None));
                    }
                    self.denied_assoc_window_count =
                        self.denied_assoc_window_count.saturating_add(1);
                    (MAC_BROADCAST_ADDR, MAC_ASSOC_STATUS_PAN_ACCESS_DENIED)
                } else {
                    const OPEN_ASSOC_WINDOW_US: u64 = 1_000_000;
                    const OPEN_ASSOC_GLOBAL_MAX_PER_SEC: u8 = 16;
                    if now_us.saturating_sub(self.open_assoc_window_start_us)
                        >= OPEN_ASSOC_WINDOW_US
                    {
                        self.open_assoc_window_start_us = now_us;
                        self.open_assoc_window_count = 0;
                    }
                    if self.open_assoc_window_count >= OPEN_ASSOC_GLOBAL_MAX_PER_SEC {
                        return Ok((HostEvent::IgnoredMacFrame(FrameType::MacCommand), None));
                    }
                    self.open_assoc_window_count = self.open_assoc_window_count.saturating_add(1);
                    let capability = mac.payload[1];
                    let is_ffd = (capability & (1 << 1)) != 0;
                    let existing_short = self
                        .ieee_to_short(device_ieee)
                        .filter(|&s| s != COORDINATOR_SHORT_ADDR && s < 0xFFF8);
                    let already_end_device_child = self.end_device_children.contains(&device_ieee);
                    let has_verified_tclk = self
                        .devices
                        .get(&device_ieee)
                        .and_then(|r| r.link_key)
                        .is_some();
                    let will_preserve_verified_existing =
                        has_verified_tclk && existing_short.is_some();
                    let (mut has_indirect_slot, mut evict_denied_ieee) = self
                        .precheck_pending_join_indirect_slot(
                            device_ieee,
                            !has_verified_tclk,
                            now_us,
                        );
                    if has_indirect_slot && will_preserve_verified_existing {
                        if self.indirect_tx_queue.contains_key(&device_ieee) {
                            if let Some(q) = self.indirect_tx_queue.get_mut(&device_ieee) {
                                q.retain(|e| {
                                    now_us.saturating_sub(e.enqueued_at_us)
                                        < MAC_TRANSACTION_PERSISTENCE_TIME_US
                                });
                                if q.is_empty() {
                                    self.indirect_tx_queue.remove(&device_ieee);
                                    if self.indirect_tx_queue.is_empty() {
                                        self.next_indirect_tx_expiry_us = u64::MAX;
                                    }
                                    self.push_src_match_remove_immediate(device_ieee);
                                }
                            }
                            if let Some(q) = self.indirect_tx_queue.get(&device_ieee) {
                                let denied_count = q.iter().filter(|e| e.is_denied).count();
                                if denied_count >= MAX_DENIED_INDIRECT_TX_PER_DEVICE
                                    || q.len() >= MAX_INDIRECT_TX_PER_DEVICE
                                {
                                    has_indirect_slot = false;
                                }
                            }
                        }
                        if has_indirect_slot && !self.indirect_tx_queue.contains_key(&device_ieee) {
                            let denied_devices_count = self
                                .indirect_tx_queue
                                .values()
                                .filter(|q| q.iter().any(|e| e.is_denied))
                                .count();
                            if evict_denied_ieee.is_some()
                                || denied_devices_count >= MAX_DENIED_ASSOC_INDIRECT_DEVICES
                            {
                                let candidate = evict_denied_ieee
                                    .filter(|&evict_ieee| {
                                        self.devices
                                            .get(&evict_ieee)
                                            .and_then(|r| r.link_key)
                                            .is_none()
                                    })
                                    .or_else(|| {
                                        self.indirect_tx_queue
                                            .iter()
                                            .filter(|(&ieee, q)| {
                                                !q.is_empty()
                                                    && q.iter().all(|e| e.is_denied)
                                                    && self
                                                        .devices
                                                        .get(&ieee)
                                                        .and_then(|r| r.link_key)
                                                        .is_none()
                                            })
                                            .min_by_key(|(&ieee, q)| {
                                                (q.front().map_or(0, |e| e.enqueued_at_us), ieee)
                                            })
                                            .map(|(&ieee, _)| ieee)
                                    });
                                if let Some(evict_ieee) = candidate {
                                    evict_denied_ieee = Some(evict_ieee);
                                } else {
                                    evict_denied_ieee = None;
                                    has_indirect_slot = false;
                                }
                            }
                        }
                    }
                    if (!is_ffd
                        && !already_end_device_child
                        && self.end_device_children.len()
                            >= usize::from(self.config.max_end_device_children))
                        || !has_indirect_slot
                        || !self.has_pending_join_capacity_for_parent(
                            device_ieee,
                            COORDINATOR_SHORT_ADDR,
                            now_us,
                        )
                    {
                        (MAC_BROADCAST_ADDR, MAC_ASSOC_STATUS_PAN_AT_CAPACITY)
                    } else if let Some(short_addr) =
                        existing_short.or_else(|| self.alloc_router_short_addr())
                    {
                        preserve_verified_existing = has_verified_tclk && existing_short.is_some();
                        if !preserve_verified_existing
                            && !self.bind_short_to_ieee_with_eviction(short_addr, device_ieee, true)
                        {
                            (MAC_BROADCAST_ADDR, MAC_ASSOC_STATUS_PAN_AT_CAPACITY)
                        } else {
                            if let Some(evict_ieee) = evict_denied_ieee {
                                if self.indirect_tx_queue.remove(&evict_ieee).is_some() {
                                    if self.indirect_tx_queue.is_empty() {
                                        self.next_indirect_tx_expiry_us = u64::MAX;
                                    }
                                    self.push_src_match_remove_immediate(evict_ieee);
                                }
                            }
                            let mut preserve_awake = false;
                            let mut is_known_router_existing = false;
                            if preserve_verified_existing {
                                // S11-1: Do not let an unauthenticated MAC Association Request
                                // wipe routing/dedup/child/indirect state of an already-bound
                                // verified-TCLK device; only arm pending FC reset & join timeout
                                // so a legitimate factory-reset device can still complete TCLK
                                // re-pairing after permit-join closes (S12-3).
                                self.record_pending_tc_rejoin_fc_reset(device_ieee, now_us);
                                let is_known_router = self
                                    .neighbors
                                    .get(short_addr)
                                    .is_some_and(|n| n.device_type == DeviceType::Router);
                                let is_awake_direct_neighbor = self
                                    .neighbors
                                    .get(short_addr)
                                    .is_some_and(|_| !self.sleepy_neighbors.contains(&short_addr));
                                is_known_router_existing = is_known_router;
                                preserve_awake = is_known_router || is_awake_direct_neighbor;
                                if !is_ffd
                                    && (capability & (1 << 3)) == 0
                                    && !is_known_router
                                    && !is_awake_direct_neighbor
                                    && self.source_routes.get_relays(short_addr).is_none()
                                {
                                    self.record_pending_rejoin_sleepy(device_ieee, now_us);
                                }
                            } else {
                                self.source_routes.remove(short_addr);
                                self.aps_dup_table.remove_src(short_addr);
                                self.shaper.purge_device(short_addr);
                                if !has_verified_tclk {
                                    if let Some(rec) = self.devices.get_mut(&device_ieee) {
                                        rec.incoming_nwk_fc = 0;
                                        rec.incoming_aps_fc = 0;
                                        rec.flags &= !(DEV_FLAG_HAS_NWK_FC | DEV_FLAG_HAS_APS_FC);
                                    }
                                    self.invalidate_tclk_cipher_cache(device_ieee);
                                    self.pending_tclk_keys.remove(&device_ieee);
                                } else {
                                    self.record_pending_tc_rejoin_fc_reset(device_ieee, now_us);
                                }
                                let rx_on_when_idle = (capability & (1 << 3)) != 0;
                                let mut child_state_changed = false;
                                if !is_ffd {
                                    child_state_changed |= self.add_end_device_child(device_ieee);
                                    self.child_keepalive_received.insert(device_ieee);
                                    child_state_changed |=
                                        self.end_device_timeouts.remove(&short_addr).is_some();
                                    child_state_changed |= self
                                        .set_neighbor_rx_on_when_idle(short_addr, rx_on_when_idle);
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
                                    self.clear_aged_out_child(device_ieee);
                                    child_state_changed |=
                                        self.remove_end_device_child(device_ieee);
                                    child_state_changed |=
                                        self.sleepy_neighbors.remove(&short_addr);
                                    child_state_changed |=
                                        self.end_device_timeouts.remove(&short_addr).is_some();
                                    if self
                                        .neighbors
                                        .get(short_addr)
                                        .is_some_and(|n| n.device_type == DeviceType::EndDevice)
                                    {
                                        self.neighbors.remove(short_addr);
                                        self.neighbor_link_costs.remove(&short_addr);
                                    }
                                }
                                if child_state_changed {
                                    self.addr_table_dirty = true;
                                }
                            }
                            let rx_on_when_idle = (capability & (1 << 3)) != 0;
                            self.record_pending_join_timeout_with_ed(
                                device_ieee,
                                COORDINATOR_SHORT_ADDR,
                                short_addr,
                                now_us,
                                !is_ffd && !is_known_router_existing,
                                rx_on_when_idle || preserve_awake,
                            );
                            (short_addr, MAC_ASSOC_STATUS_SUCCESS)
                        }
                    } else {
                        (MAC_BROADCAST_ADDR, MAC_ASSOC_STATUS_PAN_AT_CAPACITY)
                    }
                };
                let is_denied = status != MAC_ASSOC_STATUS_SUCCESS;
                let use_denied_slot = is_denied || preserve_verified_existing;
                let should_enqueue = if !use_denied_slot {
                    true
                } else if status == MAC_ASSOC_STATUS_PAN_ACCESS_DENIED
                    && self.ieee_to_short(device_ieee).is_some()
                {
                    false
                } else {
                    self.indirect_tx_queue.get(&device_ieee).is_some_and(|q| {
                        (!is_denied || q.iter().all(|e| e.is_denied))
                            && q.iter().filter(|e| e.is_denied).count()
                                < MAX_DENIED_INDIRECT_TX_PER_DEVICE
                            && q.len() < MAX_INDIRECT_TX_PER_DEVICE
                    }) || (!self.indirect_tx_queue.contains_key(&device_ieee)
                        && self.indirect_tx_queue.len() < MAX_INDIRECT_TX_DEVICES
                        && self
                            .indirect_tx_queue
                            .values()
                            .filter(|q| q.iter().any(|e| e.is_denied))
                            .count()
                            < MAX_DENIED_ASSOC_INDIRECT_DEVICES)
                };
                if should_enqueue {
                    let rsp_psdu =
                        self.build_association_response_psdu(device_ieee, assigned_short, status)?;
                    let mut removed_indirect = false;
                    if !is_denied && !preserve_verified_existing {
                        self.mark_sent_ext_nonce_ieee(device_ieee);
                        self.pending_rejoin_sleepy.remove(&device_ieee);
                        if self.indirect_tx_queue.remove(&device_ieee).is_some() {
                            removed_indirect = true;
                            if self.indirect_tx_queue.is_empty() {
                                self.next_indirect_tx_expiry_us = u64::MAX;
                            }
                        }
                        for frame in self.remove_rejoin_poll_aliases_for_ieee(device_ieee) {
                            self.push_immediate_tx(frame);
                        }
                    }
                    let was_empty = self.indirect_tx_len(device_ieee) == 0;
                    let enqueue_ok = self.enqueue_indirect_tx_with_denied(
                        device_ieee,
                        rsp_psdu,
                        now_us,
                        None,
                        use_denied_slot,
                    );
                    if enqueue_ok && was_empty {
                        self.push_src_match_insert_immediate(device_ieee);
                    } else if !enqueue_ok && removed_indirect {
                        self.push_src_match_remove_immediate(device_ieee);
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
        if mac.payload.first() == Some(&MAC_CMD_DATA_REQUEST) && self.is_addressed_to_coord(mac) {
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
                if self.end_device_children.contains(&device_ieee) {
                    self.child_keepalive_received.insert(device_ieee);
                }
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
                let is_sleepy = self
                    .pending_rejoin_sleepy
                    .get(&device_ieee)
                    .is_some_and(|&ts| now_us.saturating_sub(ts) <= PENDING_REJOIN_SLEEPY_TTL_US)
                    || self
                        .ieee_to_short(device_ieee)
                        .is_some_and(|s| self.is_sleepy_direct_neighbor(s))
                    || self.pending_join_timeouts.get(&device_ieee).is_some_and(|p| {
                        p.parent_short == COORDINATOR_SHORT_ADDR
                            && p.is_direct_end_device
                            && !p.rx_on_when_idle
                            && now_us < p.deadline_us
                    });
                let mut queue_emptied = false;
                let mut more_pending = false;
                let mut direct_followup: Vec<Vec<u8>> = Vec::new();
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
                        let is_assoc_rsp = popped.as_ref().is_some_and(|psdu| {
                            (psdu.first().copied().unwrap_or(0) & 0x07) == 0x03
                                && parse_frame(psdu).ok().is_some_and(|f| {
                                    f.payload.first() == Some(&MAC_CMD_ASSOCIATION_RESPONSE)
                                })
                        });
                        if !is_sleepy && is_assoc_rsp {
                            // Zigbee PRO `05-3474-23` §4.6.3.1 (pp. 481–483): FFD routers
                            // (`rx_on_when_idle = true`) send only a single MAC Data Request to
                            // fetch Association Response and never poll again. Flush any staged
                            // follow-up frames (e.g. `Transport-Key(NWK)`) directly right after
                            // Association Response instead of trapping them in `indirect_tx_queue`.
                            while let Some(entry) = queue.pop_front() {
                                if now_us.saturating_sub(entry.enqueued_at_us)
                                    < MAC_TRANSACTION_PERSISTENCE_TIME_US
                                {
                                    direct_followup.push(entry.psdu);
                                }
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
                    let mut spinel_buf = [0u8; 3 + MAX_PSDU_LEN];
                    if let Ok(len) = self.encode_spinel_cmd_into(
                        SpinelCmd::PropValueSet,
                        SpinelProp::StreamRaw,
                        &psdu,
                        &mut spinel_buf,
                    ) {
                        self.push_immediate_tx_slice(&spinel_buf[..len]);
                    }
                    for mut followup_psdu in direct_followup {
                        if followup_psdu.len() >= 5
                            && matches!(followup_psdu[0] & 0x07, 0x01 | 0x03)
                            && (followup_psdu[0] & (1 << 4)) != 0
                        {
                            let body_len = followup_psdu.len() - 2;
                            followup_psdu[0] &= !(1 << 4);
                            let fcs = ieee802154_fcs(&followup_psdu[..body_len]);
                            followup_psdu[body_len..].copy_from_slice(&fcs.to_le_bytes());
                        }
                        if let Ok(followup_len) = self.encode_spinel_cmd_into(
                            SpinelCmd::PropValueSet,
                            SpinelProp::StreamRaw,
                            &followup_psdu,
                            &mut spinel_buf,
                        ) {
                            self.push_immediate_tx_slice(&spinel_buf[..followup_len]);
                        }
                    }
                    true
                } else {
                    false
                };
                if queue_emptied {
                    self.push_src_match_remove_immediate(device_ieee);
                } else if !frame_sent {
                    // 05-3474-23 R23.1 §3.6.10.4 & §3.6.10.4.1 (p. 402; R21/R22 §3.6.11.2):
                    // When an aged-out direct SED polls via MAC Data Request with no pending
                    // indirect frame, enqueue NWK Leave(request=1, rejoin=1, remove_children=0)
                    // in indirect_tx_queue so it triggers a fast rejoin.
                    if self.is_aged_out_child(device_ieee) {
                        if let Some(short_addr) = self.ieee_to_short(device_ieee) {
                            if self.neighbors.get(short_addr).is_none() {
                                self.enqueue_aged_out_poll_leave(device_ieee, short_addr, now_us);
                            }
                        }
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
        // IEEE 802.15.4 Orphan Notification (0x06) -> Coordinator Realignment (0x08, Frame Version 0
        // per 05-3474-23 R23.1 Annex D.6, p. 562).
        if mac.payload.first() == Some(&MAC_CMD_ORPHAN_NOTIFICATION)
            && matches!(mac.prefix.dst_addr, Addr::Short(MAC_BROADCAST_ADDR))
            && (mac.prefix.dst_pan_id == Some(MAC_BROADCAST_ADDR)
                || mac.prefix.dst_pan_id == Some(self.config.pan_id))
        {
            if let Addr::Extended(device_ieee) = mac.prefix.src_addr {
                if device_ieee != self.config.ext_addr
                    && device_ieee != 0
                    && device_ieee != u64::MAX
                {
                    if let Some(short_addr) = self
                        .ieee_to_short(device_ieee)
                        .filter(|&s| s != COORDINATOR_SHORT_ADDR && s < 0xFFF8)
                    {
                        let is_direct_child = self.end_device_children.contains(&device_ieee)
                            || self.neighbors.get(short_addr).is_some();
                        if is_direct_child {
                            // S11-3: Rate-limit unauthenticated Orphan Notification -> Coordinator
                            // Realignment TX (100 ms global, 1 s per-IEEE) and never touch neighbor
                            // activity/LQI from an unauthenticated MAC command.
                            const ORPHAN_REALIGN_GLOBAL_COOLDOWN_US: u64 = 100_000;
                            const ORPHAN_REALIGN_PER_IEEE_COOLDOWN_US: u64 = 1_000_000;
                            const MAX_ORPHAN_REALIGN_TRACKED: usize = 32;
                            let global_ok = self.last_orphan_realign_tx_us.is_none_or(|prev| {
                                now_us.saturating_sub(prev) >= ORPHAN_REALIGN_GLOBAL_COOLDOWN_US
                            });
                            let per_ieee_ok = self
                                .orphan_realign_last_us
                                .get(&device_ieee)
                                .is_none_or(|&prev| {
                                    now_us.saturating_sub(prev)
                                        >= ORPHAN_REALIGN_PER_IEEE_COOLDOWN_US
                                });
                            if !global_ok || !per_ieee_ok {
                                return Ok((
                                    HostEvent::IgnoredMacFrame(FrameType::MacCommand),
                                    None,
                                ));
                            }
                            if self.orphan_realign_last_us.len() >= MAX_ORPHAN_REALIGN_TRACKED {
                                self.orphan_realign_last_us.retain(|_, &mut ts| {
                                    now_us.saturating_sub(ts) < ORPHAN_REALIGN_PER_IEEE_COOLDOWN_US
                                });
                                if self.orphan_realign_last_us.len() >= MAX_ORPHAN_REALIGN_TRACKED {
                                    if let Some(oldest) = self
                                        .orphan_realign_last_us
                                        .iter()
                                        .min_by_key(|(_, &ts)| ts)
                                        .map(|(&k, _)| k)
                                    {
                                        self.orphan_realign_last_us.remove(&oldest);
                                    }
                                }
                            }
                            self.last_orphan_realign_tx_us = Some(now_us);
                            self.orphan_realign_last_us.insert(device_ieee, now_us);
                            let realign =
                                self.build_coordinator_realignment_spinel(device_ieee, short_addr)?;
                            self.push_immediate_tx(realign);
                            return Ok((
                                HostEvent::OrphanRealigned {
                                    device_ieee,
                                    short_addr,
                                },
                                None,
                            ));
                        }
                    }
                }
            }
        }
        // IEEE 802.15.4 Disassociation Notification (0x03): gated behind opt-in config flag
        // because MAC Disassociation is unauthenticated on Zigbee PRO networks.
        if self.config.allow_unauthenticated_mac_disassoc
            && mac.payload.first() == Some(&MAC_CMD_DISASSOCIATION_NOTIFICATION)
            && mac.payload.len() >= 2
            && self.is_addressed_to_coord(mac)
        {
            let reason = mac.payload[1];
            if reason == 0x01 || reason == 0x02 {
                let disassoc_ieee = match mac.prefix.src_addr {
                    Addr::Extended(ieee) => Some(ieee),
                    Addr::Short(short) => self.short_to_ieee.get(&short).copied(),
                    Addr::None => None,
                };
                if let Some(device_ieee) =
                    disassoc_ieee.filter(|&e| e != self.config.ext_addr && e != 0 && e != u64::MAX)
                {
                    let short_addr = self
                        .ieee_to_short(device_ieee)
                        .filter(|&s| s != COORDINATOR_SHORT_ADDR && s < 0xFFF8);
                    let mut child_state_changed = self.remove_end_device_child(device_ieee);
                    self.clear_aged_out_child(device_ieee);
                    self.pending_rejoin_sleepy.remove(&device_ieee);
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
                    if let Some(s) = short_addr {
                        self.neighbors.remove(s);
                        self.neighbor_link_costs.remove(&s);
                        self.source_routes.remove(s);
                        child_state_changed |= self.sleepy_neighbors.remove(&s);
                        child_state_changed |= self.end_device_timeouts.remove(&s).is_some();
                    }
                    if child_state_changed {
                        self.addr_table_dirty = true;
                    }
                    return Ok((
                        HostEvent::Disassociated {
                            device_ieee,
                            short_addr,
                            reason,
                        },
                        None,
                    ));
                }
            }
        }
        Ok((HostEvent::IgnoredMacFrame(FrameType::MacCommand), None))
    }

    /// Enqueue an IEEE 802.15.4 PSDU for indirect transmission to `dst_ieee` when it polls
    /// via MAC `Data Request` (`0x04`), stamped with `now_us` for IEEE 802.15.4
    /// `macTransactionPersistenceTime` expiration.
    pub fn enqueue_indirect_tx_at(&mut self, dst_ieee: u64, psdu: Vec<u8>, now_us: u64) {
        let _ = self.enqueue_indirect_tx_inner(dst_ieee, psdu, now_us, None);
    }

    pub(in crate::host) fn enqueue_indirect_tx_inner(
        &mut self,
        dst_ieee: u64,
        psdu: Vec<u8>,
        now_us: u64,
        aps_counter: Option<u8>,
    ) -> bool {
        self.enqueue_indirect_tx_with_denied(dst_ieee, psdu, now_us, aps_counter, false)
    }

    pub(in crate::host) fn precheck_pending_join_indirect_slot(
        &self,
        device_ieee: u64,
        will_arm_pending_join: bool,
        now_us: u64,
    ) -> (bool, Option<u64>) {
        let has_verified_tclk = self
            .devices
            .get(&device_ieee)
            .is_some_and(|r| r.link_key.is_some());
        let dst_is_unverified_pending = !has_verified_tclk
            && (will_arm_pending_join
                || !self.is_known_joined_device(device_ieee)
                || self.pending_join_timeouts.contains_key(&device_ieee));
        let already_in_queue = self.indirect_tx_queue.contains_key(&device_ieee);
        if already_in_queue
            && !(dst_is_unverified_pending && !self.is_unverified_pending_join_indirect(device_ieee))
        {
            return (true, None);
        }
        let needs_unverified_slot = dst_is_unverified_pending
            && (will_arm_pending_join
                || self.is_permit_join_open(now_us)
                || self.pending_join_timeouts.contains_key(&device_ieee))
            && self
                .indirect_tx_queue
                .keys()
                .filter(|&&ieee| self.is_unverified_pending_join_indirect(ieee))
                .count()
                >= crate::host::MAX_PENDING_JOIN_INDIRECT_DEVICES;
        let needs_global_slot =
            !already_in_queue && self.indirect_tx_queue.len() >= MAX_INDIRECT_TX_DEVICES;
        if !needs_unverified_slot && !needs_global_slot {
            return (true, None);
        }
        let evict_ieee = if needs_unverified_slot {
            self.indirect_tx_queue
                .iter()
                .filter(|(&ieee, q)| {
                    !q.is_empty()
                        && q.iter().all(|e| e.is_denied)
                        && self.is_unverified_pending_join_indirect(ieee)
                })
                .min_by_key(|(&ieee, q)| (q.front().map_or(0, |e| e.enqueued_at_us), ieee))
                .map(|(&ieee, _)| ieee)
        } else {
            self.indirect_tx_queue
                .iter()
                .filter(|(_, q)| !q.is_empty() && q.iter().all(|e| e.is_denied))
                .min_by_key(|(&ieee, q)| (q.front().map_or(0, |e| e.enqueued_at_us), ieee))
                .map(|(&ieee, _)| ieee)
        };
        (evict_ieee.is_some(), evict_ieee)
    }

    fn is_unverified_pending_join_indirect(&self, ieee: u64) -> bool {
        let has_verified_tclk = self
            .devices
            .get(&ieee)
            .is_some_and(|r| r.link_key.is_some());
        !has_verified_tclk
            && (!self.is_known_joined_device(ieee)
                || self.pending_join_timeouts.contains_key(&ieee))
    }

    pub(in crate::host) fn enqueue_indirect_tx_with_denied(
        &mut self,
        dst_ieee: u64,
        psdu: Vec<u8>,
        now_us: u64,
        aps_counter: Option<u8>,
        is_denied: bool,
    ) -> bool {
        self.enqueue_indirect_tx_with_flags(dst_ieee, psdu, now_us, aps_counter, is_denied, false)
    }

    pub(in crate::host) fn enqueue_indirect_tx_with_flags(
        &mut self,
        dst_ieee: u64,
        psdu: Vec<u8>,
        now_us: u64,
        aps_counter: Option<u8>,
        is_denied: bool,
        is_broadcast: bool,
    ) -> bool {
        if psdu.len() > MAX_PSDU_LEN {
            return false;
        }
        if !self.indirect_tx_queue.contains_key(&dst_ieee) {
            let dst_is_unverified_pending = self.is_unverified_pending_join_indirect(dst_ieee);
            if dst_is_unverified_pending
                && (self.is_permit_join_open(now_us)
                    || self.pending_join_timeouts.contains_key(&dst_ieee))
            {
                let unverified_count = self
                    .indirect_tx_queue
                    .keys()
                    .filter(|&&ieee| self.is_unverified_pending_join_indirect(ieee))
                    .count();
                if unverified_count >= crate::host::MAX_PENDING_JOIN_INDIRECT_DEVICES {
                    return false;
                }
            }
            if self.indirect_tx_queue.len() >= MAX_INDIRECT_TX_DEVICES {
                if !dst_is_unverified_pending && !is_denied && !is_broadcast {
                    let evict_ieee = self
                        .indirect_tx_queue
                        .iter()
                        .filter(|(_, q)| !q.is_empty() && q.iter().all(|e| e.is_denied))
                        .min_by_key(|(&ieee, q)| (q.front().map_or(0, |e| e.enqueued_at_us), ieee))
                        .map(|(&ieee, _)| ieee)
                        .or_else(|| {
                            self.indirect_tx_queue
                                .iter()
                                .filter(|(&ieee, _)| self.is_unverified_pending_join_indirect(ieee))
                                .min_by_key(|(&ieee, q)| {
                                    (q.front().map_or(0, |e| e.enqueued_at_us), ieee)
                                })
                                .map(|(&ieee, _)| ieee)
                        });
                    if let Some(evict_ieee) = evict_ieee {
                        self.indirect_tx_queue.remove(&evict_ieee);
                        self.push_src_match_remove_immediate(evict_ieee);
                    } else {
                        return false;
                    }
                } else {
                    return false;
                }
            }
        }
        let queue = self.indirect_tx_queue.entry(dst_ieee).or_default();
        // EDGE-CASE: Cap dead sleepy child indirect queue at MAX_INDIRECT_TX_PER_DEVICE (16)
        // with oldest-entry eviction so an offline SED cannot cause unbounded memory growth.
        // Never allow a denied frame or broadcast frame to evict a non-denied unicast frame.
        if is_broadcast {
            let bcast_count = queue.iter().filter(|e| e.is_broadcast).count();
            if bcast_count >= MAX_INDIRECT_BROADCAST_PER_DEVICE {
                if let Some(pos) = queue.iter().position(|e| e.is_broadcast) {
                    queue.remove(pos);
                } else {
                    return false;
                }
            }
            if queue.len() >= MAX_INDIRECT_TX_PER_DEVICE {
                if let Some(pos) = queue.iter().position(|e| e.is_broadcast || e.is_denied) {
                    queue.remove(pos);
                } else {
                    return false;
                }
            }
        } else {
            while queue.len() >= MAX_INDIRECT_TX_PER_DEVICE {
                if is_denied && queue.front().is_some_and(|e| !e.is_denied) {
                    return false;
                }
                queue.pop_front();
            }
        }
        queue.push_back(IndirectTxEntry {
            enqueued_at_us: now_us,
            aps_counter,
            is_denied,
            is_broadcast,
            psdu,
        });
        let expiry = now_us.saturating_add(MAC_TRANSACTION_PERSISTENCE_TIME_US);
        self.next_indirect_tx_expiry_us = self.next_indirect_tx_expiry_us.min(expiry);
        true
    }

    pub(in crate::host) fn enqueue_indirect_spinel_for_ieee(
        &mut self,
        device_ieee: u64,
        spinel_frame: Vec<u8>,
        now_us: u64,
    ) {
        self.enqueue_indirect_spinel_for_ieee_with_denied(device_ieee, spinel_frame, now_us, false);
    }

    pub(in crate::host) fn enqueue_indirect_broadcast_spinel_for_ieee(
        &mut self,
        device_ieee: u64,
        mut spinel_frame: Vec<u8>,
        now_us: u64,
    ) {
        if spinel_frame.len() > 3 {
            spinel_frame.drain(..3);
            let was_empty = self.indirect_tx_len(device_ieee) == 0;
            if self.enqueue_indirect_tx_with_flags(
                device_ieee,
                spinel_frame,
                now_us,
                None,
                false,
                true,
            ) && was_empty
            {
                self.push_src_match_insert_immediate(device_ieee);
            }
        }
    }

    pub(in crate::host) fn enqueue_direct_pjt_indirect_spinel(
        &mut self,
        ieee: u64,
        mut frame: Vec<u8>,
        now_us: u64,
        is_denied: bool,
    ) -> bool {
        let mut emptied_expired = false;
        if is_denied {
            if let Some(q) = self.indirect_tx_queue.get_mut(&ieee) {
                while q.front().is_some_and(|e| {
                    now_us.saturating_sub(e.enqueued_at_us) >= MAC_TRANSACTION_PERSISTENCE_TIME_US
                }) {
                    q.pop_front();
                }
                if q.is_empty() {
                    self.indirect_tx_queue.remove(&ieee);
                    if self.indirect_tx_queue.is_empty() {
                        self.next_indirect_tx_expiry_us = u64::MAX;
                    }
                    emptied_expired = true;
                }
            }
            let allowed = if let Some(q) = self.indirect_tx_queue.get(&ieee) {
                let denied_count = q.iter().filter(|e| e.is_denied).count();
                denied_count < MAX_DENIED_INDIRECT_TX_PER_DEVICE
                    && q.len() < MAX_INDIRECT_TX_PER_DEVICE
            } else {
                let denied_devices_count = self
                    .indirect_tx_queue
                    .values()
                    .filter(|q| q.iter().any(|e| e.is_denied))
                    .count();
                self.indirect_tx_queue.len() < MAX_INDIRECT_TX_DEVICES
                    && denied_devices_count < MAX_DENIED_ASSOC_INDIRECT_DEVICES
            };
            if !allowed {
                if emptied_expired {
                    self.push_src_match_remove_immediate(ieee);
                }
                return false;
            }
        }
        if frame.len() <= 3 {
            if emptied_expired {
                self.push_src_match_remove_immediate(ieee);
            }
            return false;
        }
        frame.drain(..3);
        let was_empty = self.indirect_tx_len(ieee) == 0;
        let ok = self.enqueue_indirect_tx_with_denied(ieee, frame, now_us, None, is_denied);
        if ok {
            if was_empty && !emptied_expired {
                self.push_src_match_insert_immediate(ieee);
            }
            true
        } else {
            if emptied_expired {
                self.push_src_match_remove_immediate(ieee);
            }
            false
        }
    }

    pub(in crate::host) fn enqueue_indirect_spinel_for_ieee_with_denied(
        &mut self,
        device_ieee: u64,
        spinel_frame: Vec<u8>,
        now_us: u64,
        is_denied: bool,
    ) {
        self.enqueue_indirect_spinel_for_ieee_with_aps_counter_and_denied(
            device_ieee,
            spinel_frame,
            now_us,
            None,
            is_denied,
        );
    }

    pub(in crate::host) fn enqueue_indirect_spinel_for_ieee_with_aps_counter_and_denied(
        &mut self,
        device_ieee: u64,
        mut spinel_frame: Vec<u8>,
        now_us: u64,
        aps_counter: Option<u8>,
        is_denied: bool,
    ) {
        if spinel_frame.len() > 3 {
            spinel_frame.drain(..3);
            let was_empty = self.indirect_tx_len(device_ieee) == 0;
            if self.enqueue_indirect_tx_with_denied(
                device_ieee,
                spinel_frame,
                now_us,
                aps_counter,
                is_denied,
            ) && was_empty
            {
                self.push_src_match_insert_immediate(device_ieee);
            }
        } else {
            self.push_immediate_tx(spinel_frame);
        }
    }

    /// Route a protocol reply Spinel frame (`StreamRaw`) through `indirect_tx_queue` +
    /// `MacSrcMatch` when `dst_short` is a direct sleepy end-device neighbor (`!rx_on_when_idle`),
    /// or push directly to `immediate_tx` otherwise.
    pub(in crate::host) fn enqueue_reply_spinel(
        &mut self,
        dst_short: u16,
        spinel_frame: Vec<u8>,
        now_us: u64,
    ) {
        self.enqueue_reply_spinel_with_aps_counter(dst_short, spinel_frame, now_us, None);
    }

    /// Variant of [`Self::enqueue_reply_spinel`] that tags the indirect TX entry with
    /// `aps_counter` so TCLK retry timers can defer while the sleepy child has not yet polled.
    pub(in crate::host) fn enqueue_reply_spinel_with_aps_counter(
        &mut self,
        dst_short: u16,
        spinel_frame: Vec<u8>,
        now_us: u64,
        aps_counter: Option<u8>,
    ) {
        if self.is_sleepy_reply_target(dst_short, now_us) && spinel_frame.len() > 3 {
            if let Some(dst_ieee) = self.short_to_ieee.get(&dst_short).copied() {
                self.enqueue_indirect_spinel_for_ieee_with_aps_counter_and_denied(
                    dst_ieee,
                    spinel_frame,
                    now_us,
                    aps_counter,
                    false,
                );
                return;
            }
        }
        self.push_immediate_tx(spinel_frame);
    }

    /// Zero-allocation slice variant of [`Self::enqueue_reply_spinel`] for hot-path replies
    /// (e.g. APS ACKs) to awake devices.
    pub(in crate::host) fn enqueue_reply_spinel_slice(
        &mut self,
        dst_short: u16,
        spinel_frame: &[u8],
        now_us: u64,
    ) {
        if self.is_sleepy_reply_target(dst_short, now_us) && spinel_frame.len() > 3 {
            if let Some(dst_ieee) = self.short_to_ieee.get(&dst_short).copied() {
                let was_empty = self.indirect_tx_len(dst_ieee) == 0;
                if self.enqueue_indirect_tx_inner(
                    dst_ieee,
                    spinel_frame[3..].to_vec(),
                    now_us,
                    None,
                ) && was_empty
                {
                    self.push_src_match_insert_immediate(dst_ieee);
                }
                return;
            }
        }
        self.push_immediate_tx_slice(spinel_frame);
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
        }
        if (has_pending || is_sleepy) && spinel_frame.len() > 3 {
            self.enqueue_indirect_spinel_for_ieee(device_ieee, spinel_frame, now_us);
            if emptied && self.indirect_tx_len(device_ieee) == 0 {
                self.push_src_match_remove_immediate(device_ieee);
            }
            return;
        }
        if emptied {
            self.push_src_match_remove_immediate(device_ieee);
        }
        self.push_immediate_tx(spinel_frame);
    }

    /// Enqueue the follow-up APS `Transport-Key` after MAC `AssociationResponse`.
    ///
    /// When `device_ieee` already has a verified TCLK (`preserve_verified_existing`),
    /// tags the unauthenticated `Transport-Key` with `is_denied = true` under the
    /// bounded `MAX_DENIED_INDIRECT_TX_PER_DEVICE` / `MAX_DENIED_ASSOC_INDIRECT_DEVICES`
    /// caps so a zero-key RF attacker cannot exhaust `indirect_tx_queue` or wipe
    /// existing sleepy-child queues during open `permit_join`, while a real
    /// factory-reset verified-TCLK device still polls both `AssociationResponse`
    /// and `Transport-Key`.
    pub fn enqueue_assoc_transport_key_for_ieee(
        &mut self,
        device_ieee: u64,
        short_addr: u16,
        spinel_frame: Vec<u8>,
        now_us: u64,
    ) {
        let has_verified_tclk = self
            .devices
            .get(&device_ieee)
            .and_then(|r| r.link_key)
            .is_some();
        if !has_verified_tclk {
            self.enqueue_indirect_or_immediate_for_ieee(device_ieee, short_addr, spinel_frame, now_us);
            return;
        }
        if spinel_frame.len() <= 3 {
            return;
        }
        let can_enqueue_denied = self.indirect_tx_queue.get(&device_ieee).is_some_and(|q| {
            q.iter().filter(|e| e.is_denied).count() < MAX_DENIED_INDIRECT_TX_PER_DEVICE
                && q.len() < MAX_INDIRECT_TX_PER_DEVICE
        }) || (!self.indirect_tx_queue.contains_key(&device_ieee)
            && self.indirect_tx_queue.len() < MAX_INDIRECT_TX_DEVICES
            && self
                .indirect_tx_queue
                .values()
                .filter(|q| q.iter().any(|e| e.is_denied))
                .count()
                < MAX_DENIED_ASSOC_INDIRECT_DEVICES);
        if can_enqueue_denied {
            self.enqueue_indirect_spinel_for_ieee_with_denied(
                device_ieee,
                spinel_frame,
                now_us,
                true,
            );
        }
    }

    pub(in crate::host) fn has_unexpired_indirect_aps_counter(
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

    pub(in crate::host) fn register_rejoin_poll_alias(&mut self, old_short: u16, device_ieee: u64) {
        if old_short == COORDINATOR_SHORT_ADDR
            || old_short >= 0xFFF8
            || self.short_to_ieee.contains_key(&old_short)
            || self.rejoin_poll_aliases.contains_key(&old_short)
            || self.rejoin_poll_aliases.values().any(|&ieee| ieee == device_ieee)
        {
            return;
        }
        if self.rejoin_poll_aliases.len() >= MAX_REJOIN_POLL_ALIASES {
            let incoming_is_denied_only = self
                .indirect_tx_queue
                .get(&device_ieee)
                .is_some_and(|q| !q.is_empty() && q.iter().all(|e| e.is_denied))
                && !self.is_known_joined_device(device_ieee);
            if incoming_is_denied_only {
                return;
            }
            let evict_short = self
                .rejoin_poll_aliases
                .iter()
                .filter(|(_, &ieee)| {
                    self.indirect_tx_queue
                        .get(&ieee)
                        .is_none_or(|q| q.iter().all(|e| e.is_denied))
                })
                .min_by_key(|(&s, _)| s)
                .map(|(&s, _)| s);
            if let Some(evict_short) = evict_short {
                self.rejoin_poll_aliases.remove(&evict_short);
                let mut buf = [0u8; 24];
                if let Ok(len) = self.encode_spinel_cmd_into(
                    SpinelCmd::PropValueRemove,
                    SpinelProp::MacSrcMatchShortEntries,
                    &evict_short.to_le_bytes(),
                    &mut buf,
                ) {
                    self.push_immediate_tx_slice(&buf[..len]);
                }
            } else {
                return;
            }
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
            self.push_immediate_tx(frame);
        }
    }

    pub(in crate::host) fn push_remove_rejoin_poll_aliases_immediate(&mut self, device_ieee: u64) {
        if self.rejoin_poll_aliases.is_empty() {
            return;
        }
        let mut old_shorts = [0u16; MAX_REJOIN_POLL_ALIASES];
        let mut count = 0usize;
        self.rejoin_poll_aliases.retain(|&s, &mut ieee| {
            if ieee == device_ieee {
                if count < old_shorts.len() {
                    old_shorts[count] = s;
                    count += 1;
                }
                false
            } else {
                true
            }
        });
        let mut buf = [0u8; 24];
        for &s in &old_shorts[..count] {
            if let Ok(len) = self.encode_spinel_cmd_into(
                SpinelCmd::PropValueRemove,
                SpinelProp::MacSrcMatchShortEntries,
                &s.to_le_bytes(),
                &mut buf,
            ) {
                self.push_immediate_tx_slice(&buf[..len]);
            }
        }
    }

    pub(in crate::host) fn remove_rejoin_poll_aliases_for_ieee(
        &mut self,
        device_ieee: u64,
    ) -> Vec<Vec<u8>> {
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

    #[inline(never)]
    pub(in crate::host) fn build_association_response_psdu(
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
        Ok(psdu[..len].to_vec())
    }

    #[inline(never)]
    pub(in crate::host) fn build_beacon_spinel(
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

    /// Build an IEEE 802.15.4 `Coordinator Realignment` (`0x08`) MAC command frame in response to
    /// an `Orphan Notification` (`0x06`), using Frame Version 0 (`FrameVersion::Ieee2003`) per
    /// `05-3474-23` R23.1 Annex D.6 (p. 562).
    #[inline(never)]
    pub(in crate::host) fn build_coordinator_realignment_spinel(
        &mut self,
        dst_ieee: u64,
        child_short: u16,
    ) -> Result<Vec<u8>, HostError> {
        let pan_le = self.config.pan_id.to_le_bytes();
        let coord_le = COORDINATOR_SHORT_ADDR.to_le_bytes();
        let short_le = child_short.to_le_bytes();
        let payload = [
            MAC_CMD_COORDINATOR_REALIGNMENT,
            pan_le[0],
            pan_le[1],
            coord_le[0],
            coord_le[1],
            self.config.channel,
            short_le[0],
            short_le[1],
        ];
        let builder = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::MacCommand,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: false,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Extended,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(self.alloc_mac_seq()),
            dst_pan_id: Some(MAC_BROADCAST_ADDR),
            dst_addr: Addr::Extended(dst_ieee),
            src_pan_id: Some(self.config.pan_id),
            src_addr: Addr::Extended(self.config.ext_addr),
            aux_security: None,
            header_ies: &[],
            payload: &payload,
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let len = build_frame(&builder, &mut psdu)?;
        Ok(self.encode_spinel_set(SpinelProp::StreamRaw, &psdu[..len]))
    }
}
