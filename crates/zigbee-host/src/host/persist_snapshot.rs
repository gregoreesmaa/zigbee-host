//! Coordinator persistent state snapshot & backup/restore helpers
//! (`export_snapshot`, `restore_snapshot`, device/key/child/frame-counter tables).

use alloc::vec::Vec;

use ieee802154_core::aes_ccm::Aes128;
use zeroize::Zeroize;

use super::{
    ZigbeeHost, COORDINATOR_SHORT_ADDR, DEV_FLAG_HAS_APS_FC, DEV_FLAG_HAS_NWK_FC,
    DEV_FLAG_SENT_EXT_NONCE, MAX_DEVICES, SNAPSHOT_FC_SAFETY_JUMP,
};
use crate::aps_zcl::ZIGBEE_ALLIANCE_09_KEY;
use crate::nwk::{DeviceType, NeighborEntry};
use crate::persist::{CoordinatorSnapshot, DeviceSnapshotEntry};

impl ZigbeeHost {
    /// Import a device's short<->IEEE binding and optional verified custom TCLK (e.g. from a
    /// Z-Stack / coordinator NV backup restore).
    pub fn import_backup_device(&mut self, short_addr: u16, ieee: u64, mut tclk: Option<[u8; 16]>) {
        if !self.devices.contains_key(&ieee) && self.devices.len() >= MAX_DEVICES {
            if let Some(ref mut k) = tclk {
                k.zeroize();
            }
            return;
        }
        if short_addr != COORDINATOR_SHORT_ADDR && short_addr < 0xFFF8 {
            self.bind_short_to_ieee_inner(short_addr, ieee, true, false);
        }
        if let Some(key) = tclk {
            let rec = self.ensure_trusted_device_entry_mut(ieee);
            let key_changed = rec.link_key != Some(key);
            if let Some(ref mut old) = rec.link_key {
                old.zeroize();
            }
            rec.link_key = Some(key);
            if key_changed {
                self.addr_table_dirty = true;
            }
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
        self.child_keepalive_received.remove(&ieee);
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

    /// Count live devices with a verified custom Trust Center Link Key without allocating.
    #[inline]
    pub fn verified_link_key_count(&self) -> usize {
        self.devices
            .values()
            .filter(|rec| rec.link_key.is_some())
            .count()
    }

    /// Rebuild the cached IEEE-sorted export order if invalidated since the last read.
    fn refresh_export_order(&mut self) {
        if !self.export_order_dirty {
            return;
        }
        self.sorted_export_ieees.clear();
        self.sorted_export_ieees.extend(
            self.devices
                .iter()
                .filter(|(_, rec)| rec.short_opt().is_some() || rec.link_key.is_some())
                .map(|(&ieee, _)| ieee),
        );
        debug_assert!(self.sorted_export_ieees.windows(2).all(|w| w[0] < w[1]));
        self.sorted_link_key_ieees.clear();
        self.sorted_link_key_ieees
            .extend(self.sorted_export_ieees.iter().copied().filter(|ieee| {
                self.devices
                    .get(ieee)
                    .and_then(|rec| rec.link_key.as_ref())
                    .is_some()
            }));
        self.sorted_direct_ed_entries.clear();
        if !self.end_device_children.is_empty() {
            self.sorted_direct_ed_entries.extend(
                self.sorted_export_ieees
                    .iter()
                    .enumerate()
                    .filter_map(|(ami_idx, &ieee)| {
                        if !self.end_device_children.contains(&ieee) {
                            return None;
                        }
                        let short_addr = self.devices.get(&ieee)?.short_addr;
                        if short_addr != COORDINATOR_SHORT_ADDR && short_addr < 0xFFF8 {
                            Some((short_addr, ami_idx as u16))
                        } else {
                            None
                        }
                    }),
            );
        }
        self.export_order_dirty = false;
    }

    /// Number of exportable device entries (using the cached IEEE-sorted order).
    pub fn export_device_count(&mut self) -> usize {
        self.refresh_export_order();
        self.sorted_export_ieees.len()
    }

    /// Return the `index`-th IEEE-sorted `(short_addr, ieee, verified_tclk)` device entry
    /// in `O(1)` using the cached sorted order (rebuilt lazily after device-table mutations).
    pub fn export_device_entry_at(
        &mut self,
        index: usize,
    ) -> Option<(u16, u64, Option<&[u8; 16]>)> {
        self.refresh_export_order();
        let ieee = *self.sorted_export_ieees.get(index)?;
        let rec = self.devices.get(&ieee)?;
        Some((rec.short_addr, ieee, rec.link_key.as_ref()))
    }

    /// Return the `index`-th IEEE-sorted verified custom Trust Center Link Key in `O(1)`
    /// using the cached sorted link-key order.
    pub fn export_link_key_at(&mut self, index: usize) -> Option<&[u8; 16]> {
        self.refresh_export_order();
        let ieee = *self.sorted_link_key_ieees.get(index)?;
        self.devices.get(&ieee)?.link_key.as_ref()
    }

    /// Slice the live Z-Stack `NV_APS_LINK_KEY_TABLE` (`OSAL 0x004C`) directly into `out`
    /// starting at `offset` without allocating an intermediate table buffer.
    ///
    /// Returns `Some(written)` if `offset <= 2 + cap * 5`, or `None` if `offset` is out of range.
    pub fn export_aps_link_key_table_slice(
        &mut self,
        offset: usize,
        cap: usize,
        out: &mut [u8],
    ) -> Option<usize> {
        self.refresh_export_order();
        let total_len = 2usize.saturating_add(cap.saturating_mul(5));
        if offset > total_len {
            return None;
        }
        let take = (total_len - offset).min(out.len());
        let cap_le = (cap as u16).to_le_bytes();
        let mut cached_slot = usize::MAX;
        let mut cached_rec = [0xFE, 0xFF, 0xFF, 0xFF, 0x00];
        for (i, dst) in out[..take].iter_mut().enumerate() {
            let pos = offset + i;
            if pos < 2 {
                *dst = cap_le[pos];
            } else {
                let slot = (pos - 2) / 5;
                let field = (pos - 2) % 5;
                if slot != cached_slot {
                    cached_slot = slot;
                    cached_rec = [0xFE, 0xFF, 0xFF, 0xFF, 0x00];
                    if let Some(&ieee) = self.sorted_link_key_ieees.get(slot) {
                        if let Ok(ami_idx) = self.sorted_export_ieees.binary_search(&ieee) {
                            if ami_idx <= usize::from(u16::MAX) && slot <= usize::from(u16::MAX) {
                                let ami_le = (ami_idx as u16).to_le_bytes();
                                let key_le = (slot as u16).to_le_bytes();
                                cached_rec = [ami_le[0], ami_le[1], key_le[0], key_le[1], 0x00];
                            }
                        }
                    }
                }
                *dst = cached_rec[field];
            }
        }
        Some(take)
    }

    /// Iterate over all known `(short_addr, ieee, verified_tclk)` device entries for backup
    /// export (e.g., Z-Stack `EX_ADDRMGR` / `EX_TCLK_TABLE` overlay), sorted by `ieee_addr`
    /// (`self.devices` is `BTreeMap`-backed, so iteration is strictly ascending by IEEE).
    pub fn export_device_entries(
        &self,
    ) -> impl Iterator<Item = (u16, u64, Option<&[u8; 16]>)> + '_ {
        self.devices
            .iter()
            .filter(|(_, rec)| rec.short_opt().is_some() || rec.link_key.is_some())
            .map(|(&ieee, rec)| (rec.short_addr, ieee, rec.link_key.as_ref()))
    }

    /// Export the `index`-th live direct end-device child `(short_addr, addr_mgr_idx, rx_on_when_idle)`
    /// for Z-Stack `EX_DEVICE_LIST` (`0x0003`) backup export, where `addr_mgr_idx` matches the
    /// device's position in [`Self::export_device_entries`].
    pub fn export_direct_end_device_entry(&mut self, index: usize) -> Option<(u16, u16, bool)> {
        if index >= self.end_device_children.len() {
            return None;
        }
        self.refresh_export_order();
        let (short_addr, ami_idx) = *self.sorted_direct_ed_entries.get(index)?;
        let rx_on_when_idle = !self.sleepy_neighbors.contains(&short_addr);
        Some((short_addr, ami_idx, rx_on_when_idle))
    }

    /// Export all per-device incoming NWK security frame counters `(source_ieee, frame_counter)`
    /// for NV persistence across coordinator restarts (sorted by IEEE address).
    pub fn export_incoming_frame_counters(&self) -> Vec<(u64, u32)> {
        let out: Vec<(u64, u32)> = self
            .devices
            .iter()
            .filter(|(_, rec)| rec.has_nwk_fc())
            .map(|(&ieee, rec)| (ieee, rec.incoming_nwk_fc))
            .collect();
        debug_assert!(out.windows(2).all(|w| w[0].0 < w[1].0));
        out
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
        let out: Vec<(u64, u32)> = self
            .devices
            .iter()
            .filter(|(_, rec)| rec.has_aps_fc())
            .map(|(&ieee, rec)| (ieee, rec.incoming_aps_fc))
            .collect();
        debug_assert!(out.windows(2).all(|w| w[0].0 < w[1].0));
        out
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

    /// Export a versioned [`CoordinatorSnapshot`] of all persistent coordinator state and device
    /// table entries (sorted by IEEE address) for NV storage.
    pub fn export_snapshot(&self) -> CoordinatorSnapshot {
        let devices: Vec<DeviceSnapshotEntry> = self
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
        debug_assert!(devices.windows(2).all(|w| w[0].ieee_addr < w[1].ieee_addr));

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
        self.clear_previous_network_key();
        self.pending_tclk_keys.clear();
        self.pending_join_timeouts.clear();
        self.pending_tclk_cmd_retries.clear();
        self.pending_tunnel_retries.clear();
        self.last_confirm_keys.clear();
        for slot in self.aps_frag_slots.iter_mut() {
            slot.clear();
        }
        self.child_keepalive_received.clear();
        for slot in self.tclk_cipher_cache.iter_mut() {
            *slot = None;
        }
        self.tclk_cipher_cache_next = 0;

        let safe_nwk_fc = snap.outgoing_nwk_fc.saturating_add(SNAPSHOT_FC_SAFETY_JUMP);
        let safe_aps_fc = snap.outgoing_aps_fc.saturating_add(SNAPSHOT_FC_SAFETY_JUMP);
        self.nwk_frame_counter = self.nwk_frame_counter.max(safe_nwk_fc);
        self.aps_frame_counter = self.aps_frame_counter.max(safe_aps_fc);
        for dev in snap.devices.iter().take(MAX_DEVICES) {
            if !self.devices.contains_key(&dev.ieee_addr) && self.devices.len() >= MAX_DEVICES {
                continue;
            }
            let has_valid_short =
                dev.short_addr != COORDINATOR_SHORT_ADDR && dev.short_addr < 0xFFF8;
            if has_valid_short {
                self.bind_short_to_ieee_inner(dev.short_addr, dev.ieee_addr, true, false);
            }
            let dev_has_nwk_fc = dev.has_nwk_fc || dev.incoming_nwk_fc > 0;
            let dev_has_aps_fc = dev.has_aps_fc || dev.incoming_aps_fc > 0;
            if dev_has_nwk_fc || dev_has_aps_fc || dev.link_key.is_some() || has_valid_short {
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
            if dev.is_end_device && has_valid_short {
                self.add_end_device_child(dev.ieee_addr);
                self.child_keepalive_received.remove(&dev.ieee_addr);
                self.source_routes.remove(dev.short_addr);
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
