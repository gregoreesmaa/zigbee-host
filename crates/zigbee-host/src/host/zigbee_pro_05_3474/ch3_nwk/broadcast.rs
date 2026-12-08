//! Zigbee PRO Network Layer Broadcasts & BTT Helpers (`05-3474-23` §3.6.6 / R21 §3.6.5, `specs/INDEX.md` #1):
//! - Incoming multi-hop NWK broadcast relay (`radius > 1` -> `radius - 1`) and 9 s incoming BTT
//!   deduplication keyed on `(src_addr, nwk_seq)` (`05-3474-23` §3.6.6 pp. 392–395, Table 3-81).
//! - `NWK_BROADCAST_ALL (0xFFFF)` MAC-unicast buffering into `indirect_tx_queue` for direct sleepy
//!   end-device children (`05-3474-23` §3.6.6 pp. 394–395, items 1a–1c).
//! - APS broadcast enqueueing, Permit-Join ZDO broadcast, and encrypted NWK broadcast Spinel builder.

use alloc::vec::Vec;

use ieee802154_core::frame::{Addr, MAX_PSDU_LEN};

use crate::aps_zcl::{
    build_zdo_mgmt_permit_joining_req, ApsDeliveryMode, ApsHeader,
    ZDO_CLUSTER_MGMT_PERMIT_JOINING_REQ,
};
use crate::host::{
    HostError, ZigbeeHost, COORDINATOR_SHORT_ADDR, MAC_BROADCAST_ADDR, MAX_INDIRECT_TX_DEVICES,
};
use crate::nwk::{
    encrypt_nwk_frame_into, DeviceType, NwkAuxSecHeader, NwkDiscoverRoute, NwkFrameControl,
    NwkHeader, NWK_BROADCAST_ALL, NWK_BROADCAST_ROUTERS, NWK_BROADCAST_RX_ON_IDLE,
    NWK_CMD_LINK_STATUS, NWK_CMD_ROUTE_REQUEST,
};
use crate::storm_shaper::{BroadcastTx, BTT_WINDOW_US};

/// Maximum concurrent entries in the incoming Broadcast Transaction Table (`05-3474-23` Table 3-81).
pub(in crate::host) const MAX_INCOMING_BTT_ENTRIES: usize = 32;

/// Maximum concurrent incoming BTT entries held by a single `src_addr` (`6`), preventing one
/// noisy or compromised sender from exhausting all 32 BTT slots and blackholing other sources.
pub(in crate::host) const MAX_INCOMING_BTT_PER_SRC: usize = 6;

/// Maximum concurrent incoming BTT entries held by untrusted (unknown & unbound) senders while
/// Permit-Join is open (`4`), preventing fabricated `aux.source_ieee` floods from exhausting BTT.
pub(in crate::host) const MAX_INCOMING_BTT_UNTRUSTED: usize = 4;

/// Single Broadcast Transaction Record (`05-3474-23` §3.6.6 Table 3-81, p. 394).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct IncomingBttEntry {
    src_addr: u16,
    auth_src_ieee: u64,
    seq_num: u8,
    inserted_at_us: u64,
    trusted: bool,
}

/// Incoming NWK Broadcast Transaction Table (BTT) keyed on `(src_addr, seq_num)` with
/// `nwkNetworkBroadcastDeliveryTime` (`9 s` = [`BTT_WINDOW_US`]) expiry (`05-3474-23` §3.6.6 p. 394).
#[derive(Clone, Debug, Default)]
pub(in crate::host) struct IncomingBtt {
    entries: Vec<IncomingBttEntry>,
}

impl IncomingBtt {
    pub(in crate::host) fn new() -> Self {
        Self {
            entries: Vec::new(),
        }
    }

    /// Prune expired BTRs and record `(src_addr, seq_num)` at `now_us`.
    ///
    /// Returns `true` if this is a brand-new broadcast transaction, or `false` if it is a
    /// duplicate within `BTT_WINDOW_US` (9 s) or if the BTT is full (`05-3474-23` §3.6.6 p. 394).
    pub(in crate::host) fn record(
        &mut self,
        src_addr: u16,
        auth_src_ieee: u64,
        seq_num: u8,
        trusted: bool,
        now_us: u64,
    ) -> bool {
        self.entries
            .retain(|e| now_us.saturating_sub(e.inserted_at_us) < BTT_WINDOW_US);
        if self
            .entries
            .iter()
            .any(|e| e.src_addr == src_addr && e.seq_num == seq_num)
        {
            return false;
        }
        let src_count = self
            .entries
            .iter()
            .filter(|e| e.src_addr == src_addr)
            .count();
        let ieee_count = self
            .entries
            .iter()
            .filter(|e| e.auth_src_ieee == auth_src_ieee)
            .count();
        if src_count >= MAX_INCOMING_BTT_PER_SRC || ieee_count >= MAX_INCOMING_BTT_PER_SRC {
            return false;
        }
        if !trusted {
            let untrusted_count = self.entries.iter().filter(|e| !e.trusted).count();
            if untrusted_count >= MAX_INCOMING_BTT_UNTRUSTED
                || self.entries.len() >= MAX_INCOMING_BTT_ENTRIES
            {
                return false;
            }
        } else if self.entries.len() >= MAX_INCOMING_BTT_ENTRIES {
            let evict_idx = self
                .entries
                .iter()
                .enumerate()
                .filter(|(_, e)| !e.trusted)
                .min_by_key(|(_, e)| e.inserted_at_us)
                .map(|(idx, _)| idx);
            if let Some(idx) = evict_idx {
                self.entries.remove(idx);
            } else {
                return false;
            }
        }
        self.entries.push(IncomingBttEntry {
            src_addr,
            auth_src_ieee,
            seq_num,
            inserted_at_us: now_us,
            trusted,
        });
        true
    }
}

/// Return `true` iff `dst_addr` is a NWK broadcast destination that matches a Zigbee Coordinator
/// (`05-3474-23` §3.6.6 Table 3-80, p. 392: `0xFFFF`, `0xFFFD`, `0xFFFC`).
#[inline]
pub(in crate::host) const fn is_coordinator_broadcast_dst(dst_addr: u16) -> bool {
    matches!(
        dst_addr,
        NWK_BROADCAST_ALL | NWK_BROADCAST_RX_ON_IDLE | NWK_BROADCAST_ROUTERS
    )
}

impl ZigbeeHost {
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

    /// Buffer an encrypted `NWK_BROADCAST_ALL (0xFFFF)` frame into `indirect_tx_queue` as a MAC
    /// unicast (`ack_request = true`) for every direct sleepy end-device child except `nwk_src`
    /// (`05-3474-23` §3.6.6 pp. 394–395, items 1a–1c).
    pub(in crate::host) fn buffer_broadcast_for_sleepy_children(
        &mut self,
        nwk_src: u16,
        encrypted_nwk_bytes: &[u8],
        now_us: u64,
    ) {
        if self.sleepy_neighbors.is_empty() {
            return;
        }
        let mut targets = [0u16; MAX_INDIRECT_TX_DEVICES];
        let mut count = 0usize;
        for &short_addr in &self.sleepy_neighbors {
            if short_addr != nwk_src
                && self.is_sleepy_direct_neighbor(short_addr)
                && self.short_to_ieee.contains_key(&short_addr)
                && count < targets.len()
            {
                targets[count] = short_addr;
                count += 1;
            }
        }
        for &child_short in &targets[..count] {
            if let Some(&child_ieee) = self.short_to_ieee.get(&child_short) {
                if let Ok(frame) = self.wrap_mac_data_spinel(child_short, true, encrypted_nwk_bytes)
                {
                    self.enqueue_indirect_broadcast_spinel_for_ieee(child_ieee, frame, now_us);
                }
            }
        }
    }

    pub(in crate::host) fn collect_expected_passive_ack_relayers(
        &self,
        exclude_short: Option<u16>,
    ) -> Vec<u16> {
        self.neighbors
            .iter()
            .filter(|n| {
                n.device_type == DeviceType::Router
                    && n.outgoing_cost > 0
                    && n.short_addr != COORDINATOR_SHORT_ADDR
                    && n.short_addr < 0xFFF8
                    && Some(n.short_addr) != exclude_short
            })
            .map(|n| n.short_addr)
            .collect()
    }

    /// Encrypt `nwk_hdr` + `nwk_payload` with a fresh NWK frame counter and current network key,
    /// then wrap into a MAC broadcast Spinel frame in `out`.
    pub(in crate::host) fn encrypt_and_wrap_broadcast_spinel_into(
        &mut self,
        nwk_hdr: &NwkHeader,
        nwk_payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        let aux = NwkAuxSecHeader::network_key(
            self.alloc_nwk_frame_counter()?,
            self.config.ext_addr,
            self.config.network_key_seq_num,
        );
        let mut nwk_buf = [0u8; MAX_PSDU_LEN];
        let nwk_len =
            encrypt_nwk_frame_into(nwk_hdr, &aux, nwk_payload, &self.nwk_cipher, &mut nwk_buf)?;
        self.wrap_mac_data_spinel_into(MAC_BROADCAST_ADDR, false, &nwk_buf[..nwk_len], out)
    }

    pub(in crate::host) fn register_pending_passive_ack(
        &mut self,
        nwk_hdr: NwkHeader,
        nwk_payload: Vec<u8>,
        expected_relayers: Vec<u16>,
        now_us: u64,
    ) {
        if self.config.passive_ack_retries == 0 || expected_relayers.is_empty() {
            return;
        }
        if self.pending_passive_acks.len() >= crate::storm_shaper::BTT_MAX_ACTIVE {
            self.pending_passive_acks.remove(0);
        }
        self.pending_passive_acks
            .push(crate::host::PendingBroadcastPassiveAck {
                nwk_hdr,
                nwk_payload,
                expected_relayers,
                retries_left: self.config.passive_ack_retries,
                next_retry_us: now_us.saturating_add(crate::nwk::NWK_PASSIVE_ACK_TIMEOUT_US),
            });
    }

    /// Process an incoming NWK broadcast (`0xFFFF`, `0xFFFD`, `0xFFFC`) against the 9 s incoming
    /// BTT, relaying once with `radius - 1` when `radius > 1` and buffering `0xFFFF` for direct
    /// sleepy children (`05-3474-23` §3.6.6 pp. 392–395 & §3.3.1.1.8 p. 291).
    ///
    /// Returns `Ok(true)` if the broadcast is new and should be delivered locally, or `Ok(false)`
    /// if it is a duplicate (or BTT full) and MUST be dropped.
    pub(in crate::host) fn handle_incoming_broadcast(
        &mut self,
        nwk_header: &NwkHeader,
        mac_src: Addr,
        auth_src_ieee: u64,
        nwk_payload: &[u8],
        auth_src_trusted: bool,
        now_us: u64,
    ) -> Result<bool, HostError> {
        if !self.incoming_btt.record(
            nwk_header.src_addr,
            auth_src_ieee,
            nwk_header.seq_num,
            auth_src_trusted,
            now_us,
        ) {
            return Ok(false);
        }
        if auth_src_trusted && nwk_header.radius > 1 {
            let mut relay_hdr = nwk_header.clone();
            relay_hdr.radius -= 1;
            relay_hdr.frame_ctrl.discover_route = NwkDiscoverRoute::Suppress;
            relay_hdr.frame_ctrl.source_route = false;
            relay_hdr.frame_ctrl.end_device_initiator = false;
            relay_hdr.source_route = None;
            // Zigbee PRO `05-3474-23` §3.6.6: delay relayed broadcast by pseudo-random
            // jitter in `0..=64_000` us (`nwkcMaxBroadcastJitter`). Encrypt at TX time so
            // the NWK frame counter is always fresh relative to any intervening coordinator TX.
            let jitter_us = ((u64::from(nwk_header.src_addr)
                ^ (u64::from(nwk_header.seq_num) << 8)
                ^ (now_us & 0xFFFF))
                .wrapping_mul(2_654_435_761))
                % 64_001;
            let exclude_mac_src = match mac_src {
                Addr::Short(s) => Some(s),
                Addr::Extended(e) => self.ieee_to_short(e),
                Addr::None => None,
            };
            let passive_ack = relay_hdr.radius > 1;
            let mut expected_relayers = if passive_ack && self.config.passive_ack_retries > 0 {
                self.collect_expected_passive_ack_relayers(exclude_mac_src)
            } else {
                Vec::new()
            };
            expected_relayers.retain(|&s| s != nwk_header.src_addr);
            if nwk_header.dst_addr == NWK_BROADCAST_ALL && !self.sleepy_neighbors.is_empty() {
                let nwk_fc = self.alloc_nwk_frame_counter()?;
                let relay_aux = NwkAuxSecHeader::network_key(
                    nwk_fc,
                    self.config.ext_addr,
                    self.config.network_key_seq_num,
                );
                let mut nwk_buf = [0u8; MAX_PSDU_LEN];
                let nwk_len = encrypt_nwk_frame_into(
                    &relay_hdr,
                    &relay_aux,
                    nwk_payload,
                    &self.nwk_cipher,
                    &mut nwk_buf,
                )?;
                self.buffer_broadcast_for_sleepy_children(
                    nwk_header.src_addr,
                    &nwk_buf[..nwk_len],
                    now_us,
                );
            }
            if self.delayed_broadcast_relays.len() >= crate::storm_shaper::BTT_MAX_ACTIVE {
                self.delayed_broadcast_relays.remove(0);
            }
            self.delayed_broadcast_relays
                .push(crate::host::DelayedBroadcastRelay {
                    nwk_hdr: relay_hdr,
                    nwk_payload: nwk_payload.to_vec(),
                    due_us: now_us.saturating_add(jitter_us),
                    passive_ack,
                    expected_relayers,
                });
        }
        Ok(true)
    }

    #[inline(never)]
    pub(in crate::host) fn build_broadcast_parts_spinel_into(
        &mut self,
        dst_addr: u16,
        radius: u8,
        is_nwk_command: bool,
        payload: &[u8],
        now_us: u64,
        record_passive_ack: bool,
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        let mut nwk_fcf = if is_nwk_command {
            NwkFrameControl::command_secured()
        } else {
            NwkFrameControl::data_secured()
        };
        nwk_fcf.discover_route = NwkDiscoverRoute::Suppress;
        nwk_fcf.src_ieee = is_nwk_command;
        let nwk_hdr = NwkHeader {
            frame_ctrl: nwk_fcf,
            dst_addr,
            src_addr: COORDINATOR_SHORT_ADDR,
            radius: if radius == 0 { 30 } else { radius },
            seq_num: self.alloc_nwk_seq(),
            dst_ieee: None,
            src_ieee: is_nwk_command.then_some(self.config.ext_addr),
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(
            self.alloc_nwk_frame_counter()?,
            self.config.ext_addr,
            self.config.network_key_seq_num,
        );
        let mut nwk_buf = [0u8; MAX_PSDU_LEN];
        let nwk_len =
            encrypt_nwk_frame_into(&nwk_hdr, &aux, payload, &self.nwk_cipher, &mut nwk_buf)?;
        if dst_addr == NWK_BROADCAST_ALL {
            self.buffer_broadcast_for_sleepy_children(
                COORDINATOR_SHORT_ADDR,
                &nwk_buf[..nwk_len],
                now_us,
            );
        }
        let spinel_len =
            self.wrap_mac_data_spinel_into(MAC_BROADCAST_ADDR, false, &nwk_buf[..nwk_len], out)?;
        // Zigbee PRO 05-3474-23 §3.6.6: passive-ACK only applies to multi-hop broadcasts
        // (radius > 1); single-hop broadcasts like Link Status (radius == 1) and dedicated
        // NWK commands (Link Status / Route Request) are never passive-ACK retried.
        let is_dedicated_nwk_cmd = is_nwk_command
            && matches!(
                payload.first(),
                Some(&NWK_CMD_LINK_STATUS | &NWK_CMD_ROUTE_REQUEST)
            );
        if record_passive_ack
            && self.config.passive_ack_retries > 0
            && dst_addr >= 0xFFF8
            && nwk_hdr.radius > 1
            && !is_dedicated_nwk_cmd
        {
            let expected_relayers = self.collect_expected_passive_ack_relayers(None);
            if !expected_relayers.is_empty() {
                self.register_pending_passive_ack(
                    nwk_hdr,
                    payload.to_vec(),
                    expected_relayers,
                    now_us,
                );
            }
        }
        Ok(spinel_len)
    }

    #[inline(never)]
    pub(in crate::host) fn build_broadcast_spinel_into(
        &mut self,
        bcast: &BroadcastTx,
        now_us: u64,
        record_passive_ack: bool,
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        self.build_broadcast_parts_spinel_into(
            bcast.dst_addr,
            bcast.radius,
            bcast.is_nwk_command,
            &bcast.payload,
            now_us,
            record_passive_ack,
            out,
        )
    }

    /// Record an overheard neighbor router rebroadcast for `(src_addr, nwk_seq)` and cancel
    /// pending §3.6.6 passive-ACK retries once all expected router neighbors have rebroadcast.
    pub(in crate::host) fn cancel_broadcast_passive_ack(
        &mut self,
        src_addr: u16,
        nwk_seq: u8,
        relayer_short: u16,
    ) {
        self.pending_passive_acks.retain_mut(|p| {
            if p.nwk_hdr.src_addr == src_addr && p.nwk_hdr.seq_num == nwk_seq {
                p.expected_relayers.retain(|&s| s != relayer_short);
                !p.expected_relayers.is_empty()
            } else {
                true
            }
        });
        for d in &mut self.delayed_broadcast_relays {
            if d.nwk_hdr.src_addr == src_addr && d.nwk_hdr.seq_num == nwk_seq {
                d.expected_relayers.retain(|&s| s != relayer_short);
            }
        }
    }
}
