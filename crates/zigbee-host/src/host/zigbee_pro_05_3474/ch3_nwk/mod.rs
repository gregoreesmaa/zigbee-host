//! Zigbee PRO Network Layer (NWK) (`05-3474-23` §3.2–3.4, `specs/INDEX.md` #1):
//! - NWK RX decryption, replay checking, multi-hop forwarding, and NWK command dispatch.
//! - `NWK Leave`, secured and unsecured (Trust Center) `Rejoin Request` / `Rejoin Response`.
//! - Outbound NWK data & command Spinel frame builders.
//! - Submodules: `routing` (§3.6.3), `broadcast` (§3.6.5), `child_aging` (§3.6.11).

pub(in crate::host) mod broadcast;
pub(in crate::host) mod child_aging;
pub(in crate::host) mod routing;

use alloc::vec::Vec;

use ieee802154_core::frame::{Addr, FrameError, FrameType, ParsedFrame, MAX_PSDU_LEN};
use zeroize::Zeroizing;

use self::routing::lqi_to_link_cost;
use crate::aps_zcl::{
    build_transport_key_aps, build_transport_key_aps_with_cipher, ApsFrameType, ApsHeader,
    TransportKeyCommand, PROFILE_ZDO, ZDO_DEVICE_ANNCE, ZDO_NODE_DESC_REQ,
};
use crate::host::bdb_13_0402::sec10_tclk::DIAG_DEV_LEAVE;
use crate::host::{
    HostError, HostEvent, RxApsMeta, ZigbeeHost, COORDINATOR_SHORT_ADDR, DEV_FLAG_HAS_NWK_FC,
    DEV_FLAG_SENT_EXT_NONCE, MAC_ASSOC_STATUS_PAN_ACCESS_DENIED, MAC_ASSOC_STATUS_PAN_AT_CAPACITY,
    MAC_ASSOC_STATUS_SUCCESS, MAC_BROADCAST_ADDR, MAC_TRANSACTION_PERSISTENCE_TIME_US,
    MAX_DENIED_ASSOC_INDIRECT_DEVICES, MAX_DENIED_INDIRECT_TX_PER_DEVICE, MAX_DEVICES,
    MAX_INDIRECT_TX_DEVICES, MAX_INDIRECT_TX_PER_DEVICE, MAX_PENDING_REJOIN_SLEEPY,
    MAX_PENDING_TC_REJOIN_FC_RESET, PENDING_REJOIN_SLEEPY_TTL_US,
    PENDING_TC_REJOIN_FC_RESET_TTL_US, UNSECURED_REJOIN_CLOSED_GLOBAL_MAX_PER_SEC,
    UNSECURED_REJOIN_CLOSED_PER_IEEE_COOLDOWN_US, UNSECURED_REJOIN_COOLDOWN_CAP,
    UNSECURED_REJOIN_GLOBAL_MAX_PER_SEC, UNSECURED_REJOIN_GLOBAL_WINDOW_US,
    UNSECURED_REJOIN_PER_IEEE_COOLDOWN_US,
};
use crate::nwk::{
    build_leave_cmd, build_network_status_cmd, build_network_update_cmd, build_rejoin_response_cmd,
    decrypt_nwk_frame_into, encrypt_nwk_frame_into, encrypt_nwk_frame_with_relays_into,
    encrypt_nwk_frame_with_relays_parts_into, parse_leave_cmd, parse_network_report_cmd,
    parse_rejoin_request_cmd, DeviceType, LeaveCmd, NeighborEntry, NetworkStatusCmd,
    NetworkUpdateCmd, NwkAuxSecHeader, NwkDiscoverRoute, NwkError, NwkFrameControl, NwkFrameType,
    NwkHeader, RejoinResponseCmd, ZigbeeKeyType, MAX_SOURCE_ROUTE_HOPS, NWK_BROADCAST_ALL,
    NWK_CMD_END_DEVICE_TIMEOUT_REQ, NWK_CMD_LEAVE, NWK_CMD_LINK_STATUS, NWK_CMD_NETWORK_REPORT,
    NWK_CMD_NETWORK_STATUS, NWK_CMD_REJOIN_REQUEST, NWK_CMD_ROUTE_RECORD, NWK_CMD_ROUTE_REPLY,
    NWK_CMD_ROUTE_REQUEST, NWK_REPORT_TYPE_PAN_ID_CONFLICT, NWK_STATUS_LINK_FAILURE,
    NWK_STATUS_SOURCE_ROUTE_FAILURE, NWK_UPDATE_TYPE_PAN_ID_UPDATE,
};

impl ZigbeeHost {
    /// Process an incoming IEEE 802.15.4 Data frame carrying a Zigbee PRO NWK frame
    /// (`05-3474-23` §3.2–3.4), dispatching NWK commands or handing off to APS (`ch2_aps`).
    #[allow(clippy::too_many_arguments)]
    pub(in crate::host) fn handle_nwk_data_frame_rx(
        &mut self,
        mac: &ParsedFrame<'_>,
        rx_lqi: Option<u8>,
        incoming_cost: u8,
        lqi: u8,
        now_us: u64,
        capture_meta: bool,
        raw_zcl_only: bool,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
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
        let fallback_ieee = match mac.prefix.src_addr {
            Addr::Extended(e) => Some(e),
            Addr::Short(s) => self.short_to_ieee.get(&s).copied(),
            Addr::None => None,
        };
        let mut plaintext = Zeroizing::new([0u8; MAX_PSDU_LEN]);
        // Fast pre-decrypt drop of echoed coordinator NWK broadcasts/frames:
        // NWK FCF bit 9 = security enabled, bytes 2..4 = nwk_dst, bytes 4..6 = nwk_src, byte 7 = nwk_seq.
        // Intercept neighbor router rebroadcasts of coordinator-originated broadcasts BEFORE dropping
        // so §3.6.6 passive-ACK cancels retries, reusing `plaintext` (non-coordinator broadcasts are
        // handled after main decrypt + replay-FC verification to avoid double AES-CCM* decrypt).
        if mac.payload.len() >= 8 {
            let nwk_fcf = u16::from_le_bytes([mac.payload[0], mac.payload[1]]);
            let nwk_dst = u16::from_le_bytes([mac.payload[2], mac.payload[3]]);
            let nwk_src = u16::from_le_bytes([mac.payload[4], mac.payload[5]]);
            let nwk_seq = mac.payload[7];
            if (nwk_fcf & (1 << 9)) != 0 && nwk_src == COORDINATOR_SHORT_ADDR {
                if nwk_dst >= 0xFFF8
                    && !self.pending_passive_acks.is_empty()
                    && mac.prefix.src_addr != Addr::Short(COORDINATOR_SHORT_ADDR)
                    && mac.prefix.src_addr != Addr::Extended(self.config.ext_addr)
                    && self
                        .pending_passive_acks
                        .iter()
                        .any(|p| p.nwk_hdr.src_addr == nwk_src && p.nwk_hdr.seq_num == nwk_seq)
                {
                    if let Ok((_, Some(aux), _)) = decrypt_nwk_frame_into(
                        mac.payload,
                        &self.nwk_cipher,
                        fallback_ieee,
                        &mut plaintext,
                    ) {
                        if let Some(relayer_ieee) = aux.source_ieee.or(fallback_ieee) {
                            let fc_ok = self.devices.get(&relayer_ieee).is_none_or(|rec| {
                                !rec.has_nwk_fc() || aux.frame_counter > rec.incoming_nwk_fc
                            });
                            if relayer_ieee != self.config.ext_addr
                                && aux.key_seq_num == Some(self.config.network_key_seq_num)
                                && fc_ok
                            {
                                let relayer_short = match mac.prefix.src_addr {
                                    Addr::Short(s)
                                        if !self
                                            .short_to_ieee
                                            .get(&s)
                                            .is_some_and(|&e| e != relayer_ieee) =>
                                    {
                                        Some(s)
                                    }
                                    Addr::Extended(e) if e == relayer_ieee => self.ieee_to_short(e),
                                    _ => None,
                                }
                                .or_else(|| self.ieee_to_short(relayer_ieee));
                                if let Some(relayer_short) = relayer_short {
                                    self.cancel_broadcast_passive_ack(
                                        nwk_src,
                                        nwk_seq,
                                        relayer_short,
                                    );
                                }
                            }
                        }
                    }
                }
                return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
            }
        }
        let mut used_prev_nwk_key = false;
        let (nwk_header, aux_sec, payload_len) = match decrypt_nwk_frame_into(
            mac.payload,
            &self.nwk_cipher,
            fallback_ieee,
            &mut plaintext,
        ) {
            Ok(ok) => ok,
            Err(err) => {
                // Zigbee PRO `05-3474-23` §4.7.3.12.6 (p. 523): during network key rotation,
                // accept incoming frames encrypted with the previous network key without
                // ever using the old key for outbound transmissions.
                if let Some((prev_seq, _, ref prev_cipher)) = self.prev_network_key.as_deref() {
                    match decrypt_nwk_frame_into(
                        mac.payload,
                        prev_cipher,
                        fallback_ieee,
                        &mut plaintext,
                    ) {
                        Ok((hdr, Some(aux), len))
                            if hdr.frame_ctrl.security
                                && aux.key_type == ZigbeeKeyType::NetworkKey
                                && aux.key_seq_num == Some(*prev_seq) =>
                        {
                            used_prev_nwk_key = true;
                            (hdr, Some(aux), len)
                        }
                        _ => return Err(err.into()),
                    }
                } else {
                    return Err(err.into());
                }
            }
        };
        let nwk_payload = &plaintext[..payload_len];

        if !nwk_header.frame_ctrl.security {
            // EDGE-CASE: COTS Trust Center Rejoin sends unsecured NWK Rejoin Request
            // (0x06) without NWK-layer security so a device that lost or rotated its
            // NWK key can recover it via APS-encrypted Transport-Key. Reject every other
            // unsecured NWK frame immediately with SecurityNotEnabled.
            if nwk_header.frame_ctrl.frame_type == NwkFrameType::Command
                && nwk_payload.first() == Some(&NWK_CMD_REJOIN_REQUEST)
            {
                return self.handle_unsecured_nwk_rejoin_request_rx(
                    &nwk_header,
                    mac.prefix.src_addr,
                    fallback_ieee,
                    nwk_payload,
                    incoming_cost,
                    lqi,
                    now_us,
                );
            }
            return Err(HostError::Nwk(NwkError::SecurityNotEnabled));
        }
        let aux = aux_sec.ok_or(HostError::Nwk(NwkError::SecurityNotEnabled))?;
        if aux.key_type != ZigbeeKeyType::NetworkKey {
            return Err(HostError::Nwk(NwkError::InvalidKeyType(aux.key_type as u8)));
        }
        if !used_prev_nwk_key && aux.key_seq_num != Some(self.config.network_key_seq_num) {
            return Err(HostError::Nwk(NwkError::InvalidKeySeqNum(
                aux.key_seq_num.unwrap_or(0),
            )));
        }
        let auth_src_ieee = aux
            .source_ieee
            .or(fallback_ieee)
            .or(nwk_header.src_ieee)
            .ok_or(HostError::Nwk(NwkError::MissingSourceIeee))?;
        if auth_src_ieee == 0 || auth_src_ieee == u64::MAX || auth_src_ieee == self.config.ext_addr
        {
            return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
        }
        let permit_join_open = self.is_permit_join_open(now_us);
        let auth_src_was_known = self.is_known_joined_device(auth_src_ieee);
        let auth_src_was_bound =
            self.short_to_ieee.get(&nwk_header.src_addr) == Some(&auth_src_ieee);
        let nwk_src_was_known = nwk_header.src_ieee.is_some_and(|ieee| {
            self.devices
                .get(&ieee)
                .is_some_and(|rec| rec.short_opt().is_some() || rec.link_key.is_some())
                || self.short_to_ieee.get(&nwk_header.src_addr) == Some(&ieee)
        });
        let is_direct_from_auth_src = mac.prefix.src_addr == Addr::Short(nwk_header.src_addr)
            || mac.prefix.src_addr == Addr::Extended(auth_src_ieee);
        let mut deferred_nwk_fc: Option<(u64, u32)> = None;
        let mut is_read_only_node_desc_req = false;
        let mut is_read_only_ed_timeout_req = false;
        let mut had_pending_tc_rejoin = false;
        if used_prev_nwk_key {
            if let Some(&prev_fc) = self.prev_nwk_incoming_fc.get(&auth_src_ieee) {
                if aux.frame_counter <= prev_fc {
                    // Enforce strict monotonicity under the previous network key sequence number
                    // during rotation transition so captured old-key frames cannot be replayed.
                    return Err(HostError::Nwk(NwkError::ReplayDetected));
                }
            } else if self.prev_nwk_incoming_fc.len() >= MAX_DEVICES {
                return Err(HostError::Nwk(NwkError::ReplayDetected));
            }
            self.prev_nwk_incoming_fc
                .insert(auth_src_ieee, aux.frame_counter);
        } else {
            let pending_reset_entry = self
                .pending_tc_rejoin_fc_reset
                .get(&auth_src_ieee)
                .copied()
                .filter(|e| now_us.saturating_sub(e.ts_us) <= PENDING_TC_REJOIN_FC_RESET_TTL_US);
            let pending_reset_valid = pending_reset_entry.is_some();
            let pending_reset_allows_fc = pending_reset_entry.is_some_and(|e| e.allow_fc_reset);
            let Some(rec) =
                self.ensure_device_entry_mut_with_policy(auth_src_ieee, permit_join_open)
            else {
                return Err(HostError::Nwk(NwkError::ReplayDetected));
            };
            let had_fc = rec.has_nwk_fc();
            let prev_fc = rec.incoming_nwk_fc;
            if had_fc && aux.frame_counter <= prev_fc {
                // S11-1/S11-2: Never re-anchor `incoming_nwk_fc` on arbitrary NWK-only Data/ZCL
                // frames or multi-hop frames. Only defer re-anchoring for 1-hop APS Command frames
                // originated by `auth_src_ieee` and addressed to the coordinator so key possession
                // can be proven via APS security (with strictly increasing APS FC) or a verified
                // `Verify-Key` handshake.
                let is_candidate_aps_cmd = pending_reset_allows_fc
                    && is_direct_from_auth_src
                    && nwk_header.frame_ctrl.frame_type == NwkFrameType::Data
                    && nwk_header.dst_addr == COORDINATOR_SHORT_ADDR
                    && ApsHeader::parse(nwk_payload).is_ok_and(|(aps, _)| {
                        aps.frame_type == ApsFrameType::Command
                            && (aps.security || self.has_active_pending_tclk(auth_src_ieee, now_us))
                    });
                is_read_only_node_desc_req = pending_reset_allows_fc
                    && is_direct_from_auth_src
                    && (permit_join_open
                        || self
                            .pending_join_timeouts
                            .get(&auth_src_ieee)
                            .is_some_and(|p| {
                                now_us < p.deadline_us && p.device_short == nwk_header.src_addr
                            }))
                    && nwk_header.frame_ctrl.frame_type == NwkFrameType::Data
                    && nwk_header.dst_addr == COORDINATOR_SHORT_ADDR
                    && ApsHeader::parse(nwk_payload).is_ok_and(|(aps, _)| {
                        aps.frame_type == ApsFrameType::Data
                            && aps.dst_endpoint == Some(0)
                            && aps.profile_id == Some(PROFILE_ZDO)
                            && aps.cluster_id == Some(ZDO_NODE_DESC_REQ)
                    });
                is_read_only_ed_timeout_req = pending_reset_allows_fc
                    && is_direct_from_auth_src
                    && self
                        .pending_join_timeouts
                        .get(&auth_src_ieee)
                        .is_some_and(|p| {
                            now_us < p.deadline_us
                                && p.device_short == nwk_header.src_addr
                                && p.parent_short == COORDINATOR_SHORT_ADDR
                                && p.is_direct_end_device
                        })
                    && nwk_header.frame_ctrl.frame_type == NwkFrameType::Command
                    && nwk_header.dst_addr == COORDINATOR_SHORT_ADDR
                    && nwk_payload.first() == Some(&NWK_CMD_END_DEVICE_TIMEOUT_REQ);
                if is_candidate_aps_cmd {
                    deferred_nwk_fc = Some((auth_src_ieee, aux.frame_counter));
                } else if is_read_only_node_desc_req || is_read_only_ed_timeout_req {
                    if let Some(entry) = self.pending_tc_rejoin_fc_reset.get_mut(&auth_src_ieee) {
                        if entry
                            .last_read_only_nwk_fc
                            .is_some_and(|last| aux.frame_counter <= last)
                        {
                            return Err(HostError::Nwk(NwkError::ReplayDetected));
                        }
                        entry.last_read_only_nwk_fc = Some(aux.frame_counter);
                    } else {
                        return Err(HostError::Nwk(NwkError::ReplayDetected));
                    }
                    // Allow read-only ZDO Node_Desc_req or NWK End_Device_Timeout_Req during an
                    // active factory-reset re-pairing window without re-anchoring `incoming_nwk_fc`
                    // (leaves `pending_tc_rejoin_fc_reset` armed for the subsequent TCLK exchange).
                } else {
                    // Zigbee PRO §4.3.1.2 & AES-CCM* nonce uniqueness: enforce strict
                    // monotonicity under the same key sequence number (reject u32::MAX -> 0 wrap).
                    return Err(HostError::Nwk(NwkError::ReplayDetected));
                }
            } else {
                rec.incoming_nwk_fc = aux.frame_counter;
                rec.flags |= DEV_FLAG_HAS_NWK_FC;
                if !had_fc || (aux.frame_counter >> 6) != (prev_fc >> 6) {
                    self.rx_fc_dirty = true;
                }
                if pending_reset_valid {
                    had_pending_tc_rejoin = is_direct_from_auth_src
                        && pending_reset_entry.is_some_and(|e| e.is_direct_rejoin);
                    let is_aps_cmd_to_coord = nwk_header.frame_ctrl.frame_type
                        == NwkFrameType::Data
                        && nwk_header.dst_addr == COORDINATOR_SHORT_ADDR
                        && ApsHeader::parse(nwk_payload)
                            .is_ok_and(|(aps, _)| aps.frame_type == ApsFrameType::Command);
                    let is_device_annce_with_tc_rejoin_rebind = pending_reset_entry
                        .is_some_and(|e| e.tc_rejoin_new_short.is_some())
                        && nwk_header.frame_ctrl.frame_type == NwkFrameType::Data
                        && ApsHeader::parse(nwk_payload).is_ok_and(|(aps, _)| {
                            aps.frame_type == ApsFrameType::Data
                                && aps.dst_endpoint == Some(0)
                                && aps.profile_id == Some(PROFILE_ZDO)
                                && aps.cluster_id == Some(ZDO_DEVICE_ANNCE)
                        });
                    if !is_aps_cmd_to_coord && !is_device_annce_with_tc_rejoin_rebind {
                        self.pending_tc_rejoin_fc_reset.remove(&auth_src_ieee);
                    }
                }
            }
        }

        let allow_nwk_side_effects = deferred_nwk_fc.is_none()
            && !is_read_only_node_desc_req
            && !is_read_only_ed_timeout_req;

        if allow_nwk_side_effects && !self.pending_tunnel_retries.is_empty() {
            self.clear_pending_tunnel_retry(auth_src_ieee);
            if let Some(nwk_ieee) = nwk_header.src_ieee {
                self.clear_pending_tunnel_retry(nwk_ieee);
            }
            if let Some(&bound_ieee) = self.short_to_ieee.get(&nwk_header.src_addr) {
                self.clear_pending_tunnel_retry(bound_ieee);
            }
        }

        if !used_prev_nwk_key
            && deferred_nwk_fc.is_none()
            && nwk_header.dst_addr >= 0xFFF8
            && (!self.pending_passive_acks.is_empty() || !self.delayed_broadcast_relays.is_empty())
            && mac.prefix.src_addr != Addr::Short(COORDINATOR_SHORT_ADDR)
            && mac.prefix.src_addr != Addr::Extended(self.config.ext_addr)
        {
            let relayer_short = match mac.prefix.src_addr {
                Addr::Short(s)
                    if !self
                        .short_to_ieee
                        .get(&s)
                        .is_some_and(|&e| e != auth_src_ieee) =>
                {
                    Some(s)
                }
                Addr::Extended(e) if e == auth_src_ieee => self.ieee_to_short(e),
                _ => None,
            }
            .or_else(|| self.ieee_to_short(auth_src_ieee));
            if let Some(relayer_short) = relayer_short {
                self.cancel_broadcast_passive_ack(
                    nwk_header.src_addr,
                    nwk_header.seq_num,
                    relayer_short,
                );
            }
        }

        let src_addr = nwk_header.src_addr;

        // S11-1: If an authenticated multi-hop NWK-secured frame (strict FC check passed) arrives
        // addressed to the coordinator, clear any stale `pending_rejoin_sleepy` marker so an
        // active multi-hop device self-heals immediately.
        if deferred_nwk_fc.is_none()
            && nwk_header.dst_addr == COORDINATOR_SHORT_ADDR
            && mac.prefix.src_addr != Addr::Short(src_addr)
            && mac.prefix.src_addr != Addr::Extended(auth_src_ieee)
        {
            if let Some(orig_ieee) = nwk_header
                .src_ieee
                .or_else(|| self.short_to_ieee.get(&src_addr).copied())
            {
                if self
                    .short_to_ieee
                    .get(&src_addr)
                    .is_none_or(|&bound| bound == orig_ieee)
                {
                    self.pending_rejoin_sleepy.remove(&orig_ieee);
                }
            }
        }

        // Zigbee PRO `05-3474-23` §3.3.1.1.8 (p. 291) & §3.6.2.2 (p. 373):
        // A 1-hop NWK frame with `end_device_initiator == true` (FCF bit 13) from a short address
        // NOT in `end_device_children` SHALL be dropped and trigger a direct-TX
        // `NWK Leave (request=1, rejoin=1, remove_children=0, radius=1)` so the orphaned End
        // Device immediately rejoins a valid parent.
        if allow_nwk_side_effects
            && nwk_header.frame_ctrl.end_device_initiator
            && mac.prefix.dst_addr != Addr::Short(MAC_BROADCAST_ADDR)
            && src_addr != COORDINATOR_SHORT_ADDR
            && src_addr < 0xFFF8
            && is_direct_from_auth_src
        {
            let is_exempt_cmd = nwk_header.frame_ctrl.frame_type == NwkFrameType::Command
                && matches!(
                    nwk_payload.first(),
                    Some(
                        &NWK_CMD_REJOIN_REQUEST | &NWK_CMD_LEAVE | &NWK_CMD_END_DEVICE_TIMEOUT_REQ
                    )
                );
            let is_rejoin_device_annce = had_pending_tc_rejoin
                && nwk_header.frame_ctrl.frame_type == NwkFrameType::Data
                && ApsHeader::parse(nwk_payload).is_ok_and(|(aps, _)| {
                    aps.frame_type == ApsFrameType::Data
                        && aps.dst_endpoint == Some(0)
                        && aps.profile_id == Some(PROFILE_ZDO)
                        && aps.cluster_id == Some(ZDO_DEVICE_ANNCE)
                });
            let has_pending_rejoin = self
                .pending_rejoin_sleepy
                .get(&auth_src_ieee)
                .is_some_and(|&ts| now_us.saturating_sub(ts) <= PENDING_REJOIN_SLEEPY_TTL_US)
                || self.pending_join_timeouts.get(&auth_src_ieee).is_some_and(|p| {
                    p.parent_short == COORDINATOR_SHORT_ADDR
                        && p.is_direct_end_device
                        && p.device_short == src_addr
                        && now_us < p.deadline_us
                });
            if !is_exempt_cmd && !has_pending_rejoin && !is_rejoin_device_annce {
                let is_known_child = self.end_device_children.contains(&auth_src_ieee)
                    || self
                        .short_to_ieee
                        .get(&src_addr)
                        .is_some_and(|ieee| self.end_device_children.contains(ieee));
                if !is_known_child {
                    let is_known_router = self
                        .neighbors
                        .get(src_addr)
                        .is_some_and(|n| n.device_type == DeviceType::Router);
                    if !is_known_router && self.can_send_orphan_leave(auth_src_ieee, now_us) {
                        if let Ok(frame) = self.build_encrypted_nwk_leave_request_spinel(
                            src_addr,
                            auth_src_ieee,
                            false,
                            true,
                        ) {
                            self.record_orphan_leave_sent(auth_src_ieee, now_us);
                            // Direct TX (`IndirectTx = FALSE`) per `05-3474-23` §3.6.2.2 p. 373.
                            self.push_immediate_tx(frame);
                        }
                    }
                    return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                }
            }
        }

        self.current_rx_mac_src_ok = !matches!(
            mac.prefix.src_addr,
            Addr::Short(s) if self.short_to_ieee.get(&s).is_some_and(|&e| e != auth_src_ieee)
        );

        if allow_nwk_side_effects
            && self.current_rx_mac_src_ok
            && src_addr != COORDINATOR_SHORT_ADDR
            && src_addr < 0xFFF8
            && mac.prefix.src_addr == Addr::Short(src_addr)
            && self.neighbors.get(src_addr).is_some()
        {
            if self
                .neighbors
                .get(src_addr)
                .is_some_and(|n| n.device_type == DeviceType::EndDevice)
                && self.end_device_children.contains(&auth_src_ieee)
            {
                self.child_keepalive_received.insert(auth_src_ieee);
            }
            // Per 05-3474-23 §3.6.4.4.2, neighbor `age` resets ONLY on Link Status (0x08),
            // not arbitrary data/command frames.
            self.neighbors.touch_activity_with_lqi(
                src_addr,
                now_us,
                rx_lqi.map(|l| (lqi_to_link_cost(l), l)),
            );
        }

        if !nwk_header.frame_ctrl.multicast
            && nwk_header.dst_addr != COORDINATOR_SHORT_ADDR
            && nwk_header.dst_addr < 0xFFF8
        {
            if nwk_header.frame_ctrl.frame_type == NwkFrameType::Command
                && nwk_payload.first() == Some(&NWK_CMD_ROUTE_REPLY)
            {
                return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
            }
            return self.forward_unicast_nwk_frame(
                &nwk_header,
                mac.prefix.src_addr,
                auth_src_ieee,
                nwk_payload,
                now_us,
            );
        } else if nwk_header.frame_ctrl.multicast {
            let auth_src_trusted = auth_src_was_known || auth_src_was_bound;
            if !permit_join_open && !auth_src_trusted {
                return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
            }
            if !self.incoming_btt.record(
                nwk_header.src_addr,
                auth_src_ieee,
                nwk_header.seq_num,
                auth_src_trusted,
                now_us,
            ) {
                return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
            }
        } else if nwk_header.dst_addr >= 0xFFF8 {
            // Zigbee PRO `05-3474-23` §3.6.6 (pp. 392–395), Table 3-80 (p. 392):
            // Discard broadcast addresses that do not match a Coordinator (e.g. 0xFFFB, reserved).
            if !broadcast::is_coordinator_broadcast_dst(nwk_header.dst_addr) {
                return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
            }
            // Per §3.6.6 p. 392, Link Status and Route Request have dedicated handling in §3.6.4.
            let is_dedicated_nwk_cmd = nwk_header.frame_ctrl.frame_type == NwkFrameType::Command
                && matches!(
                    nwk_payload.first(),
                    Some(&NWK_CMD_LINK_STATUS | &NWK_CMD_ROUTE_REQUEST)
                );
            if !is_dedicated_nwk_cmd {
                let auth_src_trusted = auth_src_was_known || auth_src_was_bound;
                if !permit_join_open && !auth_src_trusted {
                    return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                }
                if !self.handle_incoming_broadcast(
                    &nwk_header,
                    mac.prefix.src_addr,
                    auth_src_ieee,
                    nwk_payload,
                    auth_src_trusted,
                    now_us,
                )? {
                    return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                }
            }
        }
        if allow_nwk_side_effects {
            if let (Addr::Short(mac_src), Some(aux_ieee)) = (mac.prefix.src_addr, aux.source_ieee) {
                let install_code_ok = !self.join_uses_install_code_key
                    || self.install_code_keys.contains_key(&aux_ieee);
                let allow_aux_bind = (if aux_ieee == auth_src_ieee {
                    auth_src_was_known
                } else {
                    self.devices
                        .get(&aux_ieee)
                        .is_some_and(|rec| rec.short_opt().is_some() || rec.link_key.is_some())
                }) || (install_code_ok && permit_join_open)
                    || self.install_code_keys.contains_key(&aux_ieee);
                if allow_aux_bind
                    && mac_src == src_addr
                    && mac_src != COORDINATOR_SHORT_ADDR
                    && mac_src < 0xFFF8
                    && aux_ieee != 0
                    && aux_ieee != u64::MAX
                    && fallback_ieee != Some(aux_ieee)
                    && !self.short_to_ieee.contains_key(&mac_src)
                    && self.ieee_to_short(aux_ieee).is_none()
                {
                    self.bind_short_to_ieee_with_eviction(mac_src, aux_ieee, permit_join_open);
                }
            }
            if src_addr != COORDINATOR_SHORT_ADDR && src_addr < 0xFFF8 {
                if let Some(nwk_ieee) = nwk_header.src_ieee {
                    let is_one_hop = mac.prefix.src_addr == Addr::Short(src_addr);
                    let valid_ieee =
                        nwk_ieee != 0 && nwk_ieee != u64::MAX && nwk_ieee != self.config.ext_addr;
                    let install_code_ok = !self.join_uses_install_code_key
                        || self.install_code_keys.contains_key(&nwk_ieee);
                    let allow_nwk_bind = (if nwk_ieee == auth_src_ieee {
                        auth_src_was_known
                    } else {
                        self.devices
                            .get(&nwk_ieee)
                            .is_some_and(|rec| rec.short_opt().is_some() || rec.link_key.is_some())
                    }) || (install_code_ok && permit_join_open)
                        || self.install_code_keys.contains_key(&nwk_ieee);
                    if valid_ieee
                        && allow_nwk_bind
                        && (!is_one_hop || nwk_ieee == auth_src_ieee)
                        && !self.short_to_ieee.contains_key(&src_addr)
                        && self.ieee_to_short(nwk_ieee).is_none()
                    {
                        self.bind_short_to_ieee_with_eviction(src_addr, nwk_ieee, permit_join_open);
                    }
                }
                let bound_child_ieee = self
                    .short_to_ieee
                    .get(&src_addr)
                    .copied()
                    .or_else(|| self.neighbors.get(src_addr).and_then(|n| n.ext_addr));
                let nwk_src_ieee_mismatch =
                    bound_child_ieee.is_some_and(|ci| nwk_header.src_ieee.is_some_and(|e| e != ci));
                if let Addr::Short(mac_src) = mac.prefix.src_addr {
                    // Zigbee PRO `05-3474-23` §3.6.2.3: if a valid NWK frame arrives from a former
                    // direct `EndDevice` child via a different MAC router (`mac_src != src_addr`),
                    // evict the stale direct child so fallback source routing seeds `&[mac_src]`.
                    if self.short_to_ieee.get(&mac_src) == Some(&auth_src_ieee)
                        && !nwk_src_ieee_mismatch
                        && nwk_header.dst_addr == COORDINATOR_SHORT_ADDR
                        && !nwk_header.frame_ctrl.multicast
                        && mac_src != src_addr
                        && mac_src != COORDINATOR_SHORT_ADDR
                        && mac_src < 0xFFF8
                        && self
                            .neighbors
                            .get(src_addr)
                            .is_some_and(|n| n.device_type == DeviceType::EndDevice)
                    {
                        if let Some(child_ieee) = bound_child_ieee {
                            self.handle_direct_child_roamed(mac_src, src_addr, child_ieee);
                        } else {
                            self.neighbors.remove(src_addr);
                            self.neighbor_link_costs.remove(&src_addr);
                            self.sleepy_neighbors.remove(&src_addr);
                            self.end_device_timeouts.remove(&src_addr);
                        }
                    }
                }
                // EDGE-CASE: Fallback source-route seeding from mac.src_short on routed
                // incoming frames when no explicit Route Record has been received yet.
                // Skip for NWK_CMD_ROUTE_RECORD and NWK_CMD_ROUTE_REPLY so we don't pollute
                // the backup route cache with a 1-hop stub before explicit route validation.
                let is_route_cmd = nwk_header.frame_ctrl.frame_type == NwkFrameType::Command
                    && matches!(
                        nwk_payload.first(),
                        Some(&NWK_CMD_ROUTE_RECORD | &NWK_CMD_ROUTE_REPLY)
                    );
                if !nwk_src_ieee_mismatch
                    && !is_route_cmd
                    && nwk_header.dst_addr == COORDINATOR_SHORT_ADDR
                {
                    if let Addr::Short(mac_src) = mac.prefix.src_addr {
                        if mac_src != src_addr
                            && mac_src != COORDINATOR_SHORT_ADDR
                            && mac_src < 0xFFF8
                            && self.short_to_ieee.get(&mac_src) == Some(&auth_src_ieee)
                            && (self.is_permit_join_open(now_us)
                                || self.short_to_ieee.contains_key(&src_addr))
                        {
                            if self
                                .neighbors
                                .get(src_addr)
                                .is_none_or(|n| n.outgoing_cost == 0)
                                && self.source_routes.get_relays(src_addr).is_none()
                            {
                                self.source_routes
                                    .insert_slice(src_addr, &[mac_src], now_us);
                            }
                        }
                    }
                }
            }
        }

        if nwk_header.frame_ctrl.frame_type == NwkFrameType::Command {
            let cmd_id = *nwk_payload.first().ok_or(NwkError::TooShort)?;
            match cmd_id {
                NWK_CMD_ROUTE_RECORD => {
                    self.handle_nwk_route_record_rx(
                        src_addr,
                        mac.prefix.src_addr,
                        auth_src_ieee,
                        nwk_header.src_ieee,
                        nwk_payload,
                        now_us,
                    )?;
                }
                NWK_CMD_ROUTE_REQUEST => {
                    self.handle_nwk_route_request_rx(
                        &nwk_header,
                        mac.prefix.src_addr,
                        nwk_payload,
                        incoming_cost,
                        now_us,
                    )?;
                }
                NWK_CMD_ROUTE_REPLY => {
                    self.handle_nwk_route_reply_rx(
                        &nwk_header,
                        mac.prefix.src_addr,
                        auth_src_ieee,
                        nwk_payload,
                        now_us,
                    )?;
                }
                NWK_CMD_NETWORK_STATUS => {
                    self.handle_nwk_network_status_rx(nwk_payload, now_us)?;
                }
                NWK_CMD_LINK_STATUS => {
                    self.handle_nwk_link_status_rx(
                        src_addr,
                        mac.prefix.src_addr,
                        auth_src_ieee,
                        nwk_payload,
                        rx_lqi,
                        incoming_cost,
                        lqi,
                        now_us,
                    )?;
                }
                NWK_CMD_NETWORK_REPORT => {
                    let rpt = parse_network_report_cmd(nwk_payload)?;
                    if rpt.report_type == NWK_REPORT_TYPE_PAN_ID_CONFLICT
                        && rpt.epid == self.config.extended_pan_id
                    {
                        return Ok((
                            HostEvent::PanIdConflictReported {
                                src_addr,
                                epid: rpt.epid,
                                conflicting_pan_ids: rpt.pan_ids,
                            },
                            None,
                        ));
                    }
                }
                NWK_CMD_END_DEVICE_TIMEOUT_REQ => {
                    if is_read_only_ed_timeout_req {
                        self.handle_nwk_end_device_timeout_req_read_only_rx(
                            &nwk_header,
                            mac.prefix.src_addr,
                            auth_src_ieee,
                            nwk_payload,
                            now_us,
                        )?;
                    } else {
                        self.handle_nwk_end_device_timeout_req_rx(
                            &nwk_header,
                            mac.prefix.src_addr,
                            &aux,
                            auth_src_ieee,
                            nwk_payload,
                            had_pending_tc_rejoin,
                            rx_lqi,
                            incoming_cost,
                            lqi,
                            now_us,
                        )?;
                    }
                }
                NWK_CMD_REJOIN_REQUEST => {
                    return self.handle_secured_nwk_rejoin_request_rx(
                        &nwk_header,
                        mac.prefix.src_addr,
                        &aux,
                        auth_src_ieee,
                        auth_src_was_known || auth_src_was_bound,
                        nwk_payload,
                        incoming_cost,
                        lqi,
                        now_us,
                    );
                }
                NWK_CMD_LEAVE => {
                    return self.handle_nwk_leave_rx(
                        &nwk_header,
                        mac.prefix.src_addr,
                        &aux,
                        auth_src_ieee,
                        nwk_payload,
                        now_us,
                    );
                }
                _ => {}
            }
            return Ok((HostEvent::NwkCommand { src_addr, cmd_id }, None));
        }

        self.handle_aps_rx(
            &nwk_header,
            mac.prefix.src_addr,
            &aux,
            auth_src_ieee,
            auth_src_was_known,
            auth_src_was_bound,
            nwk_src_was_known,
            nwk_payload,
            deferred_nwk_fc,
            had_pending_tc_rejoin,
            now_us,
            incoming_cost,
            lqi,
            capture_meta,
            raw_zcl_only,
        )
    }

    /// Forward a unicast NWK frame whose destination is not `COORDINATOR_SHORT_ADDR`
    /// (`05-3474-23` §3.6.3), using zero-allocation relay encoding.
    #[inline(never)]
    fn forward_unicast_nwk_frame(
        &mut self,
        nwk_header: &NwkHeader,
        mac_src: Addr,
        auth_src_ieee: u64,
        nwk_payload: &[u8],
        now_us: u64,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        let src_addr = nwk_header.src_addr;
        let is_route_record = nwk_header.frame_ctrl.frame_type == NwkFrameType::Command
            && nwk_payload.first() == Some(&NWK_CMD_ROUTE_RECORD);
        if nwk_header.radius > 1 {
            let mut relay_buf = [0u16; MAX_SOURCE_ROUTE_HOPS];
            let fwd_target: Option<(u16, Option<(u8, usize)>)> = if self
                .neighbors
                .get(nwk_header.dst_addr)
                .is_some_and(|n| n.device_type == DeviceType::EndDevice)
            {
                Some((nwk_header.dst_addr, None))
            } else if let Some(sr) = nwk_header.source_route.as_ref() {
                if sr.relays.is_empty() || usize::from(sr.relay_index) >= sr.relays.len() {
                    return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                }
                if sr.relays.get(usize::from(sr.relay_index)) != Some(&COORDINATOR_SHORT_ADDR) {
                    return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                }
                if sr.relay_index == 0 {
                    Some((nwk_header.dst_addr, None))
                } else if sr.relays.len() <= MAX_SOURCE_ROUTE_HOPS {
                    let count = sr.relays.len();
                    relay_buf[..count].copy_from_slice(&sr.relays);
                    let next_idx = sr.relay_index - 1;
                    let mac_dst = relay_buf[usize::from(next_idx)];
                    Some((mac_dst, Some((next_idx, count))))
                } else {
                    None
                }
            } else if self
                .neighbors
                .get(nwk_header.dst_addr)
                .is_some_and(|n| n.outgoing_cost > 0)
            {
                Some((nwk_header.dst_addr, None))
            } else if let Some(relays) = self
                .source_routes
                .get_relays(nwk_header.dst_addr)
                .filter(|r| !r.is_empty() && r.len() <= MAX_SOURCE_ROUTE_HOPS)
            {
                let count = relays.len();
                relay_buf[..count].copy_from_slice(relays);
                let next_idx = (count - 1) as u8;
                let mac_dst = relay_buf[count - 1];
                Some((mac_dst, Some((next_idx, count))))
            } else {
                None
            };
            let fwd_target = fwd_target
                .filter(|&(mac_dst, _)| mac_dst != COORDINATOR_SHORT_ADDR && mac_dst < 0xFFF8);
            if let Some((mac_dst, fwd_sr)) = fwd_target {
                let mut rr_buf = [0u8; MAX_PSDU_LEN];
                let fwd_payload: &[u8] = if is_route_record {
                    // 05-3474-23 §3.6.4.5.5: when forwarding a third-party Route Record,
                    // increment relay_count and append our own 16-bit address (0x0000);
                    // discard silently if malformed, already at MAX_SOURCE_ROUTE_HOPS, or overflowing.
                    if nwk_payload.len() < 2 {
                        return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                    }
                    let relay_count = usize::from(nwk_payload[1]);
                    let expected_len =
                        match relay_count.checked_mul(2).and_then(|n| n.checked_add(2)) {
                            Some(l) => l,
                            None => return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None)),
                        };
                    if relay_count >= MAX_SOURCE_ROUTE_HOPS
                        || nwk_payload.len() != expected_len
                        || expected_len + 2 > MAX_PSDU_LEN
                    {
                        return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                    }
                    rr_buf[..expected_len].copy_from_slice(nwk_payload);
                    rr_buf[1] = (relay_count + 1) as u8;
                    rr_buf[expected_len..expected_len + 2]
                        .copy_from_slice(&COORDINATOR_SHORT_ADDR.to_le_bytes());
                    &rr_buf[..expected_len + 2]
                } else {
                    nwk_payload
                };
                if !self.is_sleepy_reply_target(mac_dst, now_us)
                    && self.immediate_tx.len() >= crate::host::MAX_IMMEDIATE_TX.saturating_sub(8)
                {
                    return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                }
                let nwk_fc = self.alloc_nwk_frame_counter()?;
                let mut fwd_fcf = nwk_header.frame_ctrl;
                fwd_fcf.end_device_initiator = false;
                fwd_fcf.source_route = fwd_sr.is_some();
                if fwd_fcf.source_route {
                    fwd_fcf.discover_route = NwkDiscoverRoute::Suppress;
                }
                let fwd_hdr = NwkHeader {
                    frame_ctrl: fwd_fcf,
                    dst_addr: nwk_header.dst_addr,
                    src_addr: nwk_header.src_addr,
                    radius: nwk_header.radius - 1,
                    seq_num: nwk_header.seq_num,
                    dst_ieee: nwk_header.dst_ieee,
                    src_ieee: nwk_header.src_ieee,
                    multicast_ctrl: nwk_header.multicast_ctrl,
                    source_route: None,
                };
                let fwd_aux = NwkAuxSecHeader::network_key(
                    nwk_fc,
                    self.config.ext_addr,
                    self.config.network_key_seq_num,
                );
                let sr_arg = fwd_sr.map(|(idx, count)| (idx, &relay_buf[..count]));
                let mut nwk_buf = [0u8; MAX_PSDU_LEN];
                if let Ok(nwk_len) = encrypt_nwk_frame_with_relays_into(
                    &fwd_hdr,
                    sr_arg,
                    &fwd_aux,
                    fwd_payload,
                    &self.nwk_cipher,
                    &mut nwk_buf,
                ) {
                    let mut spinel_buf = [0u8; 3 + MAX_PSDU_LEN];
                    if let Ok(len) = self.wrap_mac_data_spinel_into(
                        mac_dst,
                        true,
                        &nwk_buf[..nwk_len],
                        &mut spinel_buf,
                    ) {
                        self.mark_sent_ext_nonce_short(mac_dst);
                        self.enqueue_reply_spinel_slice(mac_dst, &spinel_buf[..len], now_us);
                    }
                }
                return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
            }
        }
        let is_net_status = nwk_header.frame_ctrl.frame_type == NwkFrameType::Command
            && nwk_payload.first() == Some(&NWK_CMD_NETWORK_STATUS);
        if !is_net_status
            && !is_route_record
            && nwk_header.radius > 1
            && src_addr != COORDINATOR_SHORT_ADDR
            && src_addr < 0xFFF8
        {
            let status_code = if nwk_header.frame_ctrl.source_route {
                NWK_STATUS_SOURCE_ROUTE_FAILURE
            } else {
                NWK_STATUS_LINK_FAILURE
            };
            let status_bytes = build_network_status_cmd(&NetworkStatusCmd {
                status_code,
                target_addr: Some(nwk_header.dst_addr),
            });
            let mac_dst = match mac_src {
                Addr::Short(s) => {
                    if self.short_to_ieee.get(&s).is_some_and(|&e| e != auth_src_ieee) {
                        return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                    }
                    s
                }
                _ => src_addr,
            };
            let has_headroom = self.is_sleepy_reply_target(mac_dst, now_us)
                || self.immediate_tx.len() < crate::host::MAX_IMMEDIATE_TX.saturating_sub(8);
            if mac_dst != COORDINATOR_SHORT_ADDR && mac_dst < 0xFFF8 && has_headroom {
                if now_us.saturating_sub(self.nwk_status_tx_window_start_us) >= 1_000_000 {
                    self.nwk_status_tx_window_start_us = now_us;
                    self.nwk_status_tx_window_count = 0;
                }
                if self.nwk_status_tx_window_count < crate::host::NWK_STATUS_MAX_PER_SEC {
                    self.nwk_status_tx_window_count += 1;
                    let dst_ieee = self.short_to_ieee.get(&src_addr).copied();
                    if let Ok(frame) = self.build_encrypted_nwk_command_spinel_with_options(
                        src_addr,
                        mac_dst,
                        dst_ieee,
                        Some(self.config.ext_addr),
                        30,
                        &status_bytes,
                    ) {
                        self.enqueue_reply_spinel(mac_dst, frame, now_us);
                    }
                }
            }
        }
        Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None))
    }

    fn check_and_record_rejoin_rate_limit_in(
        last_us_map: &mut crate::fxhash::FxHashMap<u64, u64>,
        window_start_us: &mut u64,
        window_count: &mut u8,
        permit_open: bool,
        device_ieee: u64,
        now_us: u64,
    ) -> bool {
        let per_ieee_cooldown_us = if permit_open {
            UNSECURED_REJOIN_PER_IEEE_COOLDOWN_US
        } else {
            UNSECURED_REJOIN_CLOSED_PER_IEEE_COOLDOWN_US
        };
        let global_max_per_sec = if permit_open {
            UNSECURED_REJOIN_GLOBAL_MAX_PER_SEC
        } else {
            UNSECURED_REJOIN_CLOSED_GLOBAL_MAX_PER_SEC
        };
        if let Some(&last_us) = last_us_map.get(&device_ieee) {
            if now_us.saturating_sub(last_us) < per_ieee_cooldown_us {
                return false;
            }
        }
        if *window_count > 0
            && now_us.saturating_sub(*window_start_us) < UNSECURED_REJOIN_GLOBAL_WINDOW_US
        {
            if *window_count >= global_max_per_sec {
                return false;
            }
        } else {
            *window_start_us = now_us;
            *window_count = 0;
        }
        if !last_us_map.contains_key(&device_ieee)
            && last_us_map.len() >= UNSECURED_REJOIN_COOLDOWN_CAP
        {
            last_us_map.retain(|_, &mut ts| now_us.saturating_sub(ts) < per_ieee_cooldown_us);
            if last_us_map.len() >= UNSECURED_REJOIN_COOLDOWN_CAP {
                if let Some(oldest_ieee) = last_us_map
                    .iter()
                    .min_by_key(|(_, &ts)| ts)
                    .map(|(&k, _)| k)
                {
                    last_us_map.remove(&oldest_ieee);
                }
            }
        }
        last_us_map.insert(device_ieee, now_us);
        *window_count = window_count.saturating_add(1);
        true
    }

    /// Enforce the per-IEEE cooldown (5 s open, 15 s closed) and global rate limit
    /// (4/s open, 2/s closed) on unsecured NWK Rejoin Requests and unauthenticated/closed-join
    /// `Update-Device(TrustCenterRejoin)` frames BEFORE allocating `aps_frame_counter` or
    /// transmitting responses (`S11-1`/`S11-3`). Returns `true` if allowed, `false` if throttled.
    pub(in crate::host) fn check_and_record_unsecured_rejoin_rate_limit(
        &mut self,
        device_ieee: u64,
        now_us: u64,
    ) -> bool {
        let permit_open = self.is_permit_join_open(now_us);
        Self::check_and_record_rejoin_rate_limit_in(
            &mut self.unsecured_rejoin_last_us,
            &mut self.unsecured_rejoin_window_start_us,
            &mut self.unsecured_rejoin_window_count,
            permit_open,
            device_ieee,
            now_us,
        )
    }

    /// Dedicated rate-limiter bucket for TCLK-authenticated router-mediated
    /// `Update-Device(TrustCenterRejoin)` frames (`HH2-2`) so zero-key direct RF rejoins
    /// cannot starve TCLK-authenticated routers while still preventing unbounded floods.
    pub(in crate::host) fn check_and_record_router_tc_rejoin_rate_limit(
        &mut self,
        device_ieee: u64,
        now_us: u64,
    ) -> bool {
        let permit_open = self.is_permit_join_open(now_us);
        Self::check_and_record_rejoin_rate_limit_in(
            &mut self.router_tc_rejoin_last_us,
            &mut self.router_tc_rejoin_window_start_us,
            &mut self.router_tc_rejoin_window_count,
            permit_open,
            device_ieee,
            now_us,
        )
    }

    /// Handle an unsecured (Trust Center) NWK `Rejoin Request` (`0x06`) per `05-3474-23` §3.6.1.4.2.
    #[allow(clippy::too_many_arguments)]
    fn handle_unsecured_nwk_rejoin_request_rx(
        &mut self,
        nwk_header: &NwkHeader,
        mac_src: Addr,
        fallback_ieee: Option<u64>,
        nwk_payload: &[u8],
        incoming_cost: u8,
        lqi: u8,
        now_us: u64,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        let req = parse_rejoin_request_cmd(nwk_payload)?;
        let src_addr = nwk_header.src_addr;
        let device_ieee = nwk_header
            .src_ieee
            .or(fallback_ieee)
            .ok_or(HostError::Nwk(NwkError::MissingSourceIeee))?;
        if device_ieee == self.config.ext_addr || device_ieee == 0 || device_ieee == u64::MAX {
            return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
        }
        let is_direct_hop = match mac_src {
            Addr::Short(s) => s == src_addr && s != COORDINATOR_SHORT_ADDR && s < 0xFFF8,
            Addr::Extended(e) => e == device_ieee,
            Addr::None => false,
        };
        if nwk_header.dst_addr != COORDINATOR_SHORT_ADDR || !is_direct_hop {
            return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
        }
        // Per-IEEE cooldown (5 s open, 15 s closed) and global rate limit (4/s open, 2/s closed)
        // on unsecured NWK Rejoin Requests BEFORE allocating aps_frame_counter or transmitting
        // responses (S11-3: throttles NVS FC wear when Permit-Join is closed).
        let permit_open = self.is_permit_join_open(now_us);
        let has_unique_key = self.device_custom_link_key_ref(device_ieee).is_some();
        let is_known = has_unique_key
            || (self.config.allow_rejoins_with_well_known_key
                && !self.join_uses_install_code_key
                && self.is_known_joined_device(device_ieee));
        let will_deny = !is_known && (!permit_open || self.join_uses_install_code_key);
        if will_deny {
            if self.denied_rejoin_window_count > 0
                && now_us.saturating_sub(self.denied_rejoin_window_start_us)
                    < UNSECURED_REJOIN_GLOBAL_WINDOW_US
            {
                if self.denied_rejoin_window_count >= UNSECURED_REJOIN_CLOSED_GLOBAL_MAX_PER_SEC {
                    return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                }
            } else {
                self.denied_rejoin_window_start_us = now_us;
                self.denied_rejoin_window_count = 0;
            }
            self.denied_rejoin_window_count = self.denied_rejoin_window_count.saturating_add(1);
        } else if !self.check_and_record_unsecured_rejoin_rate_limit(device_ieee, now_us) {
            return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
        }
        let is_sleepy_req = !req.is_ffd() && (req.capability & (1 << 3)) == 0;
        let (has_indirect_slot, evict_denied_ieee) = if !is_known && permit_open && is_sleepy_req {
            self.precheck_pending_join_indirect_slot(device_ieee, true, now_us)
        } else {
            (true, None)
        };
        let (assigned_short, status) =
            if !is_known && (!permit_open || self.join_uses_install_code_key) {
                // Unknown device (or device without a unique link key) with
                // Permit-Join closed or install-code-only mode active: deny
                // without poisoning tables or leaking the Network Key under
                // public ZigBeeAlliance09.
                (MAC_BROADCAST_ADDR, MAC_ASSOC_STATUS_PAN_ACCESS_DENIED)
            } else if !is_known
                && (!has_indirect_slot
                    || !self.has_pending_join_capacity_for_parent(
                        device_ieee,
                        COORDINATOR_SHORT_ADDR,
                        now_us,
                    ))
            {
                (MAC_BROADCAST_ADDR, MAC_ASSOC_STATUS_PAN_AT_CAPACITY)
            } else {
                let is_ffd = req.is_ffd();
                let already_end_device_child = self.end_device_children.contains(&device_ieee);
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
                        // source_routes, aps_dup_table, or overwrite neighbors! For already-known /
                        // install-code devices, also do NOT rebind short_to_ieee or clear
                        // DEV_FLAG_SENT_EXT_NONCE.
                        if is_known {
                            (short_addr, MAC_ASSOC_STATUS_SUCCESS)
                        } else if !self.bind_short_to_ieee_with_eviction(
                            short_addr,
                            device_ieee,
                            permit_open,
                        ) {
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
                            if let Some(rec) = self.devices.get_mut(&device_ieee) {
                                rec.flags &= !DEV_FLAG_SENT_EXT_NONCE;
                            }
                            // Brand-new join while Permit-Join is open (`!is_known && permit_open`
                            // guaranteed by the early denial check above): record child/sleepy state.
                            let rx_on_when_idle = (req.capability & (1 << 3)) != 0;
                            let mut child_state_changed = false;
                            if is_ffd {
                                child_state_changed |= self.remove_end_device_child(device_ieee);
                                child_state_changed |= self.sleepy_neighbors.remove(&short_addr);
                                child_state_changed |=
                                    self.end_device_timeouts.remove(&short_addr).is_some();
                            } else {
                                child_state_changed |= self.add_end_device_child(device_ieee);
                                self.child_keepalive_received.insert(device_ieee);
                                child_state_changed |=
                                    self.set_neighbor_rx_on_when_idle(short_addr, rx_on_when_idle);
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
        let mac_dst = match mac_src {
            Addr::Short(s) if s != COORDINATOR_SHORT_ADDR && s < 0xFFF8 => s,
            _ => nwk_dst,
        };
        let sleepy_rejoin = status == MAC_ASSOC_STATUS_SUCCESS && is_sleepy_req;
        let target_is_sleepy = is_sleepy_req
            || (status == MAC_ASSOC_STATUS_SUCCESS
                && self.is_sleepy_direct_neighbor(assigned_short));
        if sleepy_rejoin {
            if !(!permit_open && is_known)
                && self.source_routes.get_relays(assigned_short).is_none()
                && !self.end_device_children.contains(&device_ieee)
                && !self
                    .neighbors
                    .get(assigned_short)
                    .is_some_and(|n| n.device_type == DeviceType::Router)
            {
                self.record_pending_rejoin_sleepy(device_ieee, now_us);
            }
        } else if status == MAC_ASSOC_STATUS_SUCCESS && permit_open {
            self.pending_rejoin_sleepy.remove(&device_ieee);
        }
        let mut removed_indirect = false;
        if status == MAC_ASSOC_STATUS_SUCCESS && !is_known {
            self.record_pending_join_timeout(
                device_ieee,
                COORDINATOR_SHORT_ADDR,
                assigned_short,
                now_us,
            );
            removed_indirect = self.indirect_tx_queue.remove(&device_ieee).is_some();
            if removed_indirect && self.indirect_tx_queue.is_empty() {
                self.next_indirect_tx_expiry_us = u64::MAX;
            }
            if removed_indirect
                && !sleepy_rejoin
                && !self.is_sleepy_direct_neighbor(assigned_short)
            {
                for frame in self.build_src_match_remove_frames(device_ieee) {
                    self.push_immediate_tx(frame);
                }
            }
            for frame in self.remove_rejoin_poll_aliases_for_ieee(device_ieee) {
                self.push_immediate_tx(frame);
            }
        }
        let mut enqueued_indirect = false;
        if mac_dst != COORDINATOR_SHORT_ADDR && mac_dst < 0xFFF8 {
            if let Ok(frame) = self.build_unsecured_nwk_rejoin_response_spinel(
                nwk_dst,
                mac_dst,
                device_ieee,
                &rsp_bytes,
            ) {
                if target_is_sleepy {
                    // X2-2: Prune expired indirect TX entries for this device before checking
                    // `MAX_DENIED_INDIRECT_TX_PER_DEVICE`, and when accepting a closed-PJ TC
                    // rejoin, evict stale `is_denied` entries so the new Rejoin Response +
                    // Transport-Key(NWK) pair is never silently dropped.
                    let mut pruned_empty = false;
                    if let Some(q) = self.indirect_tx_queue.get_mut(&device_ieee) {
                        q.retain(|e| {
                            now_us.saturating_sub(e.enqueued_at_us)
                                < MAC_TRANSACTION_PERSISTENCE_TIME_US
                        });
                        if status == MAC_ASSOC_STATUS_SUCCESS && !permit_open {
                            q.retain(|e| !e.is_denied);
                        }
                        if q.is_empty() {
                            self.indirect_tx_queue.remove(&device_ieee);
                            if self.indirect_tx_queue.is_empty() {
                                self.next_indirect_tx_expiry_us = u64::MAX;
                            }
                            pruned_empty = true;
                        }
                    }
                    // 05-3474-23 R23.1 §3.6.1.6.1.2 (p. 347; R21/R22 §3.6.1.4.2):
                    // Both accepted and denied Rejoin Responses for SEDs MUST be queued in
                    // indirect_tx_queue so the polling SED receives them on Data Request.
                    // S11-4: When `permit_join` is closed, tag unauthenticated TC-rejoin
                    // indirect responses with `is_denied = true` so they share the bounded
                    // evictable cap and cannot exhaust `MAX_INDIRECT_TX_DEVICES`.
                    let is_denied = status != MAC_ASSOC_STATUS_SUCCESS;
                    let use_denied_slot = is_denied || !permit_open || is_known;
                    if !is_denied && is_known && !self.indirect_tx_queue.contains_key(&device_ieee)
                    {
                        let denied_devices_count = self
                            .indirect_tx_queue
                            .values()
                            .filter(|q| q.iter().any(|e| e.is_denied))
                            .count();
                        if denied_devices_count >= MAX_DENIED_ASSOC_INDIRECT_DEVICES
                            || self.indirect_tx_queue.len() >= MAX_INDIRECT_TX_DEVICES
                        {
                            if let Some(evict_ieee) = self
                                .indirect_tx_queue
                                .iter()
                                .filter(|(&ieee, q)| {
                                    !q.is_empty()
                                        && q.iter().all(|e| e.is_denied)
                                        && self
                                            .devices
                                            .get(&ieee)
                                            .and_then(|r| r.link_key)
                                            .is_none()
                                        && !self.is_known_joined_device(ieee)
                                })
                                .min_by_key(|(&ieee, q)| {
                                    (q.front().map_or(0, |e| e.enqueued_at_us), ieee)
                                })
                                .map(|(&ieee, _)| ieee)
                            {
                                if self.indirect_tx_queue.remove(&evict_ieee).is_some() {
                                    if self.indirect_tx_queue.is_empty() {
                                        self.next_indirect_tx_expiry_us = u64::MAX;
                                    }
                                    self.push_src_match_remove_immediate(evict_ieee);
                                }
                            }
                        }
                    }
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
                    let mut enqueued = false;
                    if should_enqueue {
                        let before = self.indirect_tx_len(device_ieee);
                        self.enqueue_indirect_spinel_for_ieee_with_denied(
                            device_ieee,
                            frame,
                            now_us,
                            use_denied_slot,
                        );
                        enqueued = self.indirect_tx_len(device_ieee) > before;
                        let allow_poll_alias = self
                            .rejoin_poll_aliases
                            .values()
                            .all(|&ieee| ieee != device_ieee)
                            && (permit_open || is_denied || mac_dst == assigned_short || is_known);
                        if allow_poll_alias
                            && self.indirect_tx_len(device_ieee) > 0
                            && (is_denied
                                || mac_dst != assigned_short
                                || self.short_to_ieee.get(&mac_dst).is_none())
                        {
                            self.register_rejoin_poll_alias(mac_dst, device_ieee);
                        }
                    }
                    if (pruned_empty || removed_indirect) && !enqueued {
                        self.push_src_match_remove_immediate(device_ieee);
                    }
                    enqueued_indirect = enqueued || pruned_empty;
                } else {
                    let reply_dst = if status == MAC_ASSOC_STATUS_SUCCESS {
                        assigned_short
                    } else {
                        mac_dst
                    };
                    self.enqueue_reply_spinel(reply_dst, frame, now_us);
                }
            }
        }
        if removed_indirect && target_is_sleepy && !enqueued_indirect {
            self.push_src_match_remove_immediate(device_ieee);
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
            let aps_res = if let Some(custom_key) = self.device_custom_link_key_ref(device_ieee) {
                build_transport_key_aps(&cmd, aps_cnt, aps_fc, custom_key)
            } else {
                let ktk_cipher = ieee802154_core::aes_ccm::Aes128::new(
                    &crate::aps_zcl::ZIGBEE_ALLIANCE_09_KEY_TRANSPORT_KEY,
                );
                build_transport_key_aps_with_cipher(&cmd, aps_cnt, aps_fc, &ktk_cipher)
            };
            if let Ok(aps_bytes) = aps_res {
                if let Ok(tk_frame) =
                    self.wrap_transport_key_spinel(assigned_short, device_ieee, &aps_bytes)
                {
                    if has_unique_key || (is_known && permit_open) {
                        self.record_pending_tc_rejoin_fc_reset_with_policy(
                            device_ieee,
                            now_us,
                            true,
                        );
                    } else if is_known {
                        self.record_pending_tc_rejoin_fc_reset_with_policy(
                            device_ieee,
                            now_us,
                            false,
                        );
                    }
                    if target_is_sleepy {
                        if permit_open && !is_known {
                            self.enqueue_indirect_or_immediate_for_ieee(
                                device_ieee,
                                assigned_short,
                                tk_frame,
                                now_us,
                            );
                        } else if self.indirect_tx_queue.get(&device_ieee).is_some_and(|q| {
                            q.iter().filter(|e| e.is_denied).count()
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
                        {
                            self.enqueue_indirect_spinel_for_ieee_with_denied(
                                device_ieee,
                                tk_frame,
                                now_us,
                                true,
                            );
                        }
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
                secured: false,
            },
            None,
        ));
    }

    /// Handle a NWK-secured `Rejoin Request` (`0x06`) per `05-3474-23` §3.6.1.4.2.
    #[allow(clippy::too_many_arguments)]
    fn handle_secured_nwk_rejoin_request_rx(
        &mut self,
        nwk_header: &NwkHeader,
        mac_src: Addr,
        aux: &NwkAuxSecHeader,
        auth_src_ieee: u64,
        device_was_known: bool,
        nwk_payload: &[u8],
        incoming_cost: u8,
        lqi: u8,
        now_us: u64,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        let src_addr = nwk_header.src_addr;
        let cmd_id = NWK_CMD_REJOIN_REQUEST;
        let req = parse_rejoin_request_cmd(nwk_payload)?;
        let device_ieee = nwk_header
            .src_ieee
            .or(aux.source_ieee)
            .or_else(|| self.short_to_ieee.get(&src_addr).copied())
            .unwrap_or(auth_src_ieee);
        let is_direct_hop = match mac_src {
            Addr::Short(s) => s == src_addr && s != COORDINATOR_SHORT_ADDR && s < 0xFFF8,
            Addr::Extended(e) => e == device_ieee,
            Addr::None => false,
        };
        if !is_direct_hop || device_ieee != auth_src_ieee {
            return Ok((HostEvent::NwkCommand { src_addr, cmd_id }, None));
        }
        let is_ffd = req.is_ffd();
        let is_known_device = device_was_known || self.install_code_keys.contains_key(&device_ieee);
        let is_known_router = self
            .ieee_to_short(device_ieee)
            .into_iter()
            .chain(core::iter::once(src_addr))
            .any(|s| {
                self.short_to_ieee.get(&s).is_none_or(|&i| i == device_ieee)
                    && self.neighbors.get(s).is_some_and(|n| {
                        n.device_type == DeviceType::Router
                            && n.ext_addr.is_none_or(|e| e == device_ieee)
                    })
            });
        let already_end_device_child = self.end_device_children.contains(&device_ieee);
        let (assigned_short, status) = if (!is_ffd && is_known_router)
            || (!is_known_device
                && (!self.is_permit_join_open(now_us) || self.join_uses_install_code_key))
        {
            (MAC_BROADCAST_ADDR, MAC_ASSOC_STATUS_PAN_ACCESS_DENIED)
        } else if !is_ffd
            && !already_end_device_child
            && self.end_device_children.len() >= usize::from(self.config.max_end_device_children)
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
                        child_state_changed |= self.remove_end_device_child(device_ieee);
                        child_state_changed |= self.sleepy_neighbors.remove(&short_addr);
                        child_state_changed |=
                            self.end_device_timeouts.remove(&short_addr).is_some();
                        DeviceType::Router
                    } else {
                        child_state_changed |= self.add_end_device_child(device_ieee);
                        self.child_keepalive_received.insert(device_ieee);
                        child_state_changed |=
                            self.set_neighbor_rx_on_when_idle(short_addr, rx_on_when_idle);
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
        let nwk_dst = if src_addr != COORDINATOR_SHORT_ADDR && src_addr < 0xFFF8 {
            src_addr
        } else {
            assigned_short
        };
        let mac_dst = match mac_src {
            Addr::Short(s) if s != COORDINATOR_SHORT_ADDR && s < 0xFFF8 => s,
            _ => nwk_dst,
        };
        if status == MAC_ASSOC_STATUS_SUCCESS {
            self.mark_sent_ext_nonce_ieee(device_ieee);
            let removed_indirect = self.indirect_tx_queue.remove(&device_ieee).is_some();
            if removed_indirect && self.indirect_tx_queue.is_empty() {
                self.next_indirect_tx_expiry_us = u64::MAX;
            }
            if removed_indirect && !self.is_sleepy_direct_neighbor(assigned_short) {
                for frame in self.build_src_match_remove_frames(device_ieee) {
                    self.push_immediate_tx(frame);
                }
            }
            for frame in self.remove_rejoin_poll_aliases_for_ieee(device_ieee) {
                self.push_immediate_tx(frame);
            }
        }
        if mac_dst != COORDINATOR_SHORT_ADDR && mac_dst < 0xFFF8 {
            if let Ok(frame) = self.build_encrypted_nwk_rejoin_response_spinel(
                nwk_dst,
                mac_dst,
                device_ieee,
                &rsp_bytes,
            ) {
                let is_sleepy_req = (req.capability & (1 << 3)) == 0;
                if is_sleepy_req {
                    // 05-3474-23 R23.1 §3.6.1.6.1.2 (p. 347; R21/R22 §3.6.1.4.2):
                    // Both accepted and denied secured Rejoin Responses for SEDs MUST be queued
                    // in indirect_tx_queue (not pushed to immediate_tx).
                    // X11-6: Never queue non-denied indirect TX for denied secured rejoins.
                    let is_denied = status != MAC_ASSOC_STATUS_SUCCESS;
                    if !is_denied {
                        self.enqueue_indirect_spinel_for_ieee(device_ieee, frame, now_us);
                        if self.indirect_tx_len(device_ieee) > 0 && mac_dst != assigned_short {
                            self.register_rejoin_poll_alias(mac_dst, device_ieee);
                        }
                    } else if is_known_device {
                        let should_enqueue =
                            self.indirect_tx_queue.get(&device_ieee).is_some_and(|q| {
                                q.iter().all(|e| e.is_denied)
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
                                    < MAX_DENIED_ASSOC_INDIRECT_DEVICES);
                        if should_enqueue {
                            self.enqueue_indirect_spinel_for_ieee_with_denied(
                                device_ieee,
                                frame,
                                now_us,
                                true,
                            );
                            if self.indirect_tx_len(device_ieee) > 0 {
                                self.register_rejoin_poll_alias(mac_dst, device_ieee);
                            }
                        }
                    }
                } else {
                    let reply_dst = if status == MAC_ASSOC_STATUS_SUCCESS {
                        assigned_short
                    } else {
                        mac_dst
                    };
                    self.enqueue_reply_spinel(reply_dst, frame, now_us);
                }
            }
        }
        return Ok((
            HostEvent::RejoinResponded {
                device_ieee,
                assigned_short,
                status,
                secured: true,
            },
            None,
        ));
    }

    /// Handle an incoming NWK `Leave` (`0x04`) indication per `05-3474-23` §3.4.4.
    fn handle_nwk_leave_rx(
        &mut self,
        nwk_header: &NwkHeader,
        mac_src: Addr,
        aux: &NwkAuxSecHeader,
        auth_src_ieee: u64,
        nwk_payload: &[u8],
        now_us: u64,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        let src_addr = nwk_header.src_addr;
        let cmd_id = NWK_CMD_LEAVE;
        let leave = parse_leave_cmd(nwk_payload)?;
        if leave.request {
            return Ok((HostEvent::NwkCommand { src_addr, cmd_id }, None));
        }
        let device_ieee = nwk_header
            .src_ieee
            .or_else(|| self.short_to_ieee.get(&src_addr).copied())
            .or(aux.source_ieee)
            .unwrap_or(auth_src_ieee);
        let is_direct_hop = match mac_src {
            Addr::Short(s) => s == src_addr && s != COORDINATOR_SHORT_ADDR && s < 0xFFF8,
            Addr::Extended(e) => e == device_ieee,
            Addr::None => false,
        };
        if !is_direct_hop
            || device_ieee != auth_src_ieee
            || self
                .short_to_ieee
                .get(&src_addr)
                .is_some_and(|&bound| bound != device_ieee)
            || self
                .ieee_to_short(device_ieee)
                .is_some_and(|bound_short| bound_short != src_addr)
        {
            return Ok((HostEvent::NwkCommand { src_addr, cmd_id }, None));
        }
        let has_verified_link_key = self
            .devices
            .get(&device_ieee)
            .is_some_and(|rec| rec.link_key.is_some());
        if !leave.rejoin && !has_verified_link_key {
            self.purge_device_state(src_addr, device_ieee);
        } else {
            self.source_routes.invalidate_addr(src_addr);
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
            self.neighbors.remove(src_addr);
            self.neighbor_link_costs.remove(&src_addr);
            child_state_changed |= self.sleepy_neighbors.remove(&src_addr);
            child_state_changed |= self.end_device_timeouts.remove(&src_addr).is_some();
            self.clear_aps_frag_slots_for(src_addr, Some(device_ieee));
            self.pending_tclk_cmd_retries
                .retain(|r| r.src_short != src_addr);
            self.last_confirm_keys.retain(|&(s, _, _)| s != src_addr);
            self.clear_pending_tunnel_retry(device_ieee);
            self.pending_join_timeouts.remove(&device_ieee);
            if !leave.rejoin {
                self.shaper.purge_device(src_addr);
            }
            if child_state_changed {
                self.addr_table_dirty = true;
            }
        }
        self.last_device_left_flags = (leave.request, leave.remove_children);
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

    pub(in crate::host) fn record_pending_rejoin_sleepy(&mut self, device_ieee: u64, now_us: u64) {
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

    pub(in crate::host) fn record_pending_tc_rejoin_fc_reset(
        &mut self,
        device_ieee: u64,
        now_us: u64,
    ) {
        self.record_pending_tc_rejoin_fc_reset_full(device_ieee, now_us, true, None, true);
    }

    pub(in crate::host) fn record_pending_tc_rejoin_fc_reset_with_policy(
        &mut self,
        device_ieee: u64,
        now_us: u64,
        allow_fc_reset: bool,
    ) {
        self.record_pending_tc_rejoin_fc_reset_full(
            device_ieee,
            now_us,
            allow_fc_reset,
            None,
            true,
        );
    }

    pub(in crate::host) fn record_pending_tc_rejoin_fc_reset_full(
        &mut self,
        device_ieee: u64,
        now_us: u64,
        allow_fc_reset: bool,
        tc_rejoin_new_short: Option<(u16, u16)>,
        is_direct_rejoin: bool,
    ) {
        if !self.pending_tc_rejoin_fc_reset.contains_key(&device_ieee)
            && self.pending_tc_rejoin_fc_reset.len() >= MAX_PENDING_TC_REJOIN_FC_RESET
        {
            self.pending_tc_rejoin_fc_reset.retain(|_, entry| {
                now_us.saturating_sub(entry.ts_us) <= PENDING_TC_REJOIN_FC_RESET_TTL_US
            });
            if self.pending_tc_rejoin_fc_reset.len() >= MAX_PENDING_TC_REJOIN_FC_RESET {
                if let Some((&oldest_ieee, _)) = self
                    .pending_tc_rejoin_fc_reset
                    .iter()
                    .min_by_key(|&(&ieee, entry)| (entry.ts_us, ieee))
                {
                    self.pending_tc_rejoin_fc_reset.remove(&oldest_ieee);
                }
            }
        }
        let existing = self
            .pending_tc_rejoin_fc_reset
            .get(&device_ieee)
            .copied()
            .filter(|e| now_us.saturating_sub(e.ts_us) <= PENDING_TC_REJOIN_FC_RESET_TTL_US);
        self.pending_tc_rejoin_fc_reset.insert(
            device_ieee,
            crate::host::PendingTcRejoinEntry {
                ts_us: now_us,
                allow_fc_reset,
                last_read_only_nwk_fc: existing.and_then(|e| e.last_read_only_nwk_fc),
                tc_rejoin_new_short: tc_rejoin_new_short
                    .or_else(|| existing.and_then(|e| e.tc_rejoin_new_short)),
                is_direct_rejoin,
            },
        );
    }

    pub(in crate::host) fn build_encrypted_nwk_data_spinel_into(
        &mut self,
        nwk_dst: u16,
        is_unicast: bool,
        aps_payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        self.build_encrypted_nwk_data_spinel_with_ieee_inner(
            nwk_dst,
            None,
            None,
            is_unicast,
            false,
            None,
            aps_payload,
            out,
        )
    }

    pub(in crate::host) fn build_encrypted_nwk_data_spinel_direct_into(
        &mut self,
        nwk_dst: u16,
        is_unicast: bool,
        aps_payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        self.build_encrypted_nwk_data_spinel_with_ieee_inner(
            nwk_dst,
            None,
            None,
            is_unicast,
            true,
            None,
            aps_payload,
            out,
        )
    }

    pub(in crate::host) fn build_encrypted_nwk_data_spinel_with_relays(
        &mut self,
        nwk_dst: u16,
        is_unicast: bool,
        relay_override: Option<&[u16]>,
        aps_payload: &[u8],
    ) -> Result<Vec<u8>, HostError> {
        let mut buf = [0u8; 3 + MAX_PSDU_LEN];
        let len = self.build_encrypted_nwk_data_spinel_with_ieee_inner(
            nwk_dst,
            None,
            None,
            is_unicast,
            false,
            relay_override,
            aps_payload,
            &mut buf,
        )?;
        Ok(buf[..len].to_vec())
    }

    /// Return `true` when outbound unicast frames to `nwk_dst` should skip any cached multi-hop
    /// source route because the device has an active direct-hop `pending_join_timeouts` or
    /// `pending_rejoin_sleepy` entry (S12-1).
    pub(in crate::host) fn should_skip_source_route(&self, nwk_dst: u16) -> bool {
        self.short_to_ieee.get(&nwk_dst).is_some_and(|ieee| {
            let has_verified_tclk = self
                .devices
                .get(ieee)
                .and_then(|r| r.link_key)
                .is_some();
            (!has_verified_tclk
                && self.pending_join_timeouts.get(ieee).is_some_and(|pjt| {
                    pjt.parent_short == COORDINATOR_SHORT_ADDR
                        && pjt.device_short == nwk_dst
                        && self.last_tick_us < pjt.deadline_us
                }))
                || self.pending_rejoin_sleepy.get(ieee).is_some_and(|&ts| {
                    self.last_tick_us.saturating_sub(ts) <= PENDING_REJOIN_SLEEPY_TTL_US
                })
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn build_encrypted_nwk_data_spinel_with_ieee_inner(
        &mut self,
        nwk_dst: u16,
        dst_ieee: Option<u64>,
        src_ieee: Option<u64>,
        is_unicast: bool,
        force_direct: bool,
        relay_override: Option<&[u16]>,
        aps_payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        let nwk_seq = self.alloc_nwk_seq();
        let nwk_fc = self.alloc_nwk_frame_counter()?;

        let sr_relays = if !is_unicast || force_direct {
            None
        } else if let Some(relays) = relay_override.filter(|r| !r.is_empty()) {
            Some(relays)
        } else if !self.should_skip_source_route(nwk_dst) {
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

    pub(in crate::host) fn build_encrypted_nwk_data_spinel(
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

    #[inline(never)]
    pub(in crate::host) fn build_unsecured_nwk_rejoin_response_spinel(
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
    pub(in crate::host) fn build_encrypted_nwk_rejoin_response_spinel(
        &mut self,
        nwk_dst: u16,
        mac_dst: u16,
        dst_ieee: u64,
        nwk_cmd_payload: &[u8],
    ) -> Result<Vec<u8>, HostError> {
        let src_ieee = self.config.ext_addr;
        self.build_encrypted_nwk_command_spinel_with_options(
            nwk_dst,
            mac_dst,
            Some(dst_ieee),
            Some(src_ieee),
            30,
            nwk_cmd_payload,
        )
    }

    /// Build a secured 1-hop NWK `Leave` request Spinel frame per `05-3474-23` §3.4.4.2 (p. 303):
    /// `radius = 1`, `src_ieee` present (coordinator IEEE), `dst_ieee` present (target IEEE).
    #[inline(never)]
    pub fn build_encrypted_nwk_leave_request_spinel(
        &mut self,
        dst_short: u16,
        dst_ieee: u64,
        remove_children: bool,
        rejoin: bool,
    ) -> Result<Vec<u8>, HostError> {
        let leave_bytes = build_leave_cmd(&LeaveCmd {
            remove_children,
            request: true,
            rejoin,
        });
        let src_ieee = self.config.ext_addr;
        self.build_encrypted_nwk_command_spinel_with_options(
            dst_short,
            dst_short,
            Some(dst_ieee),
            Some(src_ieee),
            1,
            &leave_bytes,
        )
    }

    #[inline(never)]
    pub(in crate::host) fn build_encrypted_nwk_command_spinel_with_options(
        &mut self,
        nwk_dst: u16,
        mac_dst: u16,
        dst_ieee: Option<u64>,
        src_ieee: Option<u64>,
        radius: u8,
        nwk_cmd_payload: &[u8],
    ) -> Result<Vec<u8>, HostError> {
        let nwk_seq = self.alloc_nwk_seq();
        let nwk_fc = self.alloc_nwk_frame_counter()?;
        let mut nwk_fcf = NwkFrameControl::command_secured();
        nwk_fcf.dst_ieee = dst_ieee.is_some();
        nwk_fcf.src_ieee = src_ieee.is_some();
        let nwk_hdr = NwkHeader {
            frame_ctrl: nwk_fcf,
            dst_addr: nwk_dst,
            src_addr: COORDINATOR_SHORT_ADDR,
            radius,
            seq_num: nwk_seq,
            dst_ieee,
            src_ieee,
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

    /// Increment `nwkUpdateId` and build an NWK-encrypted broadcast (`0xFFFF`) `Network Update`
    /// (`0x0A`, PAN ID update) Spinel frame sent under the **old** PAN ID (`05-3474-23` §3.4.10, pp. 311–312).
    pub fn build_network_update_pan_id_spinel(
        &mut self,
        new_pan_id: u16,
        now_us: u64,
    ) -> Result<Vec<u8>, HostError> {
        self.config.nwk_update_id = self.config.nwk_update_id.wrapping_add(1);
        let payload = build_network_update_cmd(&NetworkUpdateCmd {
            update_type: NWK_UPDATE_TYPE_PAN_ID_UPDATE,
            epid: self.config.extended_pan_id,
            update_id: self.config.nwk_update_id,
            new_pan_id,
        });
        let bcast = crate::storm_shaper::BroadcastTx {
            dst_addr: NWK_BROADCAST_ALL,
            is_nwk_command: true,
            radius: 30,
            payload,
        };
        let mut out = [0u8; MAX_PSDU_LEN + 8];
        let len = self.build_broadcast_spinel_into(&bcast, now_us, false, &mut out)?;
        Ok(out[..len].to_vec())
    }
}
