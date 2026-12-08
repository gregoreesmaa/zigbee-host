//! Zigbee PRO Security Services (`05-3474-23` §4.3–4.7, `specs/INDEX.md` #1):
//! - APS command security (`Update-Device`, `Tunnel-Data`, `Transport-Key` NWK).
//! - Delegates BDB §10 TCLK (`Request-Key`, `Verify-Key`) commands to `bdb_13_0402::sec10_tclk`.

use alloc::boxed::Box;
use alloc::vec::Vec;

use ieee802154_core::aes_ccm::{Aes128, CcmError};
use ieee802154_core::frame::{FrameError, FrameType, MAX_PSDU_LEN};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use crate::aps_zcl::{
    build_remove_device_aps, build_switch_key_aps, build_transport_key_aps,
    build_transport_key_aps_with_cipher, decrypt_aps_command_payload_with_cipher_into,
    ApsDeliveryMode, ApsHeader, ApsZclError, RemoveDeviceCommand, SwitchKeyCommand,
    TransportKeyCommand, UpdateDeviceCommand, UpdateDeviceStatus, APS_CMD_REQUEST_KEY,
    APS_CMD_TUNNEL_DATA, APS_CMD_UPDATE_DEVICE, APS_CMD_VERIFY_KEY,
};
use crate::host::bdb_13_0402::sec10_tclk::{
    DIAG_APS_CMD_DUP, DIAG_APS_CMD_ERR, DIAG_ASSOC_JOIN, DIAG_DEV_LEAVE,
};
use crate::host::{
    HostError, HostEvent, RxApsMeta, ZigbeeHost, COORDINATOR_SHORT_ADDR, DEV_FLAG_HAS_APS_FC,
    DEV_FLAG_HAS_NWK_FC, DEV_FLAG_SENT_EXT_NONCE, SHORT_ADDR_UNKNOWN,
};
use crate::nwk::{NwkError, NwkFrameControl, NwkHeader, ZigbeeKeyType, NWK_BROADCAST_RX_ON_IDLE};
use crate::storm_shaper::BroadcastTx;

impl ZigbeeHost {
    #[inline(never)]
    pub(in crate::host) fn build_tunnel_data_outer_aps(
        &mut self,
        dst_ieee: u64,
        inner_aps_bytes: &[u8],
    ) -> Result<Vec<u8>, HostError> {
        let outer_aps_cnt = self.shaper.alloc_aps_counter();
        // Zigbee PRO `05-3474-23` §4.4.11 (p. 461) & Table 4-7 (p. 429):
        // Tunnel-Data outer APS header sets security = false, ack_request = false.
        let mut outer_aps = [0u8; MAX_PSDU_LEN];
        let hdr_len =
            ApsHeader::command(outer_aps_cnt, false, false).try_encode_into(&mut outer_aps)?;
        let total_len = hdr_len
            .checked_add(9)
            .and_then(|n| n.checked_add(inner_aps_bytes.len()))
            .ok_or(HostError::Frame(FrameError::BufferTooSmall))?;
        if total_len > MAX_PSDU_LEN {
            return Err(HostError::Frame(FrameError::BufferTooSmall));
        }
        outer_aps[hdr_len] = APS_CMD_TUNNEL_DATA;
        outer_aps[hdr_len + 1..hdr_len + 9].copy_from_slice(&dst_ieee.to_le_bytes());
        outer_aps[hdr_len + 9..total_len].copy_from_slice(inner_aps_bytes);
        let res = outer_aps[..total_len].to_vec();
        outer_aps[..total_len].zeroize();
        Ok(res)
    }

    #[inline(never)]
    pub(in crate::host) fn wrap_transport_key_via_router_spinel(
        &mut self,
        router_short: u16,
        dst_ieee: u64,
        inner_aps_bytes: &[u8],
    ) -> Result<Vec<u8>, HostError> {
        let mut outer_aps = self.build_tunnel_data_outer_aps(dst_ieee, inner_aps_bytes)?;
        let res = self.build_encrypted_nwk_data_spinel(router_short, true, &outer_aps);
        outer_aps.zeroize();
        res
    }

    /// Build a Spinel `IID 1` `StreamRaw` frame carrying an NWK-encrypted APS `Tunnel-Data`
    /// (`0x0E`) command addressed to `router_short`, wrapping the APS-encrypted `Transport-Key`
    /// (Standard Network Key) for `dst_ieee` during a router-mediated join or rejoin.
    pub fn build_transport_key_via_router_spinel(
        &mut self,
        router_short: u16,
        dst_ieee: u64,
        aps_frame_counter: u32,
        tc_link_key: &[u8; 16],
    ) -> Result<Vec<u8>, HostError> {
        let cmd = TransportKeyCommand {
            network_key: self.config.network_key,
            key_seq_num: self.config.network_key_seq_num,
            dst_ieee,
            src_ieee: self.config.ext_addr,
        };
        let inner_aps_cnt = self.shaper.alloc_aps_counter();
        let inner_aps_bytes =
            build_transport_key_aps(&cmd, inner_aps_cnt, aps_frame_counter, tc_link_key)?;
        self.wrap_transport_key_via_router_spinel(router_short, dst_ieee, &inner_aps_bytes)
    }

    #[inline(never)]
    pub(in crate::host) fn wrap_transport_key_spinel(
        &mut self,
        dst_short: u16,
        dst_ieee: u64,
        aps_bytes: &[u8],
    ) -> Result<Vec<u8>, HostError> {
        // Initial Transport-Key is sent with NWK security disabled (APS layer is encrypted with TC link key).
        let mut nwk_fcf = NwkFrameControl::data_secured();
        nwk_fcf.security = false;
        nwk_fcf.dst_ieee = true;
        nwk_fcf.src_ieee = true;
        let nwk_hdr = NwkHeader {
            frame_ctrl: nwk_fcf,
            dst_addr: dst_short,
            src_addr: COORDINATOR_SHORT_ADDR,
            radius: 1,
            seq_num: self.alloc_nwk_seq(),
            dst_ieee: Some(dst_ieee),
            src_ieee: Some(self.config.ext_addr),
            multicast_ctrl: None,
            source_route: None,
        };
        let mut nwk_buf = [0u8; MAX_PSDU_LEN];
        let hdr_len = nwk_hdr.encoded_len();
        let total_nwk = hdr_len + aps_bytes.len();
        if total_nwk > MAX_PSDU_LEN {
            return Err(HostError::Frame(FrameError::BufferTooSmall));
        }
        nwk_hdr.try_encode_into(&mut nwk_buf[..hdr_len])?;
        nwk_buf[hdr_len..total_nwk].copy_from_slice(aps_bytes);

        let frame = self.wrap_mac_data_ext_dst_spinel(dst_ieee, true, &nwk_buf[..total_nwk])?;
        self.mark_sent_ext_nonce_ieee(dst_ieee);
        self.mark_sent_ext_nonce_short(dst_short);
        Ok(frame)
    }

    /// Build a full Spinel `IID 1` `StreamRaw` frame carrying an APS-encrypted `Transport-Key`
    /// command (encrypted under the Trust Center Link Key, e.g., `ZIGBEE_ALLIANCE_09_KEY`).
    pub fn build_transport_key_spinel(
        &mut self,
        dst_short: u16,
        dst_ieee: u64,
        aps_frame_counter: u32,
        tc_link_key: &[u8; 16],
    ) -> Result<Vec<u8>, HostError> {
        let cmd = TransportKeyCommand {
            network_key: self.config.network_key,
            key_seq_num: self.config.network_key_seq_num,
            dst_ieee,
            src_ieee: self.config.ext_addr,
        };
        let aps_cnt = self.shaper.alloc_aps_counter();
        let aps_bytes = build_transport_key_aps(&cmd, aps_cnt, aps_frame_counter, tc_link_key)?;
        self.wrap_transport_key_spinel(dst_short, dst_ieee, &aps_bytes)
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub(in crate::host) fn handle_aps_command_rx(
        &mut self,
        nwk_header: &NwkHeader,
        was_relayed: bool,
        aps: &ApsHeader,
        aps_len: usize,
        nwk_payload: &[u8],
        auth_src_ieee: u64,
        auth_src_was_known: bool,
        auth_src_was_bound: bool,
        nwk_src_was_known: bool,
        aps_originator_ieee: u64,
        deferred_nwk_fc: Option<(u64, u32)>,
        now_us: u64,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        let src_addr = nwk_header.src_addr;
        let mut verified_pending_aps_fc: Option<u32> = None;
        if aps.security {
            let mut aps_dec_buf = Zeroizing::new([0u8; MAX_PSDU_LEN]);
            let (aps_fc, dec_len, used_pending_key, used_initial_join_key) = match self
                .decrypt_aps_with_device_key(
                    nwk_payload,
                    aps_len,
                    aps_originator_ieee,
                    aps_dec_buf.as_mut_slice(),
                ) {
                Ok((fc, len)) => (fc, len, false, false),
                Err(err) => {
                    let pending_res = if let Some((_, _, pending_key)) =
                        self.pending_tclk_keys.get(&aps_originator_ieee).filter(
                            |(_, expires_at_us, _)| *expires_at_us == 0 || now_us < *expires_at_us,
                        ) {
                        let pending_cipher = Aes128::new(pending_key);
                        Some(decrypt_aps_command_payload_with_cipher_into(
                            nwk_payload,
                            aps_len,
                            &pending_cipher,
                            ZigbeeKeyType::DataKey,
                            Some(aps_originator_ieee),
                            aps_dec_buf.as_mut_slice(),
                        ))
                    } else {
                        None
                    };
                    if let Some(Ok((fc, len))) = pending_res {
                        (fc, len, true, false)
                    } else {
                        // S11-2: Allow a factory-reset Zigbee 3.0 device whose verified TCLK is
                        // preserved in `self.devices` to re-pair ONLY on explicit unsecured join
                        // paths (`pending_join_timeouts`, armed by MAC Association and
                        // `UpdateDeviceStatus::StandardUnsecuredJoin`, NOT Trust Center Rejoin)
                        // when install-code policy is satisfied, strictly for
                        // `APS_CMD_REQUEST_KEY`.
                        let allow_initial_fallback = self
                            .devices
                            .get(&aps_originator_ieee)
                            .and_then(|r| r.link_key.as_ref())
                            .is_some()
                            && self
                                .pending_join_timeouts
                                .get(&aps_originator_ieee)
                                .is_some_and(|p| {
                                    now_us < p.deadline_us && p.device_short == src_addr
                                })
                            && (!self.join_uses_install_code_key
                                || self.install_code_keys.contains_key(&aps_originator_ieee));
                        let initial_fallback = if allow_initial_fallback {
                            let res = if let Some(ic_key) =
                                self.install_code_keys.get(&aps_originator_ieee)
                            {
                                let ic_cipher = Aes128::new(ic_key);
                                decrypt_aps_command_payload_with_cipher_into(
                                    nwk_payload,
                                    aps_len,
                                    &ic_cipher,
                                    ZigbeeKeyType::DataKey,
                                    Some(aps_originator_ieee),
                                    aps_dec_buf.as_mut_slice(),
                                )
                            } else {
                                let data_cipher =
                                    Aes128::new(&crate::aps_zcl::ZIGBEE_ALLIANCE_09_KEY);
                                decrypt_aps_command_payload_with_cipher_into(
                                    nwk_payload,
                                    aps_len,
                                    &data_cipher,
                                    ZigbeeKeyType::DataKey,
                                    Some(aps_originator_ieee),
                                    aps_dec_buf.as_mut_slice(),
                                )
                            };
                            match res {
                                Ok((fc, len))
                                    if aps_dec_buf[..len].first() == Some(&APS_CMD_REQUEST_KEY) =>
                                {
                                    Some((fc, len))
                                }
                                _ => None,
                            }
                        } else {
                            None
                        };
                        if let Some((fc, len)) = initial_fallback {
                            (fc, len, false, true)
                        } else {
                            let has_custom = self
                                .device_custom_link_key_ref(aps_originator_ieee)
                                .is_some();
                            let (diag_flags, ret_err) = match pending_res {
                                Some(Err(pend_err)) => {
                                    (0x80 | 3 | 0x10 | (u8::from(has_custom) << 5), pend_err)
                                }
                                _ => (0x80 | 3 | (u8::from(has_custom) << 5), err),
                            };
                            self.record_tclk_diag(
                                DIAG_APS_CMD_ERR,
                                diag_flags,
                                src_addr,
                                u16::from(aps.aps_counter),
                                now_us,
                            );
                            return Err(ret_err.into());
                        }
                    }
                }
            };
            let cmd_id = aps_dec_buf[..dec_len].first().copied().unwrap_or(0xFF);
            let is_tclk_cmd = matches!(cmd_id, APS_CMD_REQUEST_KEY | APS_CMD_VERIFY_KEY);
            let was_in_devices = self.devices.contains_key(&aps_originator_ieee);
            let prev_rx_fc_dirty_before_entry = self.rx_fc_dirty;
            let mut aps_fc_rollback: Option<(u32, bool, bool)> = None;
            if used_pending_key {
                verified_pending_aps_fc = Some(aps_fc);
            } else if !used_initial_join_key {
                let prev_rx_fc_dirty = self.rx_fc_dirty;
                let Some(rec) = self.ensure_device_entry_mut(aps_originator_ieee) else {
                    self.record_tclk_diag(
                        DIAG_APS_CMD_ERR,
                        0x80 | 4,
                        src_addr,
                        (u16::from(cmd_id) << 8) | u16::from(aps.aps_counter),
                        now_us,
                    );
                    return Err(HostError::ApsZcl(ApsZclError::ReplayDetected));
                };
                if rec.has_aps_fc() && aps_fc <= rec.incoming_aps_fc {
                    if deferred_nwk_fc.is_none()
                        && aps_fc == rec.incoming_aps_fc
                        && aps.ack_request
                        && self
                            .aps_dup_table
                            .contains(src_addr, aps.aps_counter, now_us)
                    {
                        // Never suppress Request-Key / Verify-Key retries: re-dispatch so
                        // Transport-Key(TCLK) or Confirm-Key(SUCCESS) is re-transmitted.
                        if !is_tclk_cmd {
                            self.record_tclk_diag(
                                DIAG_APS_CMD_DUP,
                                0x03,
                                src_addr,
                                (u16::from(cmd_id) << 8) | u16::from(aps.aps_counter),
                                now_us,
                            );
                            self.maybe_enqueue_aps_ack(src_addr, aps, now_us);
                            return Ok((
                                HostEvent::DuplicateApsFrame {
                                    src_addr,
                                    aps_counter: aps.aps_counter,
                                },
                                None,
                            ));
                        }
                    } else {
                        self.record_tclk_diag(
                            DIAG_APS_CMD_ERR,
                            0x80 | 5,
                            src_addr,
                            (u16::from(cmd_id) << 8) | u16::from(aps.aps_counter),
                            now_us,
                        );
                        return Err(HostError::ApsZcl(ApsZclError::ReplayDetected));
                    }
                } else {
                    aps_fc_rollback =
                        Some((rec.incoming_aps_fc, rec.has_aps_fc(), prev_rx_fc_dirty));
                    rec.incoming_aps_fc = aps_fc;
                    rec.flags |= DEV_FLAG_HAS_APS_FC;
                    self.rx_fc_dirty = true;
                }
            }
            // Per Zigbee PRO `05-3474-23` §2.2.8.4.2 (PDF pp. 101-102), reject duplicate
            // APS commands unconditionally (including `ack_request == false`), except TCLK
            // `Request-Key`/`Verify-Key` retries which must re-dispatch.
            if !is_tclk_cmd
                && self
                    .aps_dup_table
                    .contains(src_addr, aps.aps_counter, now_us)
            {
                if !was_in_devices {
                    self.devices.remove(&aps_originator_ieee);
                    self.rx_fc_dirty = prev_rx_fc_dirty_before_entry;
                } else if let Some((prev_aps_fc, prev_has_aps_fc, prev_rx_fc_dirty)) =
                    aps_fc_rollback
                {
                    if let Some(rec) = self.devices.get_mut(&aps_originator_ieee) {
                        rec.incoming_aps_fc = prev_aps_fc;
                        if prev_has_aps_fc {
                            rec.flags |= DEV_FLAG_HAS_APS_FC;
                        } else {
                            rec.flags &= !DEV_FLAG_HAS_APS_FC;
                        }
                    }
                    self.rx_fc_dirty = prev_rx_fc_dirty;
                }
                self.record_tclk_diag(
                    DIAG_APS_CMD_DUP,
                    0x01,
                    src_addr,
                    (u16::from(cmd_id) << 8) | u16::from(aps.aps_counter),
                    now_us,
                );
                self.maybe_enqueue_aps_ack(src_addr, aps, now_us);
                return Ok((
                    HostEvent::DuplicateApsFrame {
                        src_addr,
                        aps_counter: aps.aps_counter,
                    },
                    None,
                ));
            }
            let originator_was_known = self.install_code_keys.contains_key(&aps_originator_ieee)
                || if aps_originator_ieee == auth_src_ieee {
                    auth_src_was_known || auth_src_was_bound
                } else if nwk_header.src_ieee == Some(aps_originator_ieee) {
                    nwk_src_was_known
                } else {
                    self.is_known_joined_device(aps_originator_ieee)
                        || self.short_to_ieee.get(&src_addr) == Some(&aps_originator_ieee)
                };
            let res = match self.dispatch_aps_command_payload(
                nwk_header,
                was_relayed,
                aps,
                &aps_dec_buf[..dec_len],
                aps_originator_ieee,
                originator_was_known,
                used_initial_join_key,
                verified_pending_aps_fc,
                deferred_nwk_fc,
                now_us,
            ) {
                Ok(res) => {
                    if !was_in_devices && matches!(res.0, HostEvent::IgnoredMacFrame(_)) {
                        self.devices.remove(&aps_originator_ieee);
                        self.rx_fc_dirty = prev_rx_fc_dirty_before_entry;
                    }
                    res
                }
                Err(err @ HostError::MissingPendingTclk(_)) => {
                    self.record_tclk_diag(
                        DIAG_APS_CMD_ERR,
                        0x80 | 10,
                        src_addr,
                        (u16::from(cmd_id) << 8) | u16::from(aps.aps_counter),
                        now_us,
                    );
                    if !was_in_devices {
                        self.devices.remove(&aps_originator_ieee);
                        self.rx_fc_dirty = prev_rx_fc_dirty_before_entry;
                    } else if let Some((prev_aps_fc, prev_has_aps_fc, prev_rx_fc_dirty)) =
                        aps_fc_rollback
                    {
                        if let Some(rec) = self.devices.get_mut(&aps_originator_ieee) {
                            rec.incoming_aps_fc = prev_aps_fc;
                            if prev_has_aps_fc {
                                rec.flags |= DEV_FLAG_HAS_APS_FC;
                            } else {
                                rec.flags &= !DEV_FLAG_HAS_APS_FC;
                            }
                        }
                        self.rx_fc_dirty = prev_rx_fc_dirty;
                    }
                    return Err(err);
                }
                Err(err) => {
                    if !was_in_devices {
                        self.devices.remove(&aps_originator_ieee);
                        self.rx_fc_dirty = prev_rx_fc_dirty_before_entry;
                    } else if let Some((prev_aps_fc, prev_has_aps_fc, prev_rx_fc_dirty)) =
                        aps_fc_rollback
                    {
                        if let Some(rec) = self.devices.get_mut(&aps_originator_ieee) {
                            rec.incoming_aps_fc = prev_aps_fc;
                            if prev_has_aps_fc {
                                rec.flags |= DEV_FLAG_HAS_APS_FC;
                            } else {
                                rec.flags &= !DEV_FLAG_HAS_APS_FC;
                            }
                        }
                        self.rx_fc_dirty = prev_rx_fc_dirty;
                    }
                    if cmd_id != APS_CMD_UPDATE_DEVICE {
                        let code = Self::aps_cmd_err_code(&err);
                        self.record_tclk_diag(
                            DIAG_APS_CMD_ERR,
                            0x80 | code,
                            src_addr,
                            (u16::from(cmd_id) << 8) | u16::from(aps.aps_counter),
                            now_us,
                        );
                    }
                    return Err(err);
                }
            };
            // S11-2: Re-anchor deferred NWK FC only after proving key possession via an
            // APS-secured command with strictly increasing incoming_aps_fc (`aps_fc_rollback.is_some()`).
            if aps_fc_rollback.is_some() {
                if let Some((fc_ieee, nwk_fc)) =
                    deferred_nwk_fc.filter(|&(ieee, _)| ieee == aps_originator_ieee)
                {
                    if let Some(rec) = self.ensure_device_entry_mut(fc_ieee) {
                        rec.incoming_nwk_fc = nwk_fc;
                        rec.flags |= DEV_FLAG_HAS_NWK_FC;
                        self.rx_fc_dirty = true;
                    }
                    if let Some(entry) = self.pending_tc_rejoin_fc_reset.get_mut(&fc_ieee) {
                        if entry.tc_rejoin_new_short.is_some() {
                            entry.allow_fc_reset = false;
                        } else {
                            self.pending_tc_rejoin_fc_reset.remove(&fc_ieee);
                        }
                    }
                } else if (was_relayed || auth_src_ieee != aps_originator_ieee)
                    && self
                        .pending_tc_rejoin_fc_reset
                        .get(&aps_originator_ieee)
                        .is_some_and(|entry| {
                            entry.allow_fc_reset
                                && now_us.saturating_sub(entry.ts_us)
                                    <= crate::host::PENDING_TC_REJOIN_FC_RESET_TTL_US
                        })
                {
                    if let Some(entry) = self
                        .pending_tc_rejoin_fc_reset
                        .get_mut(&aps_originator_ieee)
                    {
                        if entry.tc_rejoin_new_short.is_some() {
                            entry.allow_fc_reset = false;
                        } else {
                            self.pending_tc_rejoin_fc_reset.remove(&aps_originator_ieee);
                        }
                    }
                    if let Some(rec) = self.ensure_device_entry_mut(aps_originator_ieee) {
                        rec.incoming_nwk_fc = 0;
                        rec.flags &= !DEV_FLAG_HAS_NWK_FC;
                        self.rx_fc_dirty = true;
                    }
                    self.prev_nwk_incoming_fc.remove(&aps_originator_ieee);
                }
            }
            self.aps_dup_table
                .check_and_insert(src_addr, aps.aps_counter, now_us);
            Ok(res)
        } else {
            let cmd_id = nwk_payload[aps_len..].first().copied().unwrap_or(0xFF);
            let bypass_aps_dup = cmd_id == APS_CMD_REQUEST_KEY
                || (cmd_id == APS_CMD_VERIFY_KEY
                    && (self.has_active_pending_tclk(aps_originator_ieee, now_us)
                        || self
                            .pending_tclk_cmd_retries
                            .iter()
                            .any(|r| r.src_short == src_addr)
                        || self.last_confirm_keys.iter().any(|&(s, _, ts)| {
                            s == src_addr
                                && now_us.saturating_sub(ts)
                                    <= crate::host::VERIFY_KEY_RETRY_GRACE_US
                        })));
            if !bypass_aps_dup
                && self
                    .aps_dup_table
                    .contains(src_addr, aps.aps_counter, now_us)
            {
                self.record_tclk_diag(
                    DIAG_APS_CMD_DUP,
                    0x00,
                    src_addr,
                    (u16::from(cmd_id) << 8) | u16::from(aps.aps_counter),
                    now_us,
                );
                self.maybe_enqueue_aps_ack(src_addr, aps, now_us);
                return Ok((
                    HostEvent::DuplicateApsFrame {
                        src_addr,
                        aps_counter: aps.aps_counter,
                    },
                    None,
                ));
            }
            let originator_was_known = self.install_code_keys.contains_key(&aps_originator_ieee)
                || if aps_originator_ieee == auth_src_ieee {
                    auth_src_was_known || auth_src_was_bound
                } else if nwk_header.src_ieee == Some(aps_originator_ieee) {
                    nwk_src_was_known
                } else {
                    self.is_known_joined_device(aps_originator_ieee)
                        || self.short_to_ieee.get(&src_addr) == Some(&aps_originator_ieee)
                };
            let res = match self.dispatch_aps_command_payload(
                nwk_header,
                was_relayed,
                aps,
                &nwk_payload[aps_len..],
                aps_originator_ieee,
                originator_was_known,
                false,
                verified_pending_aps_fc,
                deferred_nwk_fc,
                now_us,
            ) {
                Ok(res) => res,
                Err(err) => {
                    if cmd_id != APS_CMD_UPDATE_DEVICE {
                        let code = Self::aps_cmd_err_code(&err);
                        self.record_tclk_diag(
                            DIAG_APS_CMD_ERR,
                            code,
                            src_addr,
                            (u16::from(cmd_id) << 8) | u16::from(aps.aps_counter),
                            now_us,
                        );
                    }
                    return Err(err);
                }
            };
            let skip_dup_insert = cmd_id == APS_CMD_REQUEST_KEY;
            if !skip_dup_insert {
                self.aps_dup_table
                    .check_and_insert(src_addr, aps.aps_counter, now_us);
            }
            Ok(res)
        }
    }

    #[inline]
    pub(in crate::host) fn aps_cmd_err_code(err: &HostError) -> u8 {
        match err {
            HostError::ApsZcl(ApsZclError::TooShort) => 6,
            HostError::ApsZcl(ApsZclError::Crypto(_)) => 7,
            HostError::ApsZcl(ApsZclError::InvalidDeliveryMode(_)) => 8,
            HostError::ApsZcl(ApsZclError::SecurityNotEnabled) => 9,
            HostError::MissingPendingTclk(_) => 10,
            _ => 11,
        }
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub(in crate::host) fn dispatch_aps_command_payload(
        &mut self,
        nwk_header: &NwkHeader,
        was_relayed: bool,
        aps: &ApsHeader,
        cmd_payload: &[u8],
        aps_originator_ieee: u64,
        originator_was_known: bool,
        used_initial_join_key: bool,
        verified_pending_aps_fc: Option<u32>,
        deferred_nwk_fc: Option<(u64, u32)>,
        now_us: u64,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        let src_addr = nwk_header.src_addr;
        let cmd_id = *cmd_payload.first().ok_or(ApsZclError::TooShort)?;
        if verified_pending_aps_fc.is_some() && cmd_id != APS_CMD_VERIFY_KEY {
            return Err(HostError::ApsZcl(ApsZclError::Crypto(CcmError::AuthFailed)));
        }
        match cmd_id {
            APS_CMD_UPDATE_DEVICE => {
                if aps.delivery_mode != ApsDeliveryMode::Unicast
                    || nwk_header.dst_addr != COORDINATOR_SHORT_ADDR
                {
                    return Err(HostError::ApsZcl(ApsZclError::InvalidDeliveryMode(
                        aps.delivery_mode as u8,
                    )));
                }
                if !originator_was_known {
                    return Err(HostError::ApsZcl(ApsZclError::Crypto(CcmError::AuthFailed)));
                }
                let originator_has_unique_key = self
                    .device_custom_link_key_ref(aps_originator_ieee)
                    .is_some();
                if !aps.security && originator_has_unique_key {
                    return Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled));
                }
                let upd = UpdateDeviceCommand::parse(cmd_payload)?;
                // Zigbee PRO `05-3474-23` §4.4.1.3 Table 4-7 (p. 429) & §4.4.1.4 (p. 430):
                // Accept APS-encrypted Update-Device from routers using either a unique TCLK
                // or the well-known `ZigBeeAlliance09` key in mixed Zigbee 3.0 + HA 1.2 meshes;
                // still require `aps.security == true` for DeviceLeft or children with custom keys.
                if (upd.status == UpdateDeviceStatus::DeviceLeft
                    || self.device_custom_link_key_ref(upd.device_ieee).is_some())
                    && !aps.security
                {
                    return Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled));
                }
                if upd.status == UpdateDeviceStatus::DeviceLeft
                    && self
                        .devices
                        .get(&upd.device_ieee)
                        .and_then(|r| r.link_key)
                        .is_some()
                    && !originator_has_unique_key
                {
                    return Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled));
                }
                let event = self.handle_update_device_inner(
                    src_addr,
                    upd,
                    originator_has_unique_key,
                    was_relayed,
                    now_us,
                )?;
                if aps.security && !matches!(event, HostEvent::IgnoredMacFrame(_)) {
                    self.maybe_enqueue_aps_ack_critical(src_addr, aps, now_us);
                } else {
                    self.maybe_enqueue_aps_ack(src_addr, aps, now_us);
                }
                return Ok((event, None));
            }
            APS_CMD_REQUEST_KEY => {
                return self.handle_aps_request_key_cmd(
                    nwk_header,
                    aps,
                    cmd_payload,
                    aps_originator_ieee,
                    used_initial_join_key,
                    was_relayed,
                    now_us,
                );
            }
            APS_CMD_VERIFY_KEY => {
                return self.handle_aps_verify_key_cmd(
                    nwk_header,
                    aps,
                    cmd_payload,
                    aps_originator_ieee,
                    verified_pending_aps_fc,
                    deferred_nwk_fc,
                    was_relayed,
                    now_us,
                );
            }
            _ => {}
        }

        Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None))
    }

    pub fn handle_update_device(
        &mut self,
        parent_short: u16,
        upd: UpdateDeviceCommand,
        now_us: u64,
    ) -> Result<HostEvent, HostError> {
        self.handle_update_device_inner(parent_short, upd, true, false, now_us)
    }

    fn handle_update_device_inner(
        &mut self,
        parent_short: u16,
        upd: UpdateDeviceCommand,
        originator_has_unique_key: bool,
        was_relayed: bool,
        now_us: u64,
    ) -> Result<HostEvent, HostError> {
        if upd.device_ieee == self.config.ext_addr
            || upd.device_ieee == 0
            || upd.device_ieee == u64::MAX
            || upd.device_short == COORDINATOR_SHORT_ADDR
            || upd.device_short >= 0xFFF8
        {
            return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
        }
        match upd.status {
            UpdateDeviceStatus::DeviceLeft => {
                if self.end_device_children.contains(&upd.device_ieee) {
                    return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                }
                let known_short = self.ieee_to_short(upd.device_ieee);
                if known_short
                    .into_iter()
                    .chain(core::iter::once(upd.device_short))
                    .any(|s| {
                        self.neighbors.get(s).is_some_and(|n| {
                            n.device_type == crate::nwk::DeviceType::Router
                                && n.ext_addr.is_none_or(|e| e == upd.device_ieee)
                        })
                    })
                {
                    return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                }
                let child_has_verified_tclk = self
                    .devices
                    .get(&upd.device_ieee)
                    .and_then(|r| r.link_key)
                    .is_some();
                if child_has_verified_tclk {
                    let wrong_short = known_short.is_some_and(|ks| ks != upd.device_short);
                    let route_short = known_short.or_else(|| {
                        self.short_to_ieee
                            .get(&upd.device_short)
                            .is_none_or(|&e| e == upd.device_ieee)
                            .then_some(upd.device_short)
                    });
                    let wrong_parent = route_short.is_some_and(|s| {
                        self.source_routes
                            .get_relays(s)
                            .is_some_and(|r| r.first() != Some(&parent_short))
                    });
                    if wrong_short || wrong_parent {
                        return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                    }
                    // Z11-3: Preserve verified TCLK on third-party Update-Device(DeviceLeft),
                    // clearing only transient routing/neighbor/indirect state (matching NWK Leave),
                    // without clobbering a reassigned short address owned by another IEEE.
                    let owns_short = self
                        .short_to_ieee
                        .get(&upd.device_short)
                        .is_none_or(|&e| e == upd.device_ieee);
                    let mut child_state_changed = self.remove_end_device_child(upd.device_ieee);
                    self.clear_aged_out_child(upd.device_ieee);
                    self.pending_rejoin_sleepy.remove(&upd.device_ieee);
                    if self.indirect_tx_queue.remove(&upd.device_ieee).is_some() {
                        if self.indirect_tx_queue.is_empty() {
                            self.next_indirect_tx_expiry_us = u64::MAX;
                        }
                        for frame in self.build_src_match_remove_frames(upd.device_ieee) {
                            self.push_immediate_tx(frame);
                        }
                    }
                    for frame in self.remove_rejoin_poll_aliases_for_ieee(upd.device_ieee) {
                        self.push_immediate_tx(frame);
                    }
                    if owns_short {
                        self.source_routes.invalidate_addr(upd.device_short);
                        self.neighbors.remove(upd.device_short);
                        self.neighbor_link_costs.remove(&upd.device_short);
                        child_state_changed |= self.sleepy_neighbors.remove(&upd.device_short);
                        child_state_changed |=
                            self.end_device_timeouts.remove(&upd.device_short).is_some();
                        self.shaper.purge_device(upd.device_short);
                        self.clear_aps_frag_slots_for(upd.device_short, Some(upd.device_ieee));
                        self.pending_tclk_cmd_retries
                            .retain(|r| r.src_short != upd.device_short);
                        self.last_confirm_keys
                            .retain(|&(s, _, _)| s != upd.device_short);
                    } else {
                        self.clear_aps_frag_slots_for(SHORT_ADDR_UNKNOWN, Some(upd.device_ieee));
                    }
                    self.clear_pending_tunnel_retry(upd.device_ieee);
                    self.pending_join_timeouts.remove(&upd.device_ieee);
                    if child_state_changed {
                        self.addr_table_dirty = true;
                    }
                } else {
                    self.purge_device_state(upd.device_short, upd.device_ieee);
                }
                self.last_device_left_flags = (false, false);
                self.record_tclk_diag(
                    DIAG_DEV_LEAVE,
                    0x02,
                    upd.device_short,
                    (upd.device_ieee & 0xFFFF) as u16,
                    now_us,
                );
                Ok(HostEvent::DeviceLeft {
                    short_addr: upd.device_short,
                    ieee: upd.device_ieee,
                    rejoin: false,
                })
            }
            UpdateDeviceStatus::StandardUnsecuredJoin => {
                self.record_tclk_diag(
                    DIAG_ASSOC_JOIN,
                    0x02,
                    upd.device_short,
                    (upd.device_ieee & 0xFFFF) as u16,
                    now_us,
                );
                if !(self.is_permit_join_open(now_us)
                    && (!self.join_uses_install_code_key
                        || self.install_code_keys.contains_key(&upd.device_ieee)))
                {
                    return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                }
                if !self.has_pending_join_capacity_for_parent(
                    upd.device_ieee,
                    parent_short,
                    now_us,
                ) {
                    return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                }
                if upd.device_short != COORDINATOR_SHORT_ADDR && upd.device_short < 0xFFF8 {
                    if let Some(&existing_ieee) = self.short_to_ieee.get(&upd.device_short) {
                        if existing_ieee != upd.device_ieee {
                            let existing_has_verified_tclk = self
                                .devices
                                .get(&existing_ieee)
                                .and_then(|r| r.link_key)
                                .is_some();
                            if existing_has_verified_tclk || !self.is_permit_join_open(now_us) {
                                return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                            }
                        }
                    }
                }
                let child_has_verified_tclk = self
                    .devices
                    .get(&upd.device_ieee)
                    .and_then(|r| r.link_key)
                    .is_some();
                if child_has_verified_tclk {
                    // X11-1/X11-2: Never allow a third-party router's `Update-Device`
                    // (even one with a unique link key) to wipe an existing verified TCLK
                    // or reset its frame counters before `Verify-Key` succeeds; arm pending
                    // FC reset so a legitimate factory-reset device can re-pair via S12-1.
                    self.record_pending_tc_rejoin_fc_reset_full(
                        upd.device_ieee,
                        now_us,
                        true,
                        None,
                        parent_short == COORDINATOR_SHORT_ADDR,
                    );
                    if upd.device_short != COORDINATOR_SHORT_ADDR
                        && upd.device_short < 0xFFF8
                        && !self.short_to_ieee.contains_key(&upd.device_short)
                    {
                        self.seed_fallback_source_route_from_parent(
                            parent_short,
                            upd.device_short,
                            now_us,
                        );
                    }
                } else {
                    self.handle_direct_child_roamed(
                        parent_short,
                        upd.device_short,
                        upd.device_ieee,
                    );
                    if upd.device_short != COORDINATOR_SHORT_ADDR && upd.device_short < 0xFFF8 {
                        if !self.bind_short_to_ieee_with_eviction(
                            upd.device_short,
                            upd.device_ieee,
                            true,
                        ) {
                            return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                        }
                        self.seed_fallback_source_route_from_parent(
                            parent_short,
                            upd.device_short,
                            now_us,
                        );
                    }
                    let mut remove_rec = false;
                    if let Some(rec) = self.devices.get_mut(&upd.device_ieee) {
                        if let Some(ref mut k) = rec.link_key {
                            k.zeroize();
                            self.addr_table_dirty = true;
                        }
                        rec.link_key = None;
                        rec.incoming_nwk_fc = 0;
                        rec.incoming_aps_fc = 0;
                        rec.flags = 0;
                        self.rx_fc_dirty = true;
                        remove_rec = rec.is_empty();
                    }
                    if remove_rec {
                        self.devices.remove(&upd.device_ieee);
                        self.addr_table_dirty = true;
                    }
                    self.invalidate_export_order();
                    self.prev_nwk_incoming_fc.remove(&upd.device_ieee);
                    self.invalidate_tclk_cipher_cache(upd.device_ieee);
                    self.pending_tclk_keys.remove(&upd.device_ieee);
                    self.aps_dup_table.remove_src(upd.device_short);
                    self.shaper.purge_device(upd.device_short);
                }
                self.record_pending_join_timeout(
                    upd.device_ieee,
                    parent_short,
                    upd.device_short,
                    now_us,
                );
                let aps_fc = self.alloc_aps_frame_counter()?;
                let cmd = TransportKeyCommand {
                    network_key: self.config.network_key,
                    key_seq_num: self.config.network_key_seq_num,
                    dst_ieee: upd.device_ieee,
                    src_ieee: self.config.ext_addr,
                };
                let aps_cnt = self.shaper.alloc_aps_counter();
                let aps_res = if let Some(ic_key) = self.install_code_keys.get(&upd.device_ieee) {
                    build_transport_key_aps(&cmd, aps_cnt, aps_fc, ic_key)
                } else {
                    let ktk_cipher =
                        Aes128::new(&crate::aps_zcl::ZIGBEE_ALLIANCE_09_KEY_TRANSPORT_KEY);
                    build_transport_key_aps_with_cipher(&cmd, aps_cnt, aps_fc, &ktk_cipher)
                };
                let aps_bytes = aps_res.map_err(HostError::from)?;
                if parent_short == COORDINATOR_SHORT_ADDR {
                    let frame = self.wrap_transport_key_spinel(
                        upd.device_short,
                        upd.device_ieee,
                        &aps_bytes,
                    )?;
                    self.enqueue_indirect_or_immediate_for_ieee(
                        upd.device_ieee,
                        upd.device_short,
                        frame,
                        now_us,
                    );
                } else {
                    let outer_aps_bytes =
                        self.build_tunnel_data_outer_aps(upd.device_ieee, &aps_bytes)?;
                    let frame =
                        self.build_encrypted_nwk_data_spinel(parent_short, true, &outer_aps_bytes)?;
                    self.push_immediate_tx(frame);
                    self.enqueue_pending_tunnel_retry(
                        upd.device_ieee,
                        parent_short,
                        outer_aps_bytes,
                        true,
                        now_us,
                    );
                    if was_relayed {
                        self.maybe_enqueue_failover_mtorr(now_us);
                    }
                }
                Ok(HostEvent::UpdateDevice {
                    parent_short,
                    cmd: upd,
                })
            }
            UpdateDeviceStatus::StandardSecuredRejoin => {
                // Zigbee PRO r22 §4.6.3.2.2: the device already possesses the active network key
                // and completed a NWK-secured rejoin. Update topology/parent state only without
                // queuing a Transport-Key (Network Key) frame.
                if !self.is_known_joined_device(upd.device_ieee)
                    && !self.install_code_keys.contains_key(&upd.device_ieee)
                    && (!self.is_permit_join_open(now_us) || self.join_uses_install_code_key)
                {
                    return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                }
                let child_has_verified_tclk = self
                    .devices
                    .get(&upd.device_ieee)
                    .and_then(|r| r.link_key)
                    .is_some();
                if child_has_verified_tclk && !originator_has_unique_key {
                    return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                }
                if upd.device_short != COORDINATOR_SHORT_ADDR && upd.device_short < 0xFFF8 {
                    if let Some(&existing_ieee) = self.short_to_ieee.get(&upd.device_short) {
                        if existing_ieee != upd.device_ieee {
                            let existing_has_verified_tclk = self
                                .devices
                                .get(&existing_ieee)
                                .and_then(|r| r.link_key)
                                .is_some();
                            if existing_has_verified_tclk || !self.is_permit_join_open(now_us) {
                                return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                            }
                        }
                    }
                }
                self.handle_direct_child_roamed(parent_short, upd.device_short, upd.device_ieee);
                if upd.device_short != COORDINATOR_SHORT_ADDR && upd.device_short < 0xFFF8 {
                    if !self.bind_short_to_ieee(upd.device_short, upd.device_ieee) {
                        return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                    }
                    self.seed_fallback_source_route_from_parent(
                        parent_short,
                        upd.device_short,
                        now_us,
                    );
                }
                Ok(HostEvent::UpdateDevice {
                    parent_short,
                    cmd: upd,
                })
            }
            UpdateDeviceStatus::TrustCenterRejoin => {
                // Zigbee PRO `05-3474-23` §4.7.3 Table 4-42 (pp. 511–512) & §4.7.3.2 (p. 516):
                // Allow TC Rejoin for devices with a unique/install-code key, or for already-joined
                // HA 1.2 / non-TCLK devices in `self.devices` when `allow_rejoins_with_well_known_key`
                // is enabled (default `true`, matching EmberZNet/Z-Stack/`zigbee-on-host`).
                let has_unique_key = self.device_custom_link_key_ref(upd.device_ieee).is_some();
                let is_known_well_known = self.config.allow_rejoins_with_well_known_key
                    && !self.join_uses_install_code_key
                    && self.is_known_joined_device(upd.device_ieee);
                if !(has_unique_key
                    || is_known_well_known
                    || (self.is_permit_join_open(now_us) && !self.join_uses_install_code_key))
                {
                    return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                }
                if !has_unique_key
                    && !is_known_well_known
                    && !self.has_pending_join_capacity_for_parent(
                        upd.device_ieee,
                        parent_short,
                        now_us,
                    )
                {
                    return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                }
                let rate_ok = if originator_has_unique_key {
                    self.check_and_record_router_tc_rejoin_rate_limit(upd.device_ieee, now_us)
                } else {
                    self.check_and_record_unsecured_rejoin_rate_limit(upd.device_ieee, now_us)
                };
                if !rate_ok {
                    return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                }
                let child_has_verified_tclk = self
                    .devices
                    .get(&upd.device_ieee)
                    .and_then(|r| r.link_key)
                    .is_some();
                if child_has_verified_tclk {
                    // X11-1/X11-2: Never allow any router's `Update-Device(TrustCenterRejoin)`
                    // to immediately reset a verified-TCLK device's incoming NWK FC, rebind
                    // `short_to_ieee`, or evict a direct child; always defer via
                    // `pending_tc_rejoin_fc_reset` until the device proves possession of its TCLK.
                    let tc_rejoin_new_short = if originator_has_unique_key
                        && upd.device_short != COORDINATOR_SHORT_ADDR
                        && upd.device_short < 0xFFF8
                        && (parent_short != COORDINATOR_SHORT_ADDR
                            || self
                                .ieee_to_short(upd.device_ieee)
                                .is_some_and(|old_short| old_short != upd.device_short))
                        && self
                            .short_to_ieee
                            .get(&upd.device_short)
                            .is_none_or(|&existing_ieee| {
                                existing_ieee == upd.device_ieee
                                    || self
                                        .devices
                                        .get(&existing_ieee)
                                        .and_then(|r| r.link_key.as_ref())
                                        .is_none()
                            }) {
                        Some((upd.device_short, parent_short))
                    } else {
                        None
                    };
                    self.record_pending_tc_rejoin_fc_reset_full(
                        upd.device_ieee,
                        now_us,
                        true,
                        tc_rejoin_new_short,
                        parent_short == COORDINATOR_SHORT_ADDR,
                    );
                    if let Some((new_short, route_parent)) = tc_rejoin_new_short {
                        if !self.short_to_ieee.contains_key(&new_short) {
                            self.seed_fallback_source_route_from_parent(
                                route_parent,
                                new_short,
                                now_us,
                            );
                        }
                    }
                } else {
                    if upd.device_short != COORDINATOR_SHORT_ADDR && upd.device_short < 0xFFF8 {
                        if let Some(&existing_ieee) = self.short_to_ieee.get(&upd.device_short) {
                            if existing_ieee != upd.device_ieee {
                                let existing_has_verified_tclk = self
                                    .devices
                                    .get(&existing_ieee)
                                    .and_then(|r| r.link_key)
                                    .is_some();
                                if existing_has_verified_tclk || !self.is_permit_join_open(now_us) {
                                    return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                                }
                            }
                        }
                    }
                    self.handle_direct_child_roamed(
                        parent_short,
                        upd.device_short,
                        upd.device_ieee,
                    );
                    if upd.device_short != COORDINATOR_SHORT_ADDR && upd.device_short < 0xFFF8 {
                        if !self.bind_short_to_ieee_with_eviction(
                            upd.device_short,
                            upd.device_ieee,
                            true,
                        ) {
                            return Ok(HostEvent::IgnoredMacFrame(FrameType::Data));
                        }
                        self.seed_fallback_source_route_from_parent(
                            parent_short,
                            upd.device_short,
                            now_us,
                        );
                    }
                    if let Some(rec) = self.devices.get_mut(&upd.device_ieee) {
                        // Authenticated router-mediated Trust Center Rejoin: reset incoming
                        // NWK frame counter so the rejoined device is not locked out by replay checks.
                        rec.incoming_nwk_fc = 0;
                        rec.flags &= !(DEV_FLAG_HAS_NWK_FC | DEV_FLAG_SENT_EXT_NONCE);
                        self.rx_fc_dirty = true;
                    }
                    self.prev_nwk_incoming_fc.remove(&upd.device_ieee);
                    self.aps_dup_table.remove_src(upd.device_short);
                    self.shaper.purge_device(upd.device_short);
                }
                if !has_unique_key && !is_known_well_known {
                    self.record_pending_join_timeout(
                        upd.device_ieee,
                        parent_short,
                        upd.device_short,
                        now_us,
                    );
                }
                let aps_fc = self.alloc_aps_frame_counter()?;
                let cmd = TransportKeyCommand {
                    network_key: self.config.network_key,
                    key_seq_num: self.config.network_key_seq_num,
                    dst_ieee: upd.device_ieee,
                    src_ieee: self.config.ext_addr,
                };
                let aps_cnt = self.shaper.alloc_aps_counter();
                let aps_res =
                    if let Some(custom_key) = self.device_custom_link_key_ref(upd.device_ieee) {
                        build_transport_key_aps(&cmd, aps_cnt, aps_fc, custom_key)
                    } else {
                        let ktk_cipher =
                            Aes128::new(&crate::aps_zcl::ZIGBEE_ALLIANCE_09_KEY_TRANSPORT_KEY);
                        build_transport_key_aps_with_cipher(&cmd, aps_cnt, aps_fc, &ktk_cipher)
                    };
                let aps_bytes = aps_res.map_err(HostError::from)?;
                if parent_short == COORDINATOR_SHORT_ADDR {
                    let frame = self.wrap_transport_key_spinel(
                        upd.device_short,
                        upd.device_ieee,
                        &aps_bytes,
                    )?;
                    self.enqueue_indirect_or_immediate_for_ieee(
                        upd.device_ieee,
                        upd.device_short,
                        frame,
                        now_us,
                    );
                } else {
                    let outer_aps_bytes =
                        self.build_tunnel_data_outer_aps(upd.device_ieee, &aps_bytes)?;
                    let frame =
                        self.build_encrypted_nwk_data_spinel(parent_short, true, &outer_aps_bytes)?;
                    self.push_immediate_tx(frame);
                    self.enqueue_pending_tunnel_retry(
                        upd.device_ieee,
                        parent_short,
                        outer_aps_bytes,
                        false,
                        now_us,
                    );
                    if was_relayed {
                        self.maybe_enqueue_failover_mtorr(now_us);
                    }
                }
                Ok(HostEvent::UpdateDevice {
                    parent_short,
                    cmd: upd,
                })
            }
        }
    }

    /// Build a Spinel `IID 1` `StreamRaw` frame carrying an NWK+APS-encrypted APS `Remove-Device`
    /// (`0x07`) command addressed to `parent_short` requesting removal of `target_ieee`
    /// (`05-3474-23` §4.4.11.3, pp. 465–466; §4.4.1.3 Table 4-7, p. 429).
    pub fn build_remove_device_spinel(
        &mut self,
        parent_short: u16,
        parent_ieee: u64,
        target_ieee: u64,
    ) -> Result<Vec<u8>, HostError> {
        let cmd = RemoveDeviceCommand { target_ieee };
        let aps_cnt = self.shaper.alloc_aps_counter();
        let aps_fc = self.alloc_aps_frame_counter()?;
        let mut parent_key = self.device_link_key(parent_ieee);
        let aps_res =
            build_remove_device_aps(&cmd, aps_cnt, aps_fc, self.config.ext_addr, &parent_key);
        parent_key.zeroize();
        let aps_bytes = aps_res?;
        self.build_encrypted_nwk_data_spinel(parent_short, true, &aps_bytes)
    }

    /// Build and enqueue an APS `Remove-Device` (`0x07`) command to `parent_short`.
    pub fn enqueue_remove_device(
        &mut self,
        parent_short: u16,
        parent_ieee: u64,
        target_ieee: u64,
        now_us: u64,
    ) -> Result<(), HostError> {
        let frame = self.build_remove_device_spinel(parent_short, parent_ieee, target_ieee)?;
        self.enqueue_reply_spinel(parent_short, frame, now_us);
        Ok(())
    }

    /// Build a Spinel `IID 1` `StreamRaw` frame carrying an NWK-encrypted broadcast (`0xFFFD`)
    /// APS `Switch-Key` (`0x09`) command announcing `key_seq_num` (`05-3474-23` §4.4.11.5 p. 467,
    /// §4.4.1.3 Table 4-7 p. 429, §4.7.3.12.5 p. 523).
    pub fn build_switch_key_broadcast_spinel(
        &mut self,
        key_seq_num: u8,
    ) -> Result<Vec<u8>, HostError> {
        let aps_cnt = self.shaper.alloc_aps_counter();
        let aps_bytes = build_switch_key_aps(&SwitchKeyCommand { key_seq_num }, aps_cnt, true);
        let bcast = BroadcastTx {
            dst_addr: NWK_BROADCAST_RX_ON_IDLE,
            is_nwk_command: false,
            radius: 30,
            payload: aps_bytes,
        };
        let mut out = [0u8; MAX_PSDU_LEN + 8];
        let len = self.build_broadcast_spinel_into(&bcast, 0, false, &mut out)?;
        Ok(out[..len].to_vec())
    }

    /// Enqueue a rate-limited broadcast (`0xFFFD`) APS `Switch-Key` (`0x09`) command through
    /// the StormShaper broadcast queue.
    pub fn enqueue_switch_key_broadcast(&mut self, key_seq_num: u8) -> bool {
        let aps_cnt = self.shaper.alloc_aps_counter();
        let aps_bytes = build_switch_key_aps(&SwitchKeyCommand { key_seq_num }, aps_cnt, true);
        self.enqueue_aps_broadcast(NWK_BROADCAST_RX_ON_IDLE, 30, aps_bytes)
    }

    /// Rotate the active Zigbee Network Key (`05-3474-23` §4.7.3.12.5–4.7.3.12.6, p. 523):
    /// 1. Builds and returns a broadcast APS `Switch-Key(new_key_seq_num)` Spinel frame encrypted
    ///    under the **old** active network key so devices can decrypt it and switch.
    /// 2. Retains the previous `(seq_num, key, cipher)` for incoming NWK decryption fallback
    ///    during the transition window (never used for outbound frames).
    /// 3. Activates `new_key` / `new_key_seq_num`, resets outgoing `nwk_frame_counter = 1`, and
    ///    resets per-device `incoming_nwk_fc = 0` for the new key space.
    pub fn rotate_network_key(
        &mut self,
        mut new_key: [u8; 16],
        new_key_seq_num: u8,
    ) -> Result<Vec<u8>, HostError> {
        let new_key_z = Zeroizing::new(new_key);
        new_key.zeroize();
        let new_key = new_key_z;
        if new_key_seq_num == self.config.network_key_seq_num {
            return Err(HostError::Nwk(NwkError::InvalidKeySeqNum(new_key_seq_num)));
        }
        let is_zero = bool::from(new_key.ct_eq(&[0u8; 16]));
        let matches_active = bool::from(new_key.ct_eq(&self.config.network_key));
        let matches_prev = self
            .prev_network_key
            .as_deref()
            .is_some_and(|(_, prev_key, _)| bool::from(new_key.ct_eq(&**prev_key)));
        if is_zero || matches_active || matches_prev {
            return Err(HostError::Nwk(NwkError::Crypto(CcmError::AuthFailed)));
        }
        let switch_frame = self.build_switch_key_broadcast_spinel(new_key_seq_num)?;
        let old_seq = self.config.network_key_seq_num;
        let old_key = Zeroizing::new(self.config.network_key);
        let old_cipher = core::mem::replace(&mut self.nwk_cipher, Aes128::new(&new_key));
        self.prev_network_key = Some(Box::new((old_seq, old_key, old_cipher)));
        self.config.network_key = *new_key;
        self.config.network_key_seq_num = new_key_seq_num;
        self.pending_passive_acks.clear();
        self.delayed_broadcast_relays.clear();
        self.nwk_frame_counter = 1;
        self.prev_nwk_incoming_fc.clear();
        for (&ieee, rec) in &mut self.devices {
            if rec.has_nwk_fc() {
                self.prev_nwk_incoming_fc.insert(ieee, rec.incoming_nwk_fc);
            }
            rec.incoming_nwk_fc = 0;
            rec.flags &= !DEV_FLAG_HAS_NWK_FC;
        }
        self.rx_fc_dirty = true;
        Ok(switch_frame)
    }

    /// Explicitly stage a previous network key for incoming NWK decryption fallback during
    /// key rotation (`05-3474-23` §4.7.3.12.6, p. 523).
    pub fn set_previous_network_key(&mut self, prev_key_seq_num: u8, mut prev_key: [u8; 16]) {
        let prev_key_z = Zeroizing::new(prev_key);
        prev_key.zeroize();
        if prev_key_seq_num == self.config.network_key_seq_num
            || bool::from(prev_key_z.ct_eq(&[0u8; 16]))
        {
            return;
        }
        let cipher = Aes128::new(&prev_key_z);
        self.prev_network_key = Some(Box::new((prev_key_seq_num, prev_key_z, cipher)));
        self.prev_nwk_incoming_fc.clear();
    }

    /// Clear and zeroize the previous network key fallback once the rotation transition window ends.
    pub fn clear_previous_network_key(&mut self) {
        self.prev_network_key = None;
        self.prev_nwk_incoming_fc.clear();
    }

    /// Return whether `allowRejoinsWithWellKnownKey` (`05-3474-23` §4.7.3) is enabled.
    pub fn allow_rejoins_with_well_known_key(&self) -> bool {
        self.config.allow_rejoins_with_well_known_key
    }

    /// Configure `allowRejoinsWithWellKnownKey` (`05-3474-23` §4.7.3).
    pub fn set_allow_rejoins_with_well_known_key(&mut self, allow: bool) {
        self.config.allow_rejoins_with_well_known_key = allow;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::host::ZigbeeHostConfig;

    #[test]
    fn update_device_requires_known_originator_ieee() {
        let cfg = ZigbeeHostConfig::new(0x1A62, 0x0012_4B00_0000_0001, [0x11; 16], 15);
        let mut host = ZigbeeHost::new(cfg);

        let router_short = 0x2400;
        let unknown_ieee = 0x0015_8D00_DEAD_0001;
        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::data_secured(),
            dst_addr: COORDINATOR_SHORT_ADDR,
            src_addr: router_short,
            radius: 10,
            seq_num: 1,
            dst_ieee: None,
            src_ieee: Some(unknown_ieee),
            multicast_ctrl: None,
            source_route: None,
        };
        let aps_hdr = ApsHeader::command(1, false, false);
        let upd = UpdateDeviceCommand {
            device_ieee: 0x0015_8D00_7777_0001,
            device_short: 0x2401,
            status: UpdateDeviceStatus::StandardUnsecuredJoin,
        };
        let payload = upd.encode();

        // Unknown originator (not in devices and not bound in short_to_ieee) -> rejected!
        assert_eq!(
            host.dispatch_aps_command_payload(
                &nwk_hdr,
                false,
                &aps_hdr,
                &payload,
                unknown_ieee,
                false,
                false,
                None,
                None,
                1_000,
            ),
            Err(HostError::ApsZcl(ApsZclError::Crypto(CcmError::AuthFailed)))
        );

        // Once bound via short_to_ieee / devices and permit_join is open, legitimate router is accepted.
        assert!(host.bind_short_to_ieee(router_short, unknown_ieee));
        host.permit_join(60, 1_000);
        assert!(matches!(
            host.dispatch_aps_command_payload(
                &nwk_hdr,
                false,
                &aps_hdr,
                &payload,
                unknown_ieee,
                true,
                false,
                None,
                None,
                2_000,
            ),
            Ok((HostEvent::UpdateDevice { parent_short, .. }, None)) if parent_short == router_short
        ));
    }
}
