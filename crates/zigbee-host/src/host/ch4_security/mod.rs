//! Zigbee PRO Security Services (`05-3474-23` §4.3–4.7) & BDB Trust Center (`13-0402-13` §10):
//! - APS command security (`Update-Device`, `Tunnel-Data`, `Transport-Key` NWK & TCLK).
//! - BDB Trust Center Link Key (TCLK) exchange (`Request-Key`, `Verify-Key`, `Confirm-Key`,
//!   `tclk_cipher_cache`, `tclk_diag`) and install-code key derivation.

use alloc::vec::Vec;

use ieee802154_core::aes_ccm::Aes128;
use ieee802154_core::frame::{FrameError, FrameType, MAX_PSDU_LEN};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use super::{
    HostError, HostEvent, RxApsMeta, ZigbeeHost, COORDINATOR_SHORT_ADDR, DEV_FLAG_HAS_APS_FC,
    DEV_FLAG_SENT_EXT_NONCE, MAX_PENDING_TCLK,
};
use crate::aps_zcl::{
    aes_mmo_hash, build_aps_tunnel_data, build_confirm_key_aps, build_transport_key_aps,
    build_transport_key_aps_with_cipher, build_transport_link_key_aps,
    build_transport_link_key_aps_with_cipher, decrypt_aps_command_payload_into,
    decrypt_aps_command_payload_with_cipher_into, derive_install_code_link_key,
    derive_key_verify_hash, ApsDeliveryMode, ApsHeader, ApsZclError, ConfirmKeyCommand,
    RequestKeyCommand, TransportKeyCommand, TransportLinkKeyCommand, UpdateDeviceCommand,
    UpdateDeviceStatus, VerifyKeyCommand, APS_CMD_REQUEST_KEY, APS_CMD_UPDATE_DEVICE,
    APS_CMD_VERIFY_KEY, APS_STATUS_SECURITY_FAIL, APS_STATUS_SUCCESS, REQUEST_KEY_TYPE_TC_LINK_KEY,
    ZIGBEE_ALLIANCE_09_KEY,
};
use crate::nwk::{NwkFrameControl, NwkHeader};

pub(in crate::host) const TCLK_CIPHER_CACHE_CAP: usize = 4;
/// Capacity of the compact TCLK / join / APS-command diagnostic ring buffer.
pub(in crate::host) const TCLK_DIAG_RING_CAP: usize = 24;

/// Compact 8-byte diagnostic record for live TCLK / join / leave debugging.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(in crate::host) struct TclkDiagEvent {
    /// Event kind:
    /// 1=NodeDescReq0, 2=ReqKeyRx, 3=TxTransportTclk, 4=VerifyKeyOk,
    /// 5=VerifyKeyFail, 6=ApsCmdErr, 7=DevLeave, 8=AssocJoin, 9=ApsCmdDup.
    kind: u8,
    /// Event-specific flags or error code.
    detail: u8,
    /// Device 16-bit short address.
    short_addr: u16,
    /// Event-specific 16-bit payload (e.g. `(cmd_id << 8) | aps_counter`, `tsn`, or `ieee & 0xFFFF`).
    extra: u16,
    /// Relative millisecond timestamp (`(now_us / 1000) as u16`).
    time_ms: u16,
}

pub(in crate::host) const DIAG_NODE_DESC_REQ0: u8 = 1;
pub(in crate::host) const DIAG_REQ_KEY_RX: u8 = 2;
pub(in crate::host) const DIAG_TX_TRANSPORT_TCLK: u8 = 3;
pub(in crate::host) const DIAG_VERIFY_KEY_OK: u8 = 4;
pub(in crate::host) const DIAG_VERIFY_KEY_FAIL: u8 = 5;
pub(in crate::host) const DIAG_APS_CMD_ERR: u8 = 6;
pub(in crate::host) const DIAG_DEV_LEAVE: u8 = 7;
pub(in crate::host) const DIAG_ASSOC_JOIN: u8 = 8;
pub(in crate::host) const DIAG_APS_CMD_DUP: u8 = 9;

impl ZigbeeHost {
    #[inline]
    pub(in crate::host) fn record_tclk_diag(
        &mut self,
        kind: u8,
        detail: u8,
        short_addr: u16,
        extra: u16,
        now_us: u64,
    ) {
        let idx = usize::from(self.tclk_diag_head);
        self.tclk_diag_ring[idx] = TclkDiagEvent {
            kind,
            detail,
            short_addr,
            extra,
            time_ms: (now_us / 1000) as u16,
        };
        self.tclk_diag_head = ((idx + 1) % TCLK_DIAG_RING_CAP) as u8;
        if usize::from(self.tclk_diag_count) < TCLK_DIAG_RING_CAP {
            self.tclk_diag_count += 1;
        }
        self.tclk_diag_total = self.tclk_diag_total.wrapping_add(1);
    }

    /// Encode the compact TCLK/join diagnostic ring into `out` in chronological order:
    /// `[total: u16 LE, count: u8, cap: u8, count * (kind: u8, detail: u8, short: u16 LE, extra: u16 LE, time_ms: u16 LE)]`.
    pub fn encode_tclk_diag(&self, out: &mut [u8]) -> usize {
        if out.len() < 4 {
            return 0;
        }
        let max_entries = ((out.len() - 4) / 8).min(usize::from(self.tclk_diag_count));
        out[0..2].copy_from_slice(&self.tclk_diag_total.to_le_bytes());
        out[2] = max_entries as u8;
        out[3] = TCLK_DIAG_RING_CAP as u8;
        let count = usize::from(self.tclk_diag_count);
        let oldest = if count < TCLK_DIAG_RING_CAP {
            0
        } else {
            usize::from(self.tclk_diag_head)
        };
        let skip = count.saturating_sub(max_entries);
        let mut pos = 4;
        for i in 0..max_entries {
            let ev = self.tclk_diag_ring[(oldest + skip + i) % TCLK_DIAG_RING_CAP];
            out[pos] = ev.kind;
            out[pos + 1] = ev.detail;
            out[pos + 2..pos + 4].copy_from_slice(&ev.short_addr.to_le_bytes());
            out[pos + 4..pos + 6].copy_from_slice(&ev.extra.to_le_bytes());
            out[pos + 6..pos + 8].copy_from_slice(&ev.time_ms.to_le_bytes());
            pos += 8;
        }
        pos
    }

    /// Validate a Zigbee 3.0 Install Code (with 2-byte CRC-16) and register its derived
    /// 16-byte preconfigured Trust Center Link Key for `device_ieee`.
    pub fn register_install_code(
        &mut self,
        device_ieee: u64,
        install_code_with_crc: &[u8],
    ) -> Result<[u8; 16], ApsZclError> {
        let link_key = derive_install_code_link_key(install_code_with_crc)?;
        self.register_install_code_key(device_ieee, link_key);
        Ok(link_key)
    }

    /// Register a pre-derived 16-byte install-code Trust Center Link Key directly for `device_ieee`
    /// (e.g. ZNP `APP_CNF_BDB_ADD_INSTALLCODE` with `format == 0x02`).
    pub fn register_install_code_key(&mut self, device_ieee: u64, key: [u8; 16]) {
        if let Some(mut old_key) = self.install_code_keys.insert(device_ieee, key) {
            old_key.zeroize();
        }
        self.invalidate_tclk_cipher_cache(device_ieee);
    }

    /// Enable or disable Zigbee 3.0 BDB `bdbJoinUsesInstallCodeKey` policy.
    ///
    /// When enabled, joining devices without a pre-registered install-code link key in
    /// `install_code_keys` are refused during MAC Association and APS `Update-Device`
    /// (`StandardUnsecuredJoin`).
    pub fn set_join_uses_install_code_key(&mut self, enabled: bool) {
        self.join_uses_install_code_key = enabled;
    }

    /// Return whether Zigbee 3.0 BDB `bdbJoinUsesInstallCodeKey` enforcement is active.
    pub fn join_uses_install_code_key(&self) -> bool {
        self.join_uses_install_code_key
    }

    pub(in crate::host) fn stage_pending_tclk(&mut self, device_ieee: u64, mut new_tclk: [u8; 16]) {
        self.pending_tclk_seq = self.pending_tclk_seq.wrapping_add(1);
        let seq = self.pending_tclk_seq;
        if let Some((slot_seq, old_key)) = self.pending_tclk_keys.get_mut(&device_ieee) {
            old_key.zeroize();
            *slot_seq = seq;
            *old_key = new_tclk;
            new_tclk.zeroize();
            return;
        }
        if self.pending_tclk_keys.len() >= MAX_PENDING_TCLK {
            if let Some(oldest_ieee) = self
                .pending_tclk_keys
                .iter()
                .min_by_key(|(_, (s, _))| *s)
                .map(|(&k, _)| k)
            {
                if let Some((_, ref mut old_key)) = self.pending_tclk_keys.get_mut(&oldest_ieee) {
                    old_key.zeroize();
                }
                self.pending_tclk_keys.remove(&oldest_ieee);
            }
        }
        self.pending_tclk_keys.insert(device_ieee, (seq, new_tclk));
        new_tclk.zeroize();
    }

    /// Stage a caller-supplied unique CSPRNG Trust Center Link Key for `device_ieee`.
    ///
    /// Must be called before the joining device sends APS `Request-Key` (`0x08`).
    /// The staged key is NOT promoted to `device_link_keys` until `Verify-Key` (`0x0F`)
    /// succeeds with a valid `HMAC-AES-MMO(TCLK, 0x03)` hash.
    pub fn register_pending_tclk(&mut self, device_ieee: u64, new_tclk: [u8; 16]) {
        self.stage_pending_tclk(device_ieee, new_tclk);
    }

    /// Configure a 32-byte CSPRNG seed for automatic per-device TCLK generation when an APS
    /// `Request-Key(TCLK = 0x04)` arrives without a pre-staged entry in `pending_tclk_keys`.
    pub fn set_tclk_rng_seed(&mut self, mut seed: [u8; 32]) {
        if let Some(ref mut old) = self.tclk_rng_seed {
            old.zeroize();
        }
        self.tclk_rng_seed = Some(seed);
        seed.zeroize();
    }

    pub(in crate::host) fn generate_tclk(&mut self, device_ieee: u64) -> Option<[u8; 16]> {
        const DOMAIN: &[u8; 14] = b"ZIGBEE_TCLK_V1";
        let seed = self.tclk_rng_seed.as_ref()?;
        self.tclk_rng_counter = self.tclk_rng_counter.wrapping_add(1);
        let mut material = [0u8; 14 + 52];
        material[0..14].copy_from_slice(DOMAIN);
        material[14..46].copy_from_slice(seed);
        material[46..54].copy_from_slice(&device_ieee.to_le_bytes());
        material[54..62].copy_from_slice(&self.tclk_rng_counter.to_le_bytes());
        material[62..66].copy_from_slice(&self.aps_frame_counter.to_le_bytes());
        let key = aes_mmo_hash(&material);
        material.zeroize();
        Some(key)
    }

    #[inline]
    pub(in crate::host) fn invalidate_tclk_cipher_cache(&mut self, device_ieee: u64) {
        if !self.tclk_cipher_cache.is_empty() {
            self.tclk_cipher_cache
                .retain(|(ieee, _)| *ieee != device_ieee);
        }
    }

    pub(in crate::host) fn device_custom_link_key_ref(
        &self,
        device_ieee: u64,
    ) -> Option<&[u8; 16]> {
        self.devices
            .get(&device_ieee)
            .and_then(|d| d.link_key.as_ref())
            .or_else(|| self.install_code_keys.get(&device_ieee))
    }

    pub(in crate::host) fn device_link_key_ref(&self, device_ieee: u64) -> &[u8; 16] {
        self.device_custom_link_key_ref(device_ieee)
            .unwrap_or(&ZIGBEE_ALLIANCE_09_KEY)
    }

    /// Decrypt an APS command/data payload using a device's custom link key if provisioned
    /// (with 4-slot expanded AES-128 cipher cache for `DataKey` and constant-time key verification),
    /// or the pre-expanded well-known `ZigBeeAlliance09` cipher otherwise.
    ///
    /// Callers must have already parsed and validated `NwkAuxSecHeader` (`key_type == DataKey`).
    pub(in crate::host) fn decrypt_aps_with_device_key(
        &mut self,
        full_aps_frame: &[u8],
        aps_hdr_len: usize,
        device_ieee: u64,
        out_plaintext: &mut [u8],
    ) -> Result<(u32, usize), ApsZclError> {
        if aps_hdr_len > full_aps_frame.len() {
            return Err(ApsZclError::TooShort);
        }
        if let Some(custom_key) = self.device_custom_link_key_ref(device_ieee).copied() {
            let custom_key = Zeroizing::new(custom_key);
            let idx = if let Some(pos) = self
                .tclk_cipher_cache
                .iter()
                .position(|(ieee, _)| *ieee == device_ieee)
            {
                if !self.tclk_cipher_cache[pos].1.matches_key(&custom_key) {
                    self.tclk_cipher_cache[pos].1 = Aes128::new(&custom_key);
                }
                pos
            } else {
                if self.tclk_cipher_cache.len() >= TCLK_CIPHER_CACHE_CAP {
                    self.tclk_cipher_cache.remove(0);
                }
                self.tclk_cipher_cache
                    .push((device_ieee, Aes128::new(&custom_key)));
                self.tclk_cipher_cache.len() - 1
            };
            decrypt_aps_command_payload_with_cipher_into(
                full_aps_frame,
                aps_hdr_len,
                &self.tclk_cipher_cache[idx].1,
                Some(device_ieee),
                out_plaintext,
            )
        } else {
            decrypt_aps_command_payload_with_cipher_into(
                full_aps_frame,
                aps_hdr_len,
                &self.well_known_data_cipher,
                Some(device_ieee),
                out_plaintext,
            )
        }
    }

    /// Return the active Trust Center Link Key for `device_ieee` (verified TCLK,
    /// registered install-code key, or fallback [`ZIGBEE_ALLIANCE_09_KEY`]).
    ///
    /// Unverified keys staged in `pending_tclk_keys` are intentionally excluded until
    /// `Verify-Key` succeeds.
    pub fn device_link_key(&self, device_ieee: u64) -> [u8; 16] {
        *self.device_link_key_ref(device_ieee)
    }

    #[inline(never)]
    pub(in crate::host) fn wrap_transport_key_via_router_spinel(
        &mut self,
        router_short: u16,
        dst_ieee: u64,
        inner_aps_bytes: &[u8],
    ) -> Result<Vec<u8>, HostError> {
        let tunnel_payload = build_aps_tunnel_data(dst_ieee, inner_aps_bytes);
        let outer_aps_cnt = self.shaper.alloc_aps_counter();
        let mut outer_aps = ApsHeader::command(outer_aps_cnt, false, true).encode();
        outer_aps.extend_from_slice(&tunnel_payload);
        self.build_encrypted_nwk_data_spinel(router_short, true, &outer_aps)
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

    /// Handle a Zigbee 3.0 TCLK `Request-Key` (`0x08`) using an explicit caller-supplied
    /// unique CSPRNG `new_tclk`.
    ///
    /// Stages `new_tclk` in `pending_tclk_keys` without overwriting `device_link_keys[device_ieee]`
    /// until `Verify-Key` (`0x0F`) succeeds, and returns the NWK+APS-encrypted `Transport-Key`
    /// (`0x04` TCLK) Spinel frame.
    #[inline(never)]
    pub fn handle_tclk_request_key_with_new_key(
        &mut self,
        src_short: u16,
        device_ieee: u64,
        mut new_tclk: [u8; 16],
    ) -> Result<Vec<u8>, HostError> {
        let res = (|| {
            let cmd = TransportLinkKeyCommand {
                link_key: new_tclk,
                dst_ieee: device_ieee,
                src_ieee: self.config.ext_addr,
            };
            let aps_cnt = self.shaper.alloc_aps_counter();
            let aps_fc = self.alloc_aps_frame_counter()?;
            let aps_bytes = if let Some(custom_key) = self.device_custom_link_key_ref(device_ieee) {
                build_transport_link_key_aps(&cmd, aps_cnt, aps_fc, custom_key)?
            } else {
                build_transport_link_key_aps_with_cipher(
                    &cmd,
                    aps_cnt,
                    aps_fc,
                    &self.well_known_klk_cipher,
                )?
            };
            self.stage_pending_tclk(device_ieee, new_tclk);
            self.build_encrypted_nwk_data_spinel(src_short, true, &aps_bytes)
        })();
        new_tclk.zeroize();
        res
    }

    /// Handle a Zigbee 3.0 TCLK `Verify-Key` (`0x0F`) by checking `HMAC-AES-MMO(TCLK, 0x03)`
    /// against the staged pending TCLK (or existing active link key) and returning
    /// `(verified, confirm_key_spinel_frame)`.
    ///
    /// A staged key in `pending_tclk_keys` is promoted to `device_link_keys` ONLY when
    /// verification succeeds.
    #[inline(never)]
    pub fn handle_tclk_verify_key(
        &mut self,
        src_short: u16,
        cmd: &VerifyKeyCommand,
    ) -> Result<(bool, Vec<u8>), HostError> {
        let (mut verified, promote_pending) = if cmd.key_type == REQUEST_KEY_TYPE_TC_LINK_KEY {
            let (candidate, is_pending) =
                if let Some((_, pending)) = self.pending_tclk_keys.get(&cmd.src_ieee) {
                    (Some(pending), true)
                } else {
                    (self.device_custom_link_key_ref(cmd.src_ieee), false)
                };
            if let Some(tclk) = candidate {
                let expected = Zeroizing::new(derive_key_verify_hash(tclk));
                let ok = bool::from(expected.ct_eq(&cmd.initiator_hash));
                (ok, ok && is_pending)
            } else {
                (false, false)
            }
        } else {
            (false, false)
        };

        if promote_pending {
            if let Some(promoted) =
                self.pending_tclk_keys
                    .get_mut(&cmd.src_ieee)
                    .map(|(_, slot)| {
                        let copy = Zeroizing::new(*slot);
                        slot.zeroize();
                        copy
                    })
            {
                self.pending_tclk_keys.remove(&cmd.src_ieee);
                if let Some(rec) = self.ensure_device_entry_mut(cmd.src_ieee) {
                    if let Some(ref mut old_slot) = rec.link_key {
                        old_slot.zeroize();
                    }
                    rec.link_key = Some(*promoted);
                    rec.incoming_aps_fc = 0;
                    rec.flags &= !DEV_FLAG_HAS_APS_FC;
                    self.invalidate_tclk_cipher_cache(cmd.src_ieee);
                } else {
                    verified = false;
                }
            }
        }

        let confirm = ConfirmKeyCommand {
            status: if verified {
                APS_STATUS_SUCCESS
            } else {
                APS_STATUS_SECURITY_FAIL
            },
            key_type: cmd.key_type,
            dst_ieee: cmd.src_ieee,
        };
        let aps_cnt = self.shaper.alloc_aps_counter();
        let frame = if verified {
            if let Some(&tclk) = self.device_custom_link_key_ref(cmd.src_ieee) {
                let tclk = Zeroizing::new(tclk);
                let aps_fc = self.alloc_aps_frame_counter()?;
                let aps_bytes =
                    build_confirm_key_aps(&confirm, aps_cnt, aps_fc, self.config.ext_addr, &tclk)?;
                self.build_encrypted_nwk_data_spinel_with_ieee(
                    src_short,
                    Some(cmd.src_ieee),
                    Some(self.config.ext_addr),
                    true,
                    &aps_bytes,
                )?
            } else {
                let mut aps_buf = [0u8; 16];
                let hdr_len =
                    ApsHeader::command(aps_cnt, false, true).try_encode_into(&mut aps_buf)?;
                let confirm_bytes = confirm.encode();
                aps_buf[hdr_len..hdr_len + confirm_bytes.len()].copy_from_slice(&confirm_bytes);
                self.build_encrypted_nwk_data_spinel_with_ieee(
                    src_short,
                    Some(cmd.src_ieee),
                    Some(self.config.ext_addr),
                    true,
                    &aps_buf[..hdr_len + confirm_bytes.len()],
                )?
            }
        } else {
            let mut aps_buf = [0u8; 16];
            let hdr_len = ApsHeader::command(aps_cnt, false, true).try_encode_into(&mut aps_buf)?;
            let confirm_bytes = confirm.encode();
            aps_buf[hdr_len..hdr_len + confirm_bytes.len()].copy_from_slice(&confirm_bytes);
            self.build_encrypted_nwk_data_spinel_with_ieee(
                src_short,
                Some(cmd.src_ieee),
                Some(self.config.ext_addr),
                true,
                &aps_buf[..hdr_len + confirm_bytes.len()],
            )?
        };
        Ok((verified, frame))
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

        let frame = self.wrap_mac_data_spinel(dst_short, true, &nwk_buf[..total_nwk])?;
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
        aps: &ApsHeader,
        aps_len: usize,
        nwk_payload: &[u8],
        aps_originator_ieee: u64,
        now_us: u64,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        let src_addr = nwk_header.src_addr;
        let check_dup = aps.ack_request || aps.delivery_mode != ApsDeliveryMode::Unicast;
        let mut verified_pending_aps_fc: Option<u32> = None;
        if aps.security {
            let mut aps_dec_buf = [0u8; MAX_PSDU_LEN];
            let (aps_fc, dec_len, used_pending_key) = match self.decrypt_aps_with_device_key(
                nwk_payload,
                aps_len,
                aps_originator_ieee,
                &mut aps_dec_buf,
            ) {
                Ok((fc, len)) => (fc, len, false),
                Err(err) => {
                    if let Some((_, pending_key)) = self.pending_tclk_keys.get(&aps_originator_ieee)
                    {
                        match decrypt_aps_command_payload_into(
                            nwk_payload,
                            aps_len,
                            pending_key,
                            Some(aps_originator_ieee),
                            &mut aps_dec_buf,
                        ) {
                            Ok((fc, len)) => (fc, len, true),
                            Err(pend_err) => {
                                let has_custom = self
                                    .device_custom_link_key_ref(aps_originator_ieee)
                                    .is_some();
                                self.record_tclk_diag(
                                    DIAG_APS_CMD_ERR,
                                    0x80 | 3 | 0x10 | (u8::from(has_custom) << 5),
                                    src_addr,
                                    u16::from(aps.aps_counter),
                                    now_us,
                                );
                                return Err(pend_err.into());
                            }
                        }
                    } else {
                        let has_custom = self
                            .device_custom_link_key_ref(aps_originator_ieee)
                            .is_some();
                        self.record_tclk_diag(
                            DIAG_APS_CMD_ERR,
                            0x80 | 3 | (u8::from(has_custom) << 5),
                            src_addr,
                            u16::from(aps.aps_counter),
                            now_us,
                        );
                        return Err(err.into());
                    }
                }
            };
            let cmd_id = aps_dec_buf[..dec_len].first().copied().unwrap_or(0xFF);
            let is_tclk_cmd = matches!(cmd_id, APS_CMD_REQUEST_KEY | APS_CMD_VERIFY_KEY);
            let mut aps_fc_rollback: Option<(u32, bool, bool)> = None;
            if used_pending_key {
                verified_pending_aps_fc = Some(aps_fc);
            } else {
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
                    if aps_fc == rec.incoming_aps_fc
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
            if check_dup
                && !is_tclk_cmd
                && self
                    .aps_dup_table
                    .contains(src_addr, aps.aps_counter, now_us)
            {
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
            let res = match self.dispatch_aps_command_payload(
                nwk_header,
                aps,
                &aps_dec_buf[..dec_len],
                aps_originator_ieee,
                verified_pending_aps_fc,
                now_us,
            ) {
                Ok(res) => res,
                Err(err @ HostError::MissingPendingTclk(_)) => {
                    self.record_tclk_diag(
                        DIAG_APS_CMD_ERR,
                        0x80 | 10,
                        src_addr,
                        (u16::from(cmd_id) << 8) | u16::from(aps.aps_counter),
                        now_us,
                    );
                    if let Some((prev_aps_fc, prev_has_aps_fc, prev_rx_fc_dirty)) = aps_fc_rollback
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
            if check_dup {
                self.aps_dup_table
                    .check_and_insert(src_addr, aps.aps_counter, now_us);
            }
            Ok(res)
        } else {
            let cmd_id = nwk_payload[aps_len..].first().copied().unwrap_or(0xFF);
            let is_tclk_cmd = matches!(cmd_id, APS_CMD_REQUEST_KEY | APS_CMD_VERIFY_KEY);
            if check_dup
                && !is_tclk_cmd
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
            let res = match self.dispatch_aps_command_payload(
                nwk_header,
                aps,
                &nwk_payload[aps_len..],
                aps_originator_ieee,
                verified_pending_aps_fc,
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
            if check_dup && !is_tclk_cmd {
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
        aps: &ApsHeader,
        cmd_payload: &[u8],
        aps_originator_ieee: u64,
        verified_pending_aps_fc: Option<u32>,
        now_us: u64,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        let src_addr = nwk_header.src_addr;
        let cmd_id = *cmd_payload.first().ok_or(ApsZclError::TooShort)?;
        if verified_pending_aps_fc.is_some() && cmd_id != APS_CMD_VERIFY_KEY {
            return Err(HostError::ApsZcl(ApsZclError::Crypto(
                ieee802154_core::aes_ccm::CcmError::AuthFailed,
            )));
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
                let originator_has_unique_key = self
                    .device_custom_link_key_ref(aps_originator_ieee)
                    .is_some();
                if !aps.security && originator_has_unique_key {
                    return Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled));
                }
                let upd = UpdateDeviceCommand::parse(cmd_payload)?;
                if (upd.status == UpdateDeviceStatus::DeviceLeft
                    || self.device_custom_link_key_ref(upd.device_ieee).is_some())
                    && !(aps.security && originator_has_unique_key)
                {
                    return Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled));
                }
                let event = self.handle_update_device(src_addr, upd, now_us)?;
                self.maybe_enqueue_aps_ack(src_addr, aps, now_us);
                return Ok((event, None));
            }
            APS_CMD_REQUEST_KEY => {
                if aps.delivery_mode != ApsDeliveryMode::Unicast
                    || nwk_header.dst_addr != COORDINATOR_SHORT_ADDR
                {
                    return Err(HostError::ApsZcl(ApsZclError::InvalidDeliveryMode(
                        aps.delivery_mode as u8,
                    )));
                }
                let req = RequestKeyCommand::parse(cmd_payload)?;
                self.record_tclk_diag(
                    DIAG_REQ_KEY_RX,
                    u8::from(aps.security)
                        | (u8::from(aps.ack_request) << 1)
                        | ((req.key_type & 0x0F) << 4),
                    src_addr,
                    u16::from(aps.aps_counter),
                    now_us,
                );
                if !aps.security {
                    let allow_nwk_only_tclk = req.key_type == REQUEST_KEY_TYPE_TC_LINK_KEY
                        && self
                            .device_custom_link_key_ref(aps_originator_ieee)
                            .is_none()
                        && !self.join_uses_install_code_key;
                    if !allow_nwk_only_tclk {
                        return Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled));
                    }
                }
                if req.key_type == REQUEST_KEY_TYPE_TC_LINK_KEY {
                    if self
                        .device_custom_link_key_ref(aps_originator_ieee)
                        .is_none()
                    {
                        if self.join_uses_install_code_key {
                            return Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled));
                        }
                        if self.short_to_ieee.get(&src_addr) != Some(&aps_originator_ieee)
                            && !self.is_permit_join_open(now_us)
                        {
                            return Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled));
                        }
                    }
                    let was_staged = self.pending_tclk_keys.contains_key(&aps_originator_ieee);
                    let has_custom = self
                        .device_custom_link_key_ref(aps_originator_ieee)
                        .is_some();
                    let new_tclk = Zeroizing::new(
                        if let Some(&(_, staged)) = self.pending_tclk_keys.get(&aps_originator_ieee)
                        {
                            staged
                        } else if let Some(generated) = self.generate_tclk(aps_originator_ieee) {
                            generated
                        } else {
                            return Err(HostError::MissingPendingTclk(aps_originator_ieee));
                        },
                    );
                    if src_addr != COORDINATOR_SHORT_ADDR
                        && src_addr < 0xFFF8
                        && !self.short_to_ieee.contains_key(&src_addr)
                    {
                        self.bind_short_to_ieee(src_addr, aps_originator_ieee);
                    }
                    let tk_frame = self.handle_tclk_request_key_with_new_key(
                        src_addr,
                        aps_originator_ieee,
                        *new_tclk,
                    )?;
                    self.record_tclk_diag(
                        DIAG_TX_TRANSPORT_TCLK,
                        u8::from(has_custom) | (u8::from(was_staged) << 1),
                        src_addr,
                        (self.aps_frame_counter & 0xFFFF) as u16,
                        now_us,
                    );
                    self.maybe_enqueue_aps_ack(src_addr, aps, now_us);
                    self.enqueue_reply_spinel(src_addr, tk_frame, now_us);
                    return Ok((
                        HostEvent::TclkRequested {
                            src_addr,
                            device_ieee: aps_originator_ieee,
                        },
                        None,
                    ));
                }
                self.maybe_enqueue_aps_ack(src_addr, aps, now_us);
            }
            APS_CMD_VERIFY_KEY => {
                // Zigbee PRO r22 §4.6.3.7.1 & BDB §10.2.5: Verify-Key MUST be unicast
                // directly to the Trust Center (reject broadcast/groupcast or non-TC dst).
                if aps.delivery_mode != ApsDeliveryMode::Unicast
                    || nwk_header.dst_addr >= 0xFFF8
                    || nwk_header.dst_addr != COORDINATOR_SHORT_ADDR
                {
                    return Err(HostError::ApsZcl(ApsZclError::InvalidDeliveryMode(
                        aps.delivery_mode as u8,
                    )));
                }
                // Joining Zigbee 3.0 devices transmit Verify-Key with NWK security
                // only (`aps.security = false`). Allow both `aps.security == false`
                // and `aps.security == true`; the payload itself authenticates key
                // possession via HMAC-AES-MMO(TCLK, 0x03).
                let verify = VerifyKeyCommand::parse(cmd_payload)?;
                if verify.src_ieee != aps_originator_ieee {
                    self.record_tclk_diag(
                        DIAG_VERIFY_KEY_FAIL,
                        1 | (u8::from(aps.security) << 7),
                        src_addr,
                        u16::from(aps.aps_counter),
                        now_us,
                    );
                    let confirm = ConfirmKeyCommand {
                        status: APS_STATUS_SECURITY_FAIL,
                        key_type: verify.key_type,
                        dst_ieee: verify.src_ieee,
                    };
                    let aps_cnt = self.shaper.alloc_aps_counter();
                    let mut aps_buf = [0u8; 16];
                    let hdr_len =
                        ApsHeader::command(aps_cnt, false, true).try_encode_into(&mut aps_buf)?;
                    let confirm_bytes = confirm.encode();
                    aps_buf[hdr_len..hdr_len + confirm_bytes.len()].copy_from_slice(&confirm_bytes);
                    let confirm_frame = self.build_encrypted_nwk_data_spinel_with_ieee(
                        src_addr,
                        Some(verify.src_ieee),
                        Some(self.config.ext_addr),
                        true,
                        &aps_buf[..hdr_len + confirm_bytes.len()],
                    )?;
                    self.maybe_enqueue_aps_ack(src_addr, aps, now_us);
                    self.enqueue_reply_spinel(src_addr, confirm_frame, now_us);
                    return Ok((
                        HostEvent::TclkVerifyFailed {
                            device_ieee: verify.src_ieee,
                        },
                        None,
                    ));
                }
                let had_pending = self.pending_tclk_keys.contains_key(&verify.src_ieee);
                let (verified, confirm_frame) = self.handle_tclk_verify_key(src_addr, &verify)?;
                if verified {
                    self.record_tclk_diag(
                        DIAG_VERIFY_KEY_OK,
                        u8::from(aps.security) | (u8::from(had_pending) << 1),
                        src_addr,
                        u16::from(aps.aps_counter),
                        now_us,
                    );
                    if let Some(pending_fc) = verified_pending_aps_fc {
                        if let Some(rec) = self.ensure_device_entry_mut(verify.src_ieee) {
                            rec.incoming_aps_fc = pending_fc;
                            rec.flags |= DEV_FLAG_HAS_APS_FC;
                            self.rx_fc_dirty = true;
                        }
                    }
                } else {
                    self.record_tclk_diag(
                        DIAG_VERIFY_KEY_FAIL,
                        2 | (u8::from(aps.security) << 7),
                        src_addr,
                        u16::from(aps.aps_counter),
                        now_us,
                    );
                }
                self.maybe_enqueue_aps_ack(src_addr, aps, now_us);
                self.enqueue_reply_spinel(src_addr, confirm_frame, now_us);
                return if verified {
                    Ok((
                        HostEvent::TclkVerified {
                            device_ieee: verify.src_ieee,
                        },
                        None,
                    ))
                } else {
                    Ok((
                        HostEvent::TclkVerifyFailed {
                            device_ieee: verify.src_ieee,
                        },
                        None,
                    ))
                };
            }
            _ => {
                self.maybe_enqueue_aps_ack(src_addr, aps, now_us);
            }
        }

        Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None))
    }

    pub fn handle_update_device(
        &mut self,
        parent_short: u16,
        upd: UpdateDeviceCommand,
        now_us: u64,
    ) -> Result<HostEvent, HostError> {
        if upd.device_ieee == self.config.ext_addr
            || upd.device_ieee == 0
            || upd.device_ieee == u64::MAX
        {
            return Ok(HostEvent::UpdateDevice {
                parent_short,
                cmd: upd,
            });
        }
        match upd.status {
            UpdateDeviceStatus::DeviceLeft => {
                self.purge_device_state(upd.device_short, upd.device_ieee);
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
                if self.is_permit_join_open(now_us)
                    && (!self.join_uses_install_code_key
                        || self.install_code_keys.contains_key(&upd.device_ieee))
                {
                    self.handle_direct_child_roamed(
                        parent_short,
                        upd.device_short,
                        upd.device_ieee,
                    );
                    if upd.device_short != COORDINATOR_SHORT_ADDR && upd.device_short < 0xFFF8 {
                        if !self.bind_short_to_ieee(upd.device_short, upd.device_ieee) {
                            return Ok(HostEvent::UpdateDevice {
                                parent_short,
                                cmd: upd,
                            });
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
                        }
                        rec.link_key = None;
                        rec.incoming_nwk_fc = 0;
                        rec.incoming_aps_fc = 0;
                        rec.flags = 0;
                        remove_rec = rec.is_empty();
                    }
                    if remove_rec {
                        self.devices.remove(&upd.device_ieee);
                    }
                    self.invalidate_tclk_cipher_cache(upd.device_ieee);
                    self.pending_tclk_keys.remove(&upd.device_ieee);
                    self.aps_dup_table.remove_src(upd.device_short);
                    self.shaper.purge_device(upd.device_short);
                    let aps_fc = self.alloc_aps_frame_counter()?;
                    let cmd = TransportKeyCommand {
                        network_key: self.config.network_key,
                        key_seq_num: self.config.network_key_seq_num,
                        dst_ieee: upd.device_ieee,
                        src_ieee: self.config.ext_addr,
                    };
                    let aps_cnt = self.shaper.alloc_aps_counter();
                    let aps_res = if let Some(ic_key) = self.install_code_keys.get(&upd.device_ieee)
                    {
                        build_transport_key_aps(&cmd, aps_cnt, aps_fc, ic_key)
                    } else {
                        build_transport_key_aps_with_cipher(
                            &cmd,
                            aps_cnt,
                            aps_fc,
                            &self.well_known_ktk_cipher,
                        )
                    };
                    let tk_frame = aps_res.map_err(HostError::from).and_then(|aps_bytes| {
                        if parent_short != COORDINATOR_SHORT_ADDR {
                            self.wrap_transport_key_via_router_spinel(
                                parent_short,
                                upd.device_ieee,
                                &aps_bytes,
                            )
                        } else {
                            self.wrap_transport_key_spinel(
                                upd.device_short,
                                upd.device_ieee,
                                &aps_bytes,
                            )
                        }
                    });
                    if let Ok(frame) = tk_frame {
                        if parent_short == COORDINATOR_SHORT_ADDR {
                            self.enqueue_indirect_or_immediate_for_ieee(
                                upd.device_ieee,
                                upd.device_short,
                                frame,
                                now_us,
                            );
                        } else {
                            self.immediate_tx.push_back(frame);
                        }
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
                self.handle_direct_child_roamed(parent_short, upd.device_short, upd.device_ieee);
                if upd.device_short != COORDINATOR_SHORT_ADDR && upd.device_short < 0xFFF8 {
                    self.bind_short_to_ieee(upd.device_short, upd.device_ieee);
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
                let is_known = self.device_custom_link_key_ref(upd.device_ieee).is_some();
                if is_known
                    || (self.is_permit_join_open(now_us) && !self.join_uses_install_code_key)
                {
                    self.handle_direct_child_roamed(
                        parent_short,
                        upd.device_short,
                        upd.device_ieee,
                    );
                    if upd.device_short != COORDINATOR_SHORT_ADDR && upd.device_short < 0xFFF8 {
                        if !self.bind_short_to_ieee(upd.device_short, upd.device_ieee) {
                            return Ok(HostEvent::UpdateDevice {
                                parent_short,
                                cmd: upd,
                            });
                        }
                        self.seed_fallback_source_route_from_parent(
                            parent_short,
                            upd.device_short,
                            now_us,
                        );
                    }
                    if let Some(rec) = self.devices.get_mut(&upd.device_ieee) {
                        rec.flags &= !DEV_FLAG_SENT_EXT_NONCE;
                    }
                    let aps_fc = self.alloc_aps_frame_counter()?;
                    let cmd = TransportKeyCommand {
                        network_key: self.config.network_key,
                        key_seq_num: self.config.network_key_seq_num,
                        dst_ieee: upd.device_ieee,
                        src_ieee: self.config.ext_addr,
                    };
                    let aps_cnt = self.shaper.alloc_aps_counter();
                    let aps_res = if let Some(custom_key) =
                        self.device_custom_link_key_ref(upd.device_ieee)
                    {
                        build_transport_key_aps(&cmd, aps_cnt, aps_fc, custom_key)
                    } else {
                        build_transport_key_aps_with_cipher(
                            &cmd,
                            aps_cnt,
                            aps_fc,
                            &self.well_known_ktk_cipher,
                        )
                    };
                    let tk_frame = aps_res.map_err(HostError::from).and_then(|aps_bytes| {
                        if parent_short != COORDINATOR_SHORT_ADDR {
                            self.wrap_transport_key_via_router_spinel(
                                parent_short,
                                upd.device_ieee,
                                &aps_bytes,
                            )
                        } else {
                            self.wrap_transport_key_spinel(
                                upd.device_short,
                                upd.device_ieee,
                                &aps_bytes,
                            )
                        }
                    });
                    if let Ok(frame) = tk_frame {
                        if parent_short == COORDINATOR_SHORT_ADDR {
                            self.enqueue_indirect_or_immediate_for_ieee(
                                upd.device_ieee,
                                upd.device_short,
                                frame,
                                now_us,
                            );
                        } else {
                            self.immediate_tx.push_back(frame);
                        }
                    }
                }
                Ok(HostEvent::UpdateDevice {
                    parent_short,
                    cmd: upd,
                })
            }
        }
    }
}
