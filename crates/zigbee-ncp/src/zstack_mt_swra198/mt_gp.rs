//! TI Z-Stack `MT_GREENPOWER` Subsystem (`SWRA198` §3.14, `specs/INDEX.md` #4) &
//! Zigbee Green Power Basic Proxy (`14-0563-19` §A.3, `specs/INDEX.md` #3):
//! - `GP_SEC_RSP` key capture and ZCL `GP Pairing` (`cmd 0x01`) sniffing.
//! - `GP_NOTIFICATION` (`0x00`) and `GP_COMMISSIONING_NOTIFICATION` (`0x04`) framing on EP 242.
//! - Per-GPD key table (`MAX_GP_KEYS`) and replay-protection table integration.

use alloc::boxed::Box;
use alloc::vec::Vec;

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;
use zigbee_host::{
    decrypt_gp_frame_into, parse_gp_frame, GpAppId, GpDirection, GpFrameType, GpReplayTable,
    GpSecurityLevel, RxApsMeta, CLUSTER_GREEN_POWER, ENDPOINT_GREEN_POWER,
    GP_DEFAULT_COMMISSIONING_WINDOW_SECS, GP_DUPLICATE_TIMEOUT_US,
};
use zigbee_znp::NvStore;

use crate::ncp::{ZigbeeNcp, COORD_SHORT_ADDR};

/// Maximum provisioned Green Power device keys cached in RAM.
pub(crate) const MAX_GP_KEYS: usize = 32;
/// Maximum bounded dedup ring entries for unverified secured commissioning GPDF bursts.
pub(crate) const GP_UNVERIFIED_DEDUP_CAP: usize = 16;

/// Green Power device key identifier (`ApplicationID` `0x00` = SrcId, `0x02` = IEEE + Endpoint,
/// `14-0563-19` §A.3.6.1.2–A.3.6.1.3 p. 182, 184).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GpKeyId {
    SrcId(u32),
    Ieee { ieee: u64, endpoint: u8 },
}

/// Provisioned Green Power key entry with its `SecurityKeyType` (`14-0563-19` Table 12).
#[derive(Clone)]
pub(crate) struct GpKeyEntry {
    pub(crate) id: GpKeyId,
    pub(crate) key: Zeroizing<[u8; 16]>,
    pub(crate) sec_key_type: u8,
}

fn lookup_gp_key(
    gp_keys: &[GpKeyEntry],
    app_id: GpAppId,
    src_id: Option<u32>,
    src_ieee: Option<u64>,
    endpoint: Option<u8>,
) -> Option<(Zeroizing<[u8; 16]>, u8)> {
    match app_id {
        GpAppId::SrcId => src_id.and_then(|id| {
            gp_keys
                .iter()
                .find(|e| e.id == GpKeyId::SrcId(id))
                .map(|e| (Zeroizing::new(*e.key), e.sec_key_type))
        }),
        GpAppId::Ieee => src_ieee.and_then(|ieee| {
            let ep = endpoint.unwrap_or(0);
            // 14-0563-19 §A.3.6.1.3 (p. 184): match exact (IEEE, endpoint) first;
            // fall back to wildcard endpoint 0xFF or 0x00, or if the incoming frame
            // carries a wildcard endpoint (0x00 | 0xFF), fall back to any provisioned
            // endpoint for that IEEE.
            gp_keys
                .iter()
                .find(|e| e.id == GpKeyId::Ieee { ieee, endpoint: ep })
                .or_else(|| {
                    gp_keys.iter().find(|e| {
                        matches!(
                            e.id,
                            GpKeyId::Ieee {
                                ieee: k_ieee,
                                endpoint: 0xFF | 0x00
                            } if k_ieee == ieee
                        )
                    })
                })
                .or_else(|| {
                    matches!(ep, 0x00 | 0xFF).then(|| {
                        gp_keys.iter().find(|e| {
                            matches!(e.id, GpKeyId::Ieee { ieee: k_ieee, .. } if k_ieee == ieee)
                        })
                    })?
                })
                .map(|e| (Zeroizing::new(*e.key), e.sec_key_type))
        }),
    }
}

impl GpKeyId {
    pub(crate) fn to_app_device_and_ep(self) -> (GpAppId, u64, u8) {
        match self {
            Self::SrcId(id) => (GpAppId::SrcId, u64::from(id), 0),
            Self::Ieee { ieee, endpoint } => (GpAppId::Ieee, ieee, endpoint),
        }
    }
}

#[inline]
pub(crate) fn is_individual_gp_key_type(
    sec_key_type: u8,
    key: &[u8; 16],
    network_key: Option<&[u8; 16]>,
) -> bool {
    let kt = sec_key_type & 0x07;
    matches!(kt, 4 | 7)
        || (kt == 0
            && *key != [0u8; 16]
            && network_key.is_none_or(|nk| !bool::from(key.ct_eq(nk))))
}

fn has_individual_gp_key_entry(
    gp_keys: &[GpKeyEntry],
    app_id: GpAppId,
    dev_id: u64,
    ep: u8,
    network_key: Option<&[u8; 16]>,
) -> bool {
    gp_keys.iter().any(|k| {
        let matches_id = match (&k.id, app_id) {
            (GpKeyId::SrcId(src_id), GpAppId::SrcId) => u64::from(*src_id) == dev_id,
            (GpKeyId::Ieee { ieee, endpoint }, GpAppId::Ieee) => {
                *ieee == dev_id
                    && (*endpoint == ep
                        || *endpoint == 0x00
                        || *endpoint == 0xFF
                        || ep == 0x00
                        || ep == 0xFF)
            }
            _ => false,
        };
        matches_id && is_individual_gp_key_type(k.sec_key_type, &k.key, network_key)
    })
}

impl<N: NvStore> ZigbeeNcp<N> {
    /// Capture a Green Power device key from `GP_SEC_RSP` (`SWRA198` §3.14.1.2,
    /// `subsys = Gp (0x15)`, `cmd1 = 0x02`).
    pub(crate) fn handle_mt_gp_sec_rsp(&mut self, payload: &[u8], now_us: u64) {
        // [status(1), handle(1), app_id(1), src_id(4), ieee(8), ep(1), sec_lvl(1), key_type(1), key(16), ...]
        if payload.len() < 34 || payload[0] != 0x00 {
            return;
        }
        let key_id = match payload[2] {
            0x00 => {
                let src_id = u32::from_le_bytes([payload[3], payload[4], payload[5], payload[6]]);
                (src_id != 0).then_some(GpKeyId::SrcId(src_id))
            }
            0x02 => {
                let ieee = u64::from_le_bytes([
                    payload[7],
                    payload[8],
                    payload[9],
                    payload[10],
                    payload[11],
                    payload[12],
                    payload[13],
                    payload[14],
                ]);
                let endpoint = payload[15];
                (ieee != 0).then_some(GpKeyId::Ieee { ieee, endpoint })
            }
            _ => None,
        };
        if let Some(key_id) = key_id {
            let sec_level = payload[16] & 0x03;
            let sec_key_type = payload[17] & 0x07;
            let mut key = Zeroizing::new([0u8; 16]);
            key.copy_from_slice(&payload[18..34]);
            let has_key = *key != [0u8; 16];
            let network_key_copy = self.host.as_ref().map(|h| h.config().network_key);
            let key_is_individual_if_legacy = has_key
                && network_key_copy
                    .as_ref()
                    .is_none_or(|nk| !bool::from(key.ct_eq(nk)));
            let mut mutated = false;
            if has_key {
                if let Some(existing) = self.gp_keys.iter_mut().find(|e| e.id == key_id) {
                    let rotated = if !bool::from(existing.key.ct_eq(&*key)) {
                        existing.key = key;
                        existing.sec_key_type = sec_key_type;
                        true
                    } else if existing.sec_key_type != sec_key_type {
                        let was_individual = is_individual_gp_key_type(
                            existing.sec_key_type,
                            &existing.key,
                            network_key_copy.as_ref(),
                        );
                        let now_individual = is_individual_gp_key_type(
                            sec_key_type,
                            &existing.key,
                            network_key_copy.as_ref(),
                        );
                        existing.sec_key_type = sec_key_type;
                        mutated = true;
                        was_individual && !now_individual
                    } else {
                        false
                    };
                    if rotated {
                        if let GpKeyId::Ieee { ieee, endpoint } = key_id {
                            if matches!(endpoint, 0x00 | 0xFF) {
                                self.gp_keys.retain(|e| {
                                    !matches!(
                                        e.id,
                                        GpKeyId::Ieee {
                                            ieee: k_ieee,
                                            endpoint: k_ep
                                        } if k_ieee == ieee && k_ep != endpoint
                                    )
                                });
                            } else {
                                self.gp_keys.retain(|e| {
                                    !matches!(
                                        e.id,
                                        GpKeyId::Ieee {
                                            ieee: k_ieee,
                                            endpoint: 0x00 | 0xFF
                                        } if k_ieee == ieee
                                    )
                                });
                            }
                        }
                        if let Some(replay) = self.gp_replay.as_deref_mut() {
                            let (app_id, dev_id, ep) = key_id.to_app_device_and_ep();
                            if app_id == GpAppId::Ieee && matches!(ep, 0x00 | 0xFF) {
                                replay.remove_all_ep(app_id, dev_id);
                            } else {
                                replay.remove_ep(app_id, dev_id, ep);
                                if app_id == GpAppId::Ieee {
                                    replay.remove_ep(app_id, dev_id, 0x00);
                                    replay.remove_ep(app_id, dev_id, 0xFF);
                                }
                            }
                        }
                        mutated = true;
                    }
                } else {
                    if let GpKeyId::Ieee { ieee, endpoint } = key_id {
                        if matches!(endpoint, 0x00 | 0xFF) {
                            self.gp_keys.retain(|e| {
                                !matches!(
                                    e.id,
                                    GpKeyId::Ieee { ieee: k_ieee, .. } if k_ieee == ieee
                                )
                            });
                        } else {
                            self.gp_keys.retain(|e| {
                                !matches!(
                                    e.id,
                                    GpKeyId::Ieee {
                                        ieee: k_ieee,
                                        endpoint: 0x00 | 0xFF
                                    } if k_ieee == ieee
                                )
                            });
                        }
                    }
                    if self.gp_keys.len() >= MAX_GP_KEYS {
                        self.gp_keys.remove(0);
                    }
                    self.gp_keys.push(GpKeyEntry {
                        id: key_id,
                        key,
                        sec_key_type,
                    });
                    if let Some(replay) = self.gp_replay.as_deref_mut() {
                        let (app_id, dev_id, ep) = key_id.to_app_device_and_ep();
                        if app_id == GpAppId::Ieee && matches!(ep, 0x00 | 0xFF) {
                            replay.remove_all_ep(app_id, dev_id);
                        } else {
                            replay.remove_ep(app_id, dev_id, ep);
                            if app_id == GpAppId::Ieee {
                                replay.remove_ep(app_id, dev_id, 0x00);
                                replay.remove_ep(app_id, dev_id, 0xFF);
                            }
                        }
                    }
                    mutated = true;
                }
            }
            if matches!(sec_level, 2 | 3) && payload.len() >= 38 {
                let gpd_sec_fc =
                    u32::from_le_bytes([payload[34], payload[35], payload[36], payload[37]]);
                if gpd_sec_fc != u32::MAX {
                    let (app_id, dev_id, ep) = key_id.to_app_device_and_ep();
                    let network_key = self.host.as_ref().map(|h| &h.config().network_key);
                    let is_individual = matches!(sec_key_type & 0x07, 4 | 7)
                        || (sec_key_type == 0
                            && (key_is_individual_if_legacy
                                || has_individual_gp_key_entry(
                                    &self.gp_keys,
                                    app_id,
                                    dev_id,
                                    ep,
                                    network_key,
                                )));
                    let prev = self
                        .gp_replay
                        .as_deref()
                        .and_then(|r| r.get_last_fc_ep(app_id, dev_id, ep));
                    self.gp_replay
                        .get_or_insert_with(|| Box::new(GpReplayTable::new()))
                        .seed_last_fc_ep_with_key_type(
                            app_id,
                            dev_id,
                            ep,
                            gpd_sec_fc,
                            is_individual,
                        );
                    let after = self
                        .gp_replay
                        .as_deref()
                        .and_then(|r| r.get_last_fc_ep(app_id, dev_id, ep));
                    if after != prev {
                        mutated = true;
                    }
                }
            }
            if mutated {
                let (app_id, dev_id, _) = key_id.to_app_device_and_ep();
                self.gp_unverified_dedup
                    .retain(|&(a, d, _, _, _)| !(a == app_id && d == dev_id));
                self.snapshot_dirty = true;
                if self.host.is_some() {
                    self.save_snapshot_now(now_us);
                }
            }
        }
    }

    /// Translate an incoming `HostEvent::GreenPowerFrame` into a ZGP `GP Notification` (`0x00`)
    /// or `GP Commissioning Notification` (`0x04`) ZCL frame delivered via `AF_INCOMING_MSG` on
    /// EP 242 / cluster `0x0021` (`14-0563-19` §A.3.3.4.1 / §A.3.3.4.3).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn handle_green_power_rx_event(
        &mut self,
        seq_num: u8,
        src_addr_mode: u8,
        src_addr: [u8; 8],
        gp_mpdu: &[u8],
        link_quality: u8,
        rx_rssi: i8,
        now_us: u64,
    ) {
        let mac_src_ieee = if src_addr_mode == 0x03 {
            Some(u64::from_le_bytes(src_addr))
        } else {
            None
        };
        let Ok(gp) = parse_gp_frame(gp_mpdu, mac_src_ieee) else {
            return;
        };
        if gp.direction != GpDirection::FromZgpd || (gp.auto_commissioning && gp.rx_after_tx) {
            return;
        }
        if gp.frame_type == GpFrameType::Data {
            match gp.app_id {
                GpAppId::SrcId => {
                    if gp.src_id.is_none_or(|id| id == 0 || id >= 0xFFFF_FFF9) {
                        return;
                    }
                }
                GpAppId::Ieee => {
                    if gp.src_ieee.is_none_or(|ieee| ieee == 0 || ieee == u64::MAX)
                        || gp.endpoint.is_some_and(|ep| matches!(ep, 0xF1..=0xFE))
                    {
                        return;
                    }
                }
            }
        }
        if gp.security_level != GpSecurityLevel::Encrypted4ByteFc4ByteMic && gp.command_id >= 0xF0 {
            return;
        }

        let commissioning_active = self
            .gp_commissioning_until_us
            .is_some_and(|until| now_us < until);
        if !commissioning_active {
            self.gp_commissioning_until_us = None;
            self.gp_commissioning_exit_on_pairing = false;
        }

        let mut plain_buf = Zeroizing::new([0u8; 128]);
        let mut verified_for_replay: Option<bool> = None;
        let mut matched_sec_key_type: Option<u8> = None;
        let (effective_cmd_id, effective_payload, sec_processing_failed, append_mic): (
            u8,
            &[u8],
            bool,
            Option<[u8; 4]>,
        ) = match gp.security_level {
            GpSecurityLevel::NoSecurity => {
                // 14-0563-19 §A.3.5.2.1: silently drop unsecured GPDFs if a security key is
                // provisioned for this GPD or if a verified secured GPDF from this GPD has
                // already been recorded in `gp_replay` (covers shared-NWK-key GPDs and evicted
                // `gp_keys` entries; prevents SecurityLevel=0b00 downgrade bypass).
                let dev_id = match gp.app_id {
                    GpAppId::SrcId => u64::from(gp.src_id.unwrap_or(0)),
                    GpAppId::Ieee => gp.src_ieee.unwrap_or(0),
                };
                let ep = gp.endpoint.unwrap_or(0);
                let is_wildcard_ieee_ep = gp.app_id == GpAppId::Ieee && matches!(ep, 0x00 | 0xFF);
                let has_replay_entry = self.gp_replay.as_ref().is_some_and(|t| {
                    if is_wildcard_ieee_ep {
                        t.has_any_ep(GpAppId::Ieee, dev_id)
                    } else {
                        t.get_last_fc_ep(gp.app_id, dev_id, ep).is_some()
                            || (gp.app_id == GpAppId::Ieee
                                && (t.get_last_fc_ep(GpAppId::Ieee, dev_id, 0xFF).is_some()
                                    || t.get_last_fc_ep(GpAppId::Ieee, dev_id, 0x00).is_some()))
                    }
                });
                let has_key_entry = lookup_gp_key(
                    &self.gp_keys,
                    gp.app_id,
                    gp.src_id,
                    gp.src_ieee,
                    gp.endpoint,
                )
                .is_some()
                    || (is_wildcard_ieee_ep
                        && self
                            .gp_keys
                            .iter()
                            .any(|k| matches!(k.id, GpKeyId::Ieee { ieee, .. } if ieee == dev_id)));
                if has_key_entry || has_replay_entry {
                    return;
                }
                (gp.command_id, gp.command_payload, false, None)
            }
            GpSecurityLevel::Full4ByteFc4ByteMic | GpSecurityLevel::Encrypted4ByteFc4ByteMic => {
                let is_wildcard_ieee_ep =
                    gp.app_id == GpAppId::Ieee && matches!(gp.endpoint, Some(0x00 | 0xFF));
                let has_wildcard_ieee_key = is_wildcard_ieee_ep
                    && gp.src_ieee.is_some_and(|dev_ieee| {
                        self.gp_keys.iter().any(|k| {
                            matches!(
                                k.id,
                                GpKeyId::Ieee {
                                    ieee,
                                    endpoint: 0x00 | 0xFF
                                } if ieee == dev_ieee
                            )
                        })
                    });
                let explicit_entry = lookup_gp_key(
                    &self.gp_keys,
                    gp.app_id,
                    gp.src_id,
                    gp.src_ieee,
                    gp.endpoint,
                );
                let is_wildcard_ieee_with_provisioned_key = is_wildcard_ieee_ep
                    && gp.src_ieee.is_some_and(|dev_ieee| {
                        self.gp_keys
                            .iter()
                            .any(|k| matches!(k.id, GpKeyId::Ieee { ieee, .. } if ieee == dev_ieee))
                    });
                let dev_id_for_replay = match gp.app_id {
                    GpAppId::SrcId => gp.src_id.map(u64::from),
                    GpAppId::Ieee => gp.src_ieee,
                };
                let has_pinned_individual_replay = dev_id_for_replay.is_some_and(|dev_id| {
                    self.gp_replay.as_deref().is_some_and(|r| {
                        r.has_individual_ep(gp.app_id, dev_id, gp.endpoint.unwrap_or(0))
                    })
                });
                let fallback_nwk_key = if explicit_entry.is_none()
                    && !gp.security_key
                    && !is_wildcard_ieee_with_provisioned_key
                    && !has_pinned_individual_replay
                {
                    // ZGP 14-0563 §A.1.4.1.3: SecurityKey == 0 uses the shared
                    // Zigbee NWK key when no explicit per-GPD key is provisioned.
                    self.host
                        .as_ref()
                        .map(|h| Zeroizing::new(h.config().network_key))
                } else {
                    None
                };
                let explicit_decrypted = if is_wildcard_ieee_ep && !has_wildcard_ieee_key {
                    gp.src_ieee.and_then(|dev_ieee| {
                        self.gp_keys
                            .iter()
                            .filter(|e| {
                                matches!(e.id, GpKeyId::Ieee { ieee, .. } if ieee == dev_ieee)
                            })
                            .find_map(|e| {
                                decrypt_gp_frame_into(gp_mpdu, &gp, &e.key, &mut plain_buf[..])
                                    .ok()
                                    .filter(|&len| len > 0)
                                    .map(|len| (len, e.sec_key_type))
                            })
                    })
                } else {
                    explicit_entry.as_ref().and_then(|(key, kt)| {
                        decrypt_gp_frame_into(gp_mpdu, &gp, key, &mut plain_buf[..])
                            .ok()
                            .filter(|&len| len > 0)
                            .map(|len| (len, *kt))
                    })
                };
                if let Some((plain_len, kt)) = explicit_decrypted {
                    verified_for_replay =
                        Some(matches!(kt & 0x07, 4 | 7) || (kt == 0 && gp.security_key));
                    matched_sec_key_type = Some(kt);
                    (plain_buf[0], &plain_buf[1..plain_len], false, None)
                } else if let Some(plain_len) = fallback_nwk_key.and_then(|key| {
                    decrypt_gp_frame_into(gp_mpdu, &gp, &key, &mut plain_buf[..])
                        .ok()
                        .filter(|&len| len > 0)
                }) {
                    verified_for_replay = Some(false);
                    matched_sec_key_type = Some(1);
                    (plain_buf[0], &plain_buf[1..plain_len], false, None)
                } else {
                    // Explicit key decryption failed or no matching provisioned/shared NWK key:
                    // NEVER strip MIC or emit GP Notification (0x00). Forward as GP Commissioning
                    // Notification (0x04) with SecurityProcessingFailed = 1 (bit 9) + 4-byte
                    // SecurityMIC during commissioning mode, or drop in operational mode.
                    (
                        gp.command_id,
                        gp.command_payload,
                        true,
                        Some(gp.mic.unwrap_or([0u8; 4])),
                    )
                }
            }
        };

        // Drop reserved dGP stub command IDs (>= 0xF0), including post-decrypt plaintext.
        if (!sec_processing_failed
            || gp.security_level != GpSecurityLevel::Encrypted4ByteFc4ByteMic)
            && effective_cmd_id >= 0xF0
        {
            return;
        }

        // 14-0563-19 §A.3.8.1 Figures 98–99 (p. 214–215) & §A.3.8.2 (p. 216):
        // Commissioning-only GPDFs (unverified security, Maintenance, 0xE0/0xE2/0xE3/0xE4)
        // are forwarded as GP Commissioning Notification (0x04) ONLY while GP Proxy
        // Commissioning Mode is active and dropped (without advancing replay state) otherwise.
        // AutoCommissioning = 1 operational Data GPDFs and Decommissioning (0xE1) route to
        // 0x04 while commissioning_active and to GP Notification (0x00) in operational mode.
        let commissioning_only = sec_processing_failed
            || gp.frame_type == GpFrameType::Maintenance
            || matches!(effective_cmd_id, 0xE0 | 0xE2 | 0xE3 | 0xE4);
        if commissioning_only && !commissioning_active {
            return;
        }
        let effective_app_id = if gp.frame_type == GpFrameType::Maintenance {
            GpAppId::SrcId
        } else {
            gp.app_id
        };
        let sec_fc = gp.sec_frame_counter.unwrap_or(u32::from(seq_num));
        if sec_processing_failed {
            // Deduplicate unverified secured GPDF commissioning bursts within 2 s without
            // mutating GpReplayTable.
            let dev_id = match effective_app_id {
                GpAppId::SrcId => u64::from(gp.src_id.unwrap_or(0)),
                GpAppId::Ieee => gp.src_ieee.unwrap_or(0),
            };
            let ep = gp.endpoint.unwrap_or(0);
            self.gp_unverified_dedup
                .retain(|&(_, _, _, _, ts)| now_us.saturating_sub(ts) < GP_DUPLICATE_TIMEOUT_US);
            if self.gp_unverified_dedup.iter().any(|&(a, d, e, fc, _)| {
                a == effective_app_id && d == dev_id && e == ep && fc == sec_fc
            }) {
                return;
            }
            if self.gp_unverified_dedup.len() >= GP_UNVERIFIED_DEDUP_CAP {
                self.gp_unverified_dedup.remove(0);
            }
            self.gp_unverified_dedup
                .push((effective_app_id, dev_id, ep, sec_fc, now_us));
        }
        if let Some(is_individual) = verified_for_replay {
            let gp_replay = self
                .gp_replay
                .get_or_insert_with(|| Box::new(GpReplayTable::new()));
            if gp_replay
                .check_frame_with_key_type(&gp, is_individual)
                .is_err()
            {
                return;
            }
            self.snapshot_dirty = true;
        }
        let is_commissioning = commissioning_only
            || (commissioning_active && (gp.auto_commissioning || effective_cmd_id == 0xE1));
        let zcl_cmd = if is_commissioning { 0x04u8 } else { 0x00u8 };
        let sec_level = (gp.security_level as u16) & 0x03;
        let sec_key_type: u16 = match gp.security_level {
            GpSecurityLevel::NoSecurity => 0,
            GpSecurityLevel::Full4ByteFc4ByteMic | GpSecurityLevel::Encrypted4ByteFc4ByteMic => {
                if let Some(kt) = matched_sec_key_type {
                    let kt = kt & 0x07;
                    if kt != 0 {
                        u16::from(kt)
                    } else if gp.security_key {
                        4
                    } else {
                        1
                    }
                } else if gp.security_key {
                    4
                } else {
                    0
                }
            }
        };
        let effective_rx_after_tx = if gp.frame_type == GpFrameType::Maintenance {
            !gp.auto_commissioning
        } else {
            gp.rx_after_tx
        };
        // ZGP 14-0563 §A.3.3.4.1 (GP Notification 0x00, Table 23) &
        // §A.3.3.4.3 (GP Commissioning Notification 0x04, Table 25).
        let options: u16 = if is_commissioning {
            ((effective_app_id as u16) & 0x07)
                | (u16::from(effective_rx_after_tx) << 3)
                | (sec_level << 4)
                | (sec_key_type << 6)
                | (u16::from(sec_processing_failed) << 9) // SecurityProcessingFailed
                | (1u16 << 11) // ProxyInfoPresent
        } else {
            ((effective_app_id as u16) & 0x07)
                | (sec_level << 6)
                | (sec_key_type << 8)
                | (u16::from(gp.rx_after_tx) << 11)
                | (1u16 << 12) // gpTxQueueFull
                | (1u16 << 14) // ProxyInfoPresent
        };
        let gpp_distance = if rx_rssi == 0 {
            0xFF
        } else {
            let rssi_6bit = (((i16::from(rx_rssi)).clamp(-109, 8) + 110) / 2) as u8 & 0x3F;
            let lqi_2bit = (link_quality >> 6) & 0x03;
            (lqi_2bit << 6) | rssi_6bit
        };

        let mut zcl_buf = [0u8; 144];
        zcl_buf[0] = 0x01; // ZCL cluster-specific, client-to-server
        zcl_buf[1] = seq_num;
        zcl_buf[2] = zcl_cmd;
        zcl_buf[3..5].copy_from_slice(&options.to_le_bytes());
        let mut pos = 5;
        match effective_app_id {
            GpAppId::SrcId => {
                zcl_buf[pos..pos + 4].copy_from_slice(&gp.src_id.unwrap_or(0).to_le_bytes());
                pos += 4;
            }
            GpAppId::Ieee => {
                zcl_buf[pos..pos + 8].copy_from_slice(&gp.src_ieee.unwrap_or(0).to_le_bytes());
                pos += 8;
                zcl_buf[pos] = gp.endpoint.unwrap_or(0);
                pos += 1;
            }
        }
        zcl_buf[pos..pos + 4].copy_from_slice(&sec_fc.to_le_bytes());
        pos += 4;
        zcl_buf[pos] = effective_cmd_id;
        pos += 1;
        let payload_len = effective_payload.len();
        let mic_extra = if append_mic.is_some() { 4 } else { 0 };
        if pos + 1 + payload_len + 3 + mic_extra > zcl_buf.len() {
            return;
        }
        zcl_buf[pos] = payload_len as u8;
        pos += 1;
        zcl_buf[pos..pos + payload_len].copy_from_slice(effective_payload);
        pos += payload_len;
        zcl_buf[pos..pos + 2].copy_from_slice(&COORD_SHORT_ADDR.to_le_bytes());
        pos += 2;
        zcl_buf[pos] = gpp_distance;
        pos += 1;
        if let Some(mic) = append_mic {
            zcl_buf[pos..pos + 4].copy_from_slice(&mic);
            pos += 4;
        }

        let gp_meta = RxApsMeta {
            dst_endpoint: ENDPOINT_GREEN_POWER,
            group_id: 0x0000,
            was_broadcast: false,
            aps_counter: zcl_buf[1],
            radius: 30,
            security_use: false,
            mac_src_addr: COORD_SHORT_ADDR,
            raw_zcl: Vec::new(),
        };
        self.emit_af_incoming(
            COORD_SHORT_ADDR,
            ENDPOINT_GREEN_POWER,
            CLUSTER_GREEN_POWER,
            &zcl_buf[..pos],
            link_quality,
            now_us,
            Some(&gp_meta),
        );
    }
}

/// Sniff outbound ZCL Green Power `GP Pairing` (`cmd 0x01`, ZGP 14-0563 §A.3.3.5.2 Table 31)
/// on EP 242 / cluster `0x0021` to keep `gp_keys` synchronized with the Z2M/ZHA GP sink.
/// Returns `true` if `gp_keys` was mutated.
pub(crate) fn sniff_zcl_gp_pairing(
    gp_keys: &mut Vec<GpKeyEntry>,
    gp_replay: &mut Option<Box<GpReplayTable>>,
    gp_commissioning_until_us: &mut Option<u64>,
    gp_commissioning_exit_on_pairing: &mut bool,
    network_key: Option<&[u8; 16]>,
    data: &[u8],
) -> bool {
    // ZCL header: FCF(1), TSN(1), CmdId(1) + GP Pairing Options(3) = min 6 bytes.
    if data.len() < 6 {
        return false;
    }
    let fcf = data[0];
    // Cluster-specific (bits 0..2 == 1), no manufacturer code (bit 2 == 0),
    // server-to-client direction (bit 3 == 1), CmdId == 0x01 (GP Pairing).
    if (fcf & 0x0F) != 0x09 || data[2] != 0x01 {
        return false;
    }
    let p = &data[3..];
    let opts = u32::from_le_bytes([p[0], p[1], p[2], 0]);
    let app_id = (opts & 0x07) as u8;
    let add_sink = (opts & (1 << 3)) != 0;
    let remove_gpd = (opts & (1 << 4)) != 0;
    let mut off = 3usize;
    let key_id = match app_id {
        0x00 => {
            if p.len() < off + 4 {
                return false;
            }
            let src_id = u32::from_le_bytes([p[off], p[off + 1], p[off + 2], p[off + 3]]);
            if src_id == 0 || src_id == u32::MAX {
                return false;
            }
            off += 4;
            GpKeyId::SrcId(src_id)
        }
        0x02 => {
            if p.len() < off + 9 {
                return false;
            }
            let ieee = u64::from_le_bytes([
                p[off],
                p[off + 1],
                p[off + 2],
                p[off + 3],
                p[off + 4],
                p[off + 5],
                p[off + 6],
                p[off + 7],
            ]);
            if ieee == 0 || ieee == u64::MAX {
                return false;
            }
            let endpoint = p[off + 8];
            off += 9; // IEEE(8) + Endpoint(1)
            GpKeyId::Ieee { ieee, endpoint }
        }
        _ => return false,
    };

    if remove_gpd {
        let is_wildcard_ieee = matches!(
            key_id,
            GpKeyId::Ieee {
                endpoint: 0x00 | 0xFF,
                ..
            }
        );
        let removed_replay = gp_replay.as_deref_mut().is_some_and(|replay| {
            let (gp_app_id, dev_id, ep) = key_id.to_app_device_and_ep();
            if is_wildcard_ieee {
                replay.remove_all_ep(gp_app_id, dev_id)
            } else {
                replay.remove_ep(gp_app_id, dev_id, ep)
            }
        });
        let removed_key = if let GpKeyId::Ieee {
            ieee,
            endpoint: 0x00 | 0xFF,
        } = key_id
        {
            let before = gp_keys.len();
            gp_keys
                .retain(|e| !matches!(e.id, GpKeyId::Ieee { ieee: k_ieee, .. } if k_ieee == ieee));
            gp_keys.len() < before
        } else if let Some(pos) = gp_keys.iter().position(|e| e.id == key_id) {
            gp_keys.swap_remove(pos);
            true
        } else {
            false
        };
        return removed_replay || removed_key;
    }

    // 14-0563-19 §A.3.3.5.3: Exit mode bit 0 (Exit on first Pairing success) closes
    // commissioning mode when a GP Pairing command adds a sink without removing the GPD.
    if add_sink && *gp_commissioning_exit_on_pairing {
        *gp_commissioning_until_us = None;
        *gp_commissioning_exit_on_pairing = false;
    }

    // ZGP 14-0563 Table 31: bits 9..10 = SecurityLevel, bits 11..13 = SecurityKeyType,
    // bit 14 = GPDsecurityFrameCounterPresent, bit 15 = GPDsecurityKeyPresent.
    let sec_level = ((opts >> 9) & 0x03) as u8;
    let is_secured = matches!(sec_level, 2 | 3);
    let fc_present = (opts & (1 << 14)) != 0;
    let key_present = (opts & (1 << 15)) != 0;
    if !add_sink || (!key_present && !(fc_present && is_secured)) {
        return false;
    }
    let sec_key_type = ((opts >> 11) & 0x07) as u8;

    let comm_mode = ((opts >> 5) & 0x03) as u8;
    let sink_addr_len = match comm_mode {
        0 | 3 => 10, // SinkIEEE(8) + SinkNwkAddress(2)
        1 | 2 => 2,  // SinkGroupID(2)
        _ => return false,
    };
    off += sink_addr_len;
    // DeviceID(1) is present whenever AddSink == 1.
    off += 1;
    // GPDsecurityFrameCounter(4) is present when bit 14 is set.
    let gpd_sec_fc = if fc_present {
        if p.len() < off + 4 {
            return false;
        }
        let fc = u32::from_le_bytes([p[off], p[off + 1], p[off + 2], p[off + 3]]);
        off += 4;
        Some(fc)
    } else {
        None
    };

    let mut mutated = false;
    let mut key_is_individual_if_legacy = false;
    if key_present {
        if p.len() < off + 16 {
            return false;
        }
        let mut key = Zeroizing::new([0u8; 16]);
        key.copy_from_slice(&p[off..off + 16]);
        if *key != [0u8; 16] {
            key_is_individual_if_legacy =
                network_key.is_none_or(|nk| !bool::from(key.ct_eq(nk)));
            if let Some(existing) = gp_keys.iter_mut().find(|e| e.id == key_id) {
                let rotated = if !bool::from(existing.key.ct_eq(&*key)) {
                    existing.key = key;
                    existing.sec_key_type = sec_key_type;
                    true
                } else if existing.sec_key_type != sec_key_type {
                    let was_individual = is_individual_gp_key_type(
                        existing.sec_key_type,
                        &existing.key,
                        network_key,
                    );
                    let now_individual =
                        is_individual_gp_key_type(sec_key_type, &existing.key, network_key);
                    existing.sec_key_type = sec_key_type;
                    mutated = true;
                    was_individual && !now_individual
                } else {
                    false
                };
                if rotated {
                    if let GpKeyId::Ieee { ieee, endpoint } = key_id {
                        if matches!(endpoint, 0x00 | 0xFF) {
                            gp_keys.retain(|e| {
                                !matches!(
                                    e.id,
                                    GpKeyId::Ieee {
                                        ieee: k_ieee,
                                        endpoint: k_ep
                                    } if k_ieee == ieee && k_ep != endpoint
                                )
                            });
                        } else {
                            gp_keys.retain(|e| {
                                !matches!(
                                    e.id,
                                    GpKeyId::Ieee {
                                        ieee: k_ieee,
                                        endpoint: 0x00 | 0xFF
                                    } if k_ieee == ieee
                                )
                            });
                        }
                    }
                    if let Some(replay) = gp_replay.as_deref_mut() {
                        let (gp_app_id, dev_id, ep) = key_id.to_app_device_and_ep();
                        if gp_app_id == GpAppId::Ieee && matches!(ep, 0x00 | 0xFF) {
                            replay.remove_all_ep(gp_app_id, dev_id);
                        } else {
                            replay.remove_ep(gp_app_id, dev_id, ep);
                            if gp_app_id == GpAppId::Ieee {
                                replay.remove_ep(gp_app_id, dev_id, 0x00);
                                replay.remove_ep(gp_app_id, dev_id, 0xFF);
                            }
                        }
                    }
                    mutated = true;
                }
            } else {
                if let GpKeyId::Ieee { ieee, endpoint } = key_id {
                    if matches!(endpoint, 0x00 | 0xFF) {
                        gp_keys.retain(|e| {
                            !matches!(
                                e.id,
                                GpKeyId::Ieee { ieee: k_ieee, .. } if k_ieee == ieee
                            )
                        });
                    } else {
                        gp_keys.retain(|e| {
                            !matches!(
                                e.id,
                                GpKeyId::Ieee {
                                    ieee: k_ieee,
                                    endpoint: 0x00 | 0xFF
                                } if k_ieee == ieee
                            )
                        });
                    }
                }
                if gp_keys.len() >= MAX_GP_KEYS {
                    gp_keys.remove(0);
                }
                gp_keys.push(GpKeyEntry {
                    id: key_id,
                    key,
                    sec_key_type,
                });
                if let Some(replay) = gp_replay.as_deref_mut() {
                    let (gp_app_id, dev_id, ep) = key_id.to_app_device_and_ep();
                    if gp_app_id == GpAppId::Ieee && matches!(ep, 0x00 | 0xFF) {
                        replay.remove_all_ep(gp_app_id, dev_id);
                    } else {
                        replay.remove_ep(gp_app_id, dev_id, ep);
                        if gp_app_id == GpAppId::Ieee {
                            replay.remove_ep(gp_app_id, dev_id, 0x00);
                            replay.remove_ep(gp_app_id, dev_id, 0xFF);
                        }
                    }
                }
                mutated = true;
            }
        }
    }

    if is_secured {
        if let Some(fc) = gpd_sec_fc {
            if fc != u32::MAX {
                let (gp_app_id, dev_id, ep) = key_id.to_app_device_and_ep();
                let is_individual = matches!(sec_key_type & 0x07, 4 | 7)
                    || (sec_key_type == 0
                        && (key_is_individual_if_legacy
                            || has_individual_gp_key_entry(
                                gp_keys,
                                gp_app_id,
                                dev_id,
                                ep,
                                network_key,
                            )));
                let prev = gp_replay
                    .as_deref()
                    .and_then(|r| r.get_last_fc_ep(gp_app_id, dev_id, ep));
                gp_replay
                    .get_or_insert_with(|| Box::new(GpReplayTable::new()))
                    .seed_last_fc_ep_with_key_type(gp_app_id, dev_id, ep, fc, is_individual);
                let after = gp_replay
                    .as_deref()
                    .and_then(|r| r.get_last_fc_ep(gp_app_id, dev_id, ep));
                if after != prev {
                    mutated = true;
                }
            }
        }
    }

    mutated
}

/// Sniff ZCL Green Power `GP Proxy Commissioning Mode` (`cmd 0x02`, `14-0563-19` §A.3.3.5.3
/// Figures 55–57, p. 136–137; §A.3.6.3.2 `gppCommissioningWindow` default = 180 s, p. 197)
/// on EP 242 / cluster `0x0021` to gate `GP_COMMISSIONING_NOTIFICATION` (`0x04`) forwarding.
pub(crate) fn sniff_zcl_gp_commissioning_mode(
    gp_commissioning_until_us: &mut Option<u64>,
    gp_commissioning_exit_on_pairing: &mut bool,
    data: &[u8],
    now_us: u64,
) {
    // ZCL header: FCF(1), TSN(1), CmdId(1) + Options(1) = min 4 bytes.
    if data.len() < 4 {
        return;
    }
    let fcf = data[0];
    // Cluster-specific (bits 0..2 == 1), no manufacturer code (bit 2 == 0),
    // server-to-client direction (bit 3 == 1), CmdId == 0x02 (GP Proxy Commissioning Mode).
    if (fcf & 0x0F) != 0x09 || data[2] != 0x02 {
        return;
    }
    let options = data[3];
    let action_enter = (options & 0x01) != 0;
    if !action_enter {
        *gp_commissioning_until_us = None;
        *gp_commissioning_exit_on_pairing = false;
        return;
    }
    let window_present = (options & 0x02) != 0;
    let window_secs = if window_present {
        if data.len() < 6 {
            return;
        }
        u16::from_le_bytes([data[4], data[5]])
    } else {
        GP_DEFAULT_COMMISSIONING_WINDOW_SECS
    };
    if window_secs == 0 {
        *gp_commissioning_until_us = None;
        *gp_commissioning_exit_on_pairing = false;
    } else {
        let clamped_secs = window_secs.min(GP_DEFAULT_COMMISSIONING_WINDOW_SECS);
        *gp_commissioning_until_us =
            Some(now_us.saturating_add(u64::from(clamped_secs).saturating_mul(1_000_000)));
        *gp_commissioning_exit_on_pairing = (options & 0x04) != 0;
    }
}
