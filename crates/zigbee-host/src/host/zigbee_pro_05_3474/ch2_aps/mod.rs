//! Zigbee PRO Application Support Sub-layer (APS) (`05-3474-23` §2.2, `specs/INDEX.md` #1):
//! - APS Data / Command / ACK RX dispatch, `ApsDupTable` duplicate filtering, and APS ACK generation.
//! - Outbound APS unicast and groupcast Spinel frame builders.
//! - Submodule: `zdp_zdo` (`05-3474-23` §2.4–2.5).

mod zdp_zdo;

use alloc::vec::Vec;

use ieee802154_core::aes_ccm::CcmError;
use ieee802154_core::frame::{Addr, FrameError, MAX_PSDU_LEN};
use zeroize::Zeroizing;

use crate::aps_zcl::{
    build_aps_ack_into, build_aps_frag_ack_into, scan_zcl_read_attr_rsp_on_off,
    scan_zcl_report_on_off, ApsDeliveryMode, ApsFrameType, ApsHeader, ApsZclError, OnOffCmd,
    ZclFrameType, ZclHeader, APS_CMD_VERIFY_KEY, CLUSTER_ON_OFF, PROFILE_HA, PROFILE_ZDO,
    ZCL_CMD_READ_ATTRIBUTES_RESPONSE, ZCL_CMD_REPORT_ATTRIBUTES, ZDO_DEVICE_ANNCE,
};
#[cfg(feature = "zcl-attr-parse")]
use crate::aps_zcl::{parse_zcl_read_attributes_response, parse_zcl_report_attributes};
use crate::host::bdb_13_0402::sec10_tclk::{DIAG_APS_CMD_ERR, DIAG_CONFIRM_KEY_ACK};
use crate::host::{
    HostError, HostEvent, RxApsMeta, ZigbeeHost, APS_FRAG_MAX_BLOCKS, APS_FRAG_MAX_PAYLOAD,
    APS_FRAG_TTL_US, COORDINATOR_SHORT_ADDR, DEV_FLAG_HAS_APS_FC,
};
use crate::nwk::{
    encrypt_nwk_frame_with_relays_parts_into, NwkAuxSecHeader, NwkDiscoverRoute, NwkError,
    NwkFrameControl, NwkHeader, ZigbeeKeyType, NWK_BROADCAST_RX_ON_IDLE,
};
use crate::storm_shaper::CoalescedZclCmd;

impl ZigbeeHost {
    /// Process a decrypted NWK Data payload as an APS frame (`05-3474-23` §2.2.8).
    #[allow(clippy::too_many_arguments)]
    pub(in crate::host) fn handle_aps_rx(
        &mut self,
        nwk_header: &NwkHeader,
        mac_src: Addr,
        aux: &NwkAuxSecHeader,
        auth_src_ieee: u64,
        auth_src_was_known: bool,
        auth_src_was_bound: bool,
        nwk_src_was_known: bool,
        nwk_payload: &[u8],
        deferred_nwk_fc: Option<(u64, u32)>,
        had_pending_tc_rejoin: bool,
        now_us: u64,
        incoming_cost: u8,
        lqi: u8,
        capture_meta: bool,
        raw_zcl_only: bool,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        let src_addr = nwk_header.src_addr;
        let (aps, aps_len) = ApsHeader::parse(nwk_payload)?;

        if aps.frame_type == ApsFrameType::Ack {
            let matched_last = self
                .last_confirm_keys
                .iter()
                .position(|&(s, cnt, _)| s == src_addr && cnt == Some(aps.aps_counter));
            let matched_retry = self
                .pending_tclk_cmd_retries
                .iter()
                .position(|r| r.src_short == src_addr && r.aps_counter == aps.aps_counter);
            if matched_last.is_some() || matched_retry.is_some() {
                self.last_confirm_keys
                    .retain(|&(s, cnt, _)| !(s == src_addr && cnt == Some(aps.aps_counter)));
                self.pending_tclk_cmd_retries
                    .retain(|r| !(r.src_short == src_addr && r.aps_counter == aps.aps_counter));
                self.record_tclk_diag(
                    DIAG_CONFIRM_KEY_ACK,
                    u8::from(aps.ack_format),
                    src_addr,
                    u16::from(aps.aps_counter),
                    now_us,
                );
            }
            let matched = if !aps.ack_format {
                match (aps.cluster_id, aps.src_endpoint, aps.dst_endpoint) {
                    (Some(cluster_id), Some(src_ep), Some(dst_ep)) => {
                        self.shaper.on_aps_data_ack_at(
                            src_addr,
                            aps.aps_counter,
                            cluster_id,
                            src_ep,
                            dst_ep,
                            now_us,
                        )
                    }
                    _ => false,
                }
            } else {
                false
            };
            return Ok((
                HostEvent::ApsAck {
                    src_addr,
                    aps_counter: aps.aps_counter,
                    matched_in_flight: matched,
                },
                None,
            ));
        }

        if aps.frame_type != ApsFrameType::Command && aps.frame_type != ApsFrameType::Data {
            return Err(HostError::ApsZcl(ApsZclError::InvalidFrameType(
                aps.frame_type as u8,
            )));
        }

        // In multi-hop Zigbee frames, `aux.source_ieee` is the 1-hop relaying router's
        // IEEE, NOT the APS originator's IEEE. Resolve the APS originator from the NWK
        // header `src_ieee`, `short_to_ieee[nwk.src_addr]`, or APS aux `source_ieee`
        // before falling back to the 1-hop relay `aux.source_ieee`.
        let aps_aux_source_ieee = if aps.security {
            let (aps_aux, _) = match NwkAuxSecHeader::parse(&nwk_payload[aps_len..]) {
                Ok(parsed) => parsed,
                Err(err) => {
                    if aps.frame_type == ApsFrameType::Command {
                        self.record_tclk_diag(
                            DIAG_APS_CMD_ERR,
                            0x80 | 1,
                            src_addr,
                            u16::from(aps.aps_counter),
                            now_us,
                        );
                    }
                    return Err(err.into());
                }
            };
            if aps_aux.key_type != ZigbeeKeyType::DataKey {
                if aps.frame_type == ApsFrameType::Command {
                    self.record_tclk_diag(
                        DIAG_APS_CMD_ERR,
                        0x80 | 2,
                        src_addr,
                        (u16::from(aps_aux.key_type as u8) << 8) | u16::from(aps.aps_counter),
                        now_us,
                    );
                }
                return Err(HostError::ApsZcl(ApsZclError::Nwk(
                    NwkError::InvalidKeyType(aps_aux.key_type as u8),
                )));
            }
            aps_aux.source_ieee
        } else {
            None
        };
        let is_unencrypted_device_annce = aps.frame_type == ApsFrameType::Data
            && !aps.security
            && aps.profile_id == Some(PROFILE_ZDO)
            && aps.dst_endpoint == Some(0)
            && aps.cluster_id == Some(ZDO_DEVICE_ANNCE);
        let verify_key_cmd_ieee = if aps.frame_type == ApsFrameType::Command
            && !aps.security
            && nwk_header.src_ieee.is_none()
        {
            let cmd = nwk_payload.get(aps_len..).unwrap_or(&[]);
            if cmd.len() >= 10 && cmd[0] == APS_CMD_VERIFY_KEY {
                cmd[2..10].try_into().ok().map(u64::from_le_bytes)
            } else {
                None
            }
        } else {
            None
        };
        let pending_cmd_joiner_ieee = if aps.frame_type == ApsFrameType::Command {
            let holder_has_no_tclk = self.short_to_ieee.get(&src_addr).is_none_or(|&holder| {
                self.devices
                    .get(&holder)
                    .and_then(|r| r.link_key.as_ref())
                    .is_none()
            });
            if holder_has_no_tclk {
                let is_direct_hop = mac_src == Addr::Short(src_addr)
                    || (mac_src == Addr::Extended(auth_src_ieee)
                        && self.ieee_to_short(auth_src_ieee).is_none_or(|s| s == src_addr));
                let explicit_ieee = nwk_header
                    .src_ieee
                    .or(aps_aux_source_ieee)
                    .or(verify_key_cmd_ieee)
                    .or_else(|| is_direct_hop.then_some(auth_src_ieee));
                if let Some(ieee) = explicit_ieee {
                    self.pending_join_timeouts
                        .get(&ieee)
                        .is_some_and(|p| p.device_short == src_addr && now_us < p.deadline_us)
                        .then_some(ieee)
                } else {
                    self.pending_join_timeouts
                        .iter()
                        .find(|(_, p)| p.device_short == src_addr && now_us < p.deadline_us)
                        .map(|(&ieee, _)| ieee)
                }
            } else {
                None
            }
        } else {
            None
        };
        if !is_unencrypted_device_annce && pending_cmd_joiner_ieee.is_none() {
            if let (Some(&bound_ieee), Some(hdr_ieee)) =
                (self.short_to_ieee.get(&src_addr), nwk_header.src_ieee)
            {
                if hdr_ieee != bound_ieee {
                    return Err(HostError::ApsZcl(ApsZclError::Crypto(CcmError::AuthFailed)));
                }
            }
        }
        let aps_originator_ieee = pending_cmd_joiner_ieee
            .or(nwk_header.src_ieee)
            .or_else(|| self.short_to_ieee.get(&src_addr).copied())
            .or(aps_aux_source_ieee)
            .or_else(|| {
                if mac_src == Addr::Short(src_addr) {
                    return None;
                }
                verify_key_cmd_ieee.filter(|&ieee| {
                    self.has_active_pending_tclk(ieee, now_us)
                        || self.last_confirm_keys.iter().any(|&(s, _, ts)| {
                            s == src_addr
                                && now_us.saturating_sub(ts)
                                    <= crate::host::VERIFY_KEY_RETRY_GRACE_US
                        })
                })
            })
            .or(aux.source_ieee)
            .unwrap_or(auth_src_ieee);

        if aps.frame_type == ApsFrameType::Command {
            let was_relayed = match mac_src {
                Addr::Short(s) => s != nwk_header.src_addr || auth_src_ieee != aps_originator_ieee,
                Addr::Extended(e) => {
                    e != aps_originator_ieee || auth_src_ieee != aps_originator_ieee
                }
                Addr::None => true,
            };
            return self.handle_aps_command_rx(
                nwk_header,
                was_relayed,
                &aps,
                aps_len,
                nwk_payload,
                auth_src_ieee,
                auth_src_was_known,
                auth_src_was_bound,
                nwk_src_was_known,
                aps_originator_ieee,
                deferred_nwk_fc,
                now_us,
            );
        }

        if aps.security {
            return self.handle_aps_encrypted_data_rx(
                nwk_header,
                mac_src,
                auth_src_ieee,
                &aps,
                aps_len,
                nwk_payload,
                aps_originator_ieee,
                now_us,
                incoming_cost,
                lqi,
                capture_meta,
                raw_zcl_only,
            );
        }
        if aps.extended_header {
            if let Some(eh) = aps.ext_hdr {
                if eh.fragmentation == 0x01 || eh.fragmentation == 0x02 {
                    return self.handle_aps_fragmented_data_rx(
                        nwk_header,
                        mac_src,
                        auth_src_ieee,
                        &aps,
                        aps_originator_ieee,
                        &nwk_payload[aps_len..],
                        now_us,
                        incoming_cost,
                        lqi,
                        capture_meta,
                        raw_zcl_only,
                    );
                }
            }
        }
        // O(1) APS duplicate rejection BEFORE dispatching ZCL/ZDO.
        // Per Zigbee PRO `05-3474-23` §2.2.8.4.2 (PDF pp. 101-102), ALL incoming APS frames
        // (including unicast with `ack_request == false`) are subject to duplicate rejection.
        // When a duplicate APS Data frame requests an APS ACK (`ack_request == true`), we MUST
        // still send the APS ACK so the sender stops retrying, while suppressing duplicate
        // ZCL/ZDO application dispatch. When `ack_request == false`, `maybe_enqueue_aps_ack`
        // emits no ACK per §2.2.8.4.3.1 (PDF p. 102).
        let is_node_desc_req_coord = aps.frame_type == ApsFrameType::Data
            && aps.profile_id == Some(PROFILE_ZDO)
            && aps.dst_endpoint == Some(0)
            && aps.cluster_id == Some(crate::aps_zcl::ZDO_NODE_DESC_REQ)
            && crate::aps_zcl::parse_node_desc_req(&nwk_payload[aps_len..])
                .is_ok_and(|(_, target)| target == COORDINATOR_SHORT_ADDR);
        let direct_pjt_ack = if is_node_desc_req_coord {
            self.direct_pending_join_reply_target(src_addr, mac_src, auth_src_ieee, now_us)
                .map(|pjt| (auth_src_ieee, pjt))
        } else {
            None
        };
        if self
            .aps_dup_table
            .check_and_insert(src_addr, aps.aps_counter, now_us)
        {
            if nwk_header.dst_addr < 0xFFF8 {
                self.maybe_enqueue_aps_ack_with_direct_pjt(
                    src_addr,
                    &aps,
                    direct_pjt_ack,
                    false,
                    now_us,
                );
            }
            return Ok((
                HostEvent::DuplicateApsFrame {
                    src_addr,
                    aps_counter: aps.aps_counter,
                },
                None,
            ));
        }
        if nwk_header.dst_addr < 0xFFF8 {
            self.maybe_enqueue_aps_ack_with_direct_pjt(
                src_addr,
                &aps,
                direct_pjt_ack,
                false,
                now_us,
            );
        }

        self.dispatch_aps_data_payload(
            nwk_header,
            mac_src,
            auth_src_ieee,
            &aps,
            &nwk_payload[aps_len..],
            had_pending_tc_rejoin,
            now_us,
            incoming_cost,
            lqi,
            capture_meta,
            raw_zcl_only,
        )
    }

    /// Enqueue an arbitrary APS unicast frame through the paced unicast queue (with ZDO
    /// dedup exemption and backpressure returning `false` when full).
    pub fn enqueue_unicast(
        &mut self,
        dst_addr: u16,
        dst_ep: u8,
        src_ep: u8,
        cluster_id: u16,
        profile_id: u16,
        payload: Vec<u8>,
    ) -> bool {
        self.shaper
            .enqueue_unicast(dst_addr, dst_ep, src_ep, cluster_id, profile_id, payload)
    }

    /// Enqueue an APS unicast frame with explicit `ack_request` and NWK `radius` options,
    /// returning `Some(aps_counter)` on success or `None` when the unicast queue is full.
    #[allow(clippy::too_many_arguments)]
    pub fn enqueue_unicast_with_options(
        &mut self,
        dst_addr: u16,
        dst_ep: u8,
        src_ep: u8,
        cluster_id: u16,
        profile_id: u16,
        ack_request: bool,
        radius: u8,
        payload: Vec<u8>,
    ) -> Option<u8> {
        self.shaper.enqueue_unicast_with_options(
            dst_addr,
            dst_ep,
            src_ep,
            cluster_id,
            profile_id,
            ack_request,
            radius,
            payload,
        )
    }

    /// Enqueue an arbitrary ZCL unicast command through the paced unicast queue.
    pub fn command_unicast_zcl(
        &mut self,
        dst_addr: u16,
        dst_ep: u8,
        cluster_id: u16,
        zcl_payload: Vec<u8>,
    ) {
        let _ = self.enqueue_unicast(dst_addr, dst_ep, 1, cluster_id, PROFILE_HA, zcl_payload);
    }

    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    pub(in crate::host) fn handle_aps_encrypted_data_rx(
        &mut self,
        nwk_header: &NwkHeader,
        mac_src: Addr,
        auth_src_ieee: u64,
        aps: &ApsHeader,
        aps_len: usize,
        nwk_payload: &[u8],
        aps_originator_ieee: u64,
        now_us: u64,
        incoming_cost: u8,
        lqi: u8,
        capture_meta: bool,
        raw_zcl_only: bool,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        let src_addr = nwk_header.src_addr;
        let mut aps_dec_buf = Zeroizing::new([0u8; MAX_PSDU_LEN]);
        let (aps_fc, dec_len) = self.decrypt_aps_with_device_key(
            nwk_payload,
            aps_len,
            aps_originator_ieee,
            aps_dec_buf.as_mut_slice(),
        )?;
        let Some(rec) = self.ensure_device_entry_mut(aps_originator_ieee) else {
            return Err(HostError::ApsZcl(ApsZclError::ReplayDetected));
        };
        if rec.has_aps_fc() && aps_fc <= rec.incoming_aps_fc {
            if aps_fc == rec.incoming_aps_fc && aps.ack_request {
                if aps.extended_header {
                    if let Some(eh) = aps.ext_hdr {
                        if eh.fragmentation == 0x01 || eh.fragmentation == 0x02 {
                            if nwk_header.dst_addr >= 0xFFF8
                                || (eh.fragmentation == 0x02 && eh.block_number == Some(0))
                            {
                                return Err(HostError::ApsZcl(
                                    ApsZclError::UnsupportedExtendedHeader,
                                ));
                            }
                            let ack_blk = if eh.fragmentation == 0x01 {
                                0
                            } else {
                                eh.block_number.unwrap_or(0)
                            };
                            if self
                                .aps_dup_table
                                .contains(src_addr, aps.aps_counter, now_us)
                            {
                                self.enqueue_aps_frag_ack(src_addr, aps, ack_blk, 0xFF, now_us);
                                return Ok((
                                    HostEvent::DuplicateApsFrame {
                                        src_addr,
                                        aps_counter: aps.aps_counter,
                                    },
                                    None,
                                ));
                            }
                            let mut active_frag_dup = false;
                            for slot in self.aps_frag_slots.iter() {
                                if slot.in_use
                                    && now_us.saturating_sub(slot.last_rx_us) < APS_FRAG_TTL_US
                                    && slot.src_addr == src_addr
                                    && slot.aps_counter == aps.aps_counter
                                    && slot.security
                                    && slot.originator_ieee == aps_originator_ieee
                                    && slot.dst_endpoint == aps.dst_endpoint
                                    && slot.src_endpoint == aps.src_endpoint
                                    && slot.cluster_id == aps.cluster_id
                                    && slot.profile_id == aps.profile_id
                                    && ack_blk < slot.next_expected_block
                                {
                                    active_frag_dup = true;
                                    break;
                                }
                            }
                            if active_frag_dup {
                                self.enqueue_aps_frag_ack(src_addr, aps, ack_blk, 0xFF, now_us);
                                return Ok((
                                    HostEvent::DuplicateApsFrame {
                                        src_addr,
                                        aps_counter: aps.aps_counter,
                                    },
                                    None,
                                ));
                            }
                            return Err(HostError::ApsZcl(ApsZclError::ReplayDetected));
                        }
                    }
                }
                if self
                    .aps_dup_table
                    .contains(src_addr, aps.aps_counter, now_us)
                {
                    if nwk_header.dst_addr < 0xFFF8 {
                        self.maybe_enqueue_aps_ack(src_addr, aps, now_us);
                    }
                    return Ok((
                        HostEvent::DuplicateApsFrame {
                            src_addr,
                            aps_counter: aps.aps_counter,
                        },
                        None,
                    ));
                }
            }
            return Err(HostError::ApsZcl(ApsZclError::ReplayDetected));
        }
        rec.incoming_aps_fc = aps_fc;
        rec.flags |= DEV_FLAG_HAS_APS_FC;
        self.rx_fc_dirty = true;
        if aps.extended_header
            && matches!(aps.ext_hdr, Some(eh) if eh.fragmentation == 0x01 || eh.fragmentation == 0x02)
        {
            return self.handle_aps_fragmented_data_rx(
                nwk_header,
                mac_src,
                auth_src_ieee,
                aps,
                aps_originator_ieee,
                &aps_dec_buf[..dec_len],
                now_us,
                incoming_cost,
                lqi,
                capture_meta,
                raw_zcl_only,
            );
        }
        if self
            .aps_dup_table
            .check_and_insert(src_addr, aps.aps_counter, now_us)
        {
            if nwk_header.dst_addr < 0xFFF8 {
                self.maybe_enqueue_aps_ack(src_addr, aps, now_us);
            }
            return Ok((
                HostEvent::DuplicateApsFrame {
                    src_addr,
                    aps_counter: aps.aps_counter,
                },
                None,
            ));
        }
        if nwk_header.dst_addr < 0xFFF8 {
            self.maybe_enqueue_aps_ack(src_addr, aps, now_us);
        }
        self.dispatch_aps_data_payload(
            nwk_header,
            mac_src,
            auth_src_ieee,
            aps,
            &aps_dec_buf[..dec_len],
            false,
            now_us,
            incoming_cost,
            lqi,
            capture_meta,
            raw_zcl_only,
        )
    }

    #[inline]
    pub(in crate::host) fn build_rx_aps_meta(
        &self,
        nwk_header: &NwkHeader,
        mac_src: Addr,
        aps: &ApsHeader,
        raw_zcl: Vec<u8>,
    ) -> RxApsMeta {
        let mac_src_addr = match mac_src {
            Addr::Short(s) => s,
            Addr::Extended(e) => self.ieee_to_short(e).unwrap_or(nwk_header.src_addr),
            Addr::None => nwk_header.src_addr,
        };
        RxApsMeta {
            dst_endpoint: aps.dst_endpoint.unwrap_or(1),
            group_id: aps.group_id.unwrap_or(0x0000),
            was_broadcast: nwk_header.dst_addr >= 0xFFF8
                || aps.delivery_mode == ApsDeliveryMode::Broadcast,
            aps_counter: aps.aps_counter,
            radius: nwk_header.radius,
            security_use: aps.security,
            mac_src_addr,
            raw_zcl,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(in crate::host) fn dispatch_aps_data_payload(
        &mut self,
        nwk_header: &NwkHeader,
        mac_src: Addr,
        auth_src_ieee: u64,
        aps: &ApsHeader,
        aps_payload: &[u8],
        had_pending_tc_rejoin: bool,
        now_us: u64,
        incoming_cost: u8,
        lqi: u8,
        capture_meta: bool,
        raw_zcl_only: bool,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        let src_addr = nwk_header.src_addr;

        if aps.profile_id == Some(PROFILE_ZDO) && aps.dst_endpoint == Some(0) {
            if let Some((ev, meta)) = self.dispatch_zdo_data_payload(
                nwk_header,
                mac_src,
                auth_src_ieee,
                aps,
                aps_payload,
                had_pending_tc_rejoin,
                now_us,
                incoming_cost,
                lqi,
            )? {
                let meta = if meta.is_none()
                    && capture_meta
                    && matches!(ev, HostEvent::ZdoRequestReplied { .. })
                {
                    Some(self.build_rx_aps_meta(nwk_header, mac_src, aps, aps_payload.to_vec()))
                } else {
                    meta
                };
                return Ok((ev, meta));
            }
        }

        let src_ep = aps.src_endpoint.unwrap_or(0);
        let cluster_id = aps.cluster_id.unwrap_or(0);

        if aps.profile_id == Some(PROFILE_HA) {
            if let Ok((zcl_hdr, _)) = ZclHeader::parse(aps_payload) {
                if zcl_hdr.frame_type == ZclFrameType::Global {
                    #[cfg(feature = "zcl-attr-parse")]
                    let run_raw_scan = raw_zcl_only;
                    #[cfg(not(feature = "zcl-attr-parse"))]
                    let run_raw_scan = {
                        let _ = raw_zcl_only;
                        true
                    };
                    if run_raw_scan {
                        if cluster_id == CLUSTER_ON_OFF && src_ep == 1 {
                            if zcl_hdr.cmd_id == ZCL_CMD_REPORT_ATTRIBUTES {
                                scan_zcl_report_on_off(aps_payload, |on| {
                                    self.shaper.confirm_light_state(src_addr, on, now_us);
                                });
                            } else if zcl_hdr.cmd_id == ZCL_CMD_READ_ATTRIBUTES_RESPONSE {
                                scan_zcl_read_attr_rsp_on_off(aps_payload, |is_on| {
                                    self.shaper.confirm_light_state(src_addr, is_on, now_us);
                                });
                            }
                        }
                    } else {
                        #[cfg(feature = "zcl-attr-parse")]
                        if zcl_hdr.cmd_id == ZCL_CMD_REPORT_ATTRIBUTES {
                            match parse_zcl_report_attributes(aps_payload) {
                                Ok((_, reports)) => {
                                    if zcl_hdr.manufacturer_code.is_none()
                                        && cluster_id == CLUSTER_ON_OFF
                                        && src_ep == 1
                                    {
                                        scan_zcl_report_on_off(aps_payload, |on| {
                                            self.shaper.confirm_light_state(src_addr, on, now_us);
                                        });
                                    }
                                    let meta = capture_meta.then(|| {
                                        self.build_rx_aps_meta(
                                            nwk_header,
                                            mac_src,
                                            aps,
                                            aps_payload.to_vec(),
                                        )
                                    });
                                    return Ok((
                                        HostEvent::AttributeReports {
                                            src_addr,
                                            src_ep,
                                            cluster_id,
                                            reports,
                                        },
                                        meta,
                                    ));
                                }
                                Err(
                                    ApsZclError::UnsupportedDataType(_)
                                    | ApsZclError::InvalidStatus(_),
                                ) => {
                                    if zcl_hdr.manufacturer_code.is_none()
                                        && cluster_id == CLUSTER_ON_OFF
                                        && src_ep == 1
                                    {
                                        scan_zcl_report_on_off(aps_payload, |on| {
                                            self.shaper.confirm_light_state(src_addr, on, now_us);
                                        });
                                    }
                                }
                                Err(e) => return Err(e.into()),
                            }
                        } else if zcl_hdr.cmd_id == ZCL_CMD_READ_ATTRIBUTES_RESPONSE {
                            match parse_zcl_read_attributes_response(aps_payload) {
                                Ok((_, records)) => {
                                    if zcl_hdr.manufacturer_code.is_none()
                                        && cluster_id == CLUSTER_ON_OFF
                                        && src_ep == 1
                                    {
                                        scan_zcl_read_attr_rsp_on_off(aps_payload, |is_on| {
                                            self.shaper
                                                .confirm_light_state(src_addr, is_on, now_us);
                                        });
                                    }
                                    let meta = capture_meta.then(|| {
                                        self.build_rx_aps_meta(
                                            nwk_header,
                                            mac_src,
                                            aps,
                                            aps_payload.to_vec(),
                                        )
                                    });
                                    return Ok((
                                        HostEvent::ReadAttributesResponse {
                                            src_addr,
                                            src_ep,
                                            cluster_id,
                                            records,
                                        },
                                        meta,
                                    ));
                                }
                                Err(
                                    ApsZclError::UnsupportedDataType(_)
                                    | ApsZclError::InvalidStatus(_),
                                ) => {
                                    if zcl_hdr.manufacturer_code.is_none()
                                        && cluster_id == CLUSTER_ON_OFF
                                        && src_ep == 1
                                    {
                                        scan_zcl_read_attr_rsp_on_off(aps_payload, |is_on| {
                                            self.shaper
                                                .confirm_light_state(src_addr, is_on, now_us);
                                        });
                                    }
                                }
                                Err(e) => return Err(e.into()),
                            }
                        }
                    }
                }
            }
        }

        let meta =
            capture_meta.then(|| self.build_rx_aps_meta(nwk_header, mac_src, aps, Vec::new()));
        let payload = if self.use_rx_zcl_scratch && aps_payload.len() <= self.rx_zcl_scratch.len() {
            self.rx_zcl_scratch[..aps_payload.len()].copy_from_slice(aps_payload);
            self.rx_zcl_scratch_len = aps_payload.len();
            Vec::new()
        } else {
            self.rx_zcl_scratch_len = 0;
            aps_payload.to_vec()
        };
        Ok((
            HostEvent::ZclFrame {
                src_addr,
                src_ep,
                cluster_id,
                payload,
            },
            meta,
        ))
    }

    pub(in crate::host) fn direct_pending_join_reply_target(
        &self,
        src_addr: u16,
        mac_src: Addr,
        auth_src_ieee: u64,
        now_us: u64,
    ) -> Option<crate::host::PendingJoinTimeout> {
        let is_direct_hop =
            mac_src == Addr::Short(src_addr) || mac_src == Addr::Extended(auth_src_ieee);
        if !is_direct_hop {
            return None;
        }
        self.pending_join_timeouts
            .get(&auth_src_ieee)
            .copied()
            .filter(|p| {
                p.parent_short == COORDINATOR_SHORT_ADDR
                    && p.device_short == src_addr
                    && now_us < p.deadline_us
            })
    }

    pub(in crate::host) fn maybe_enqueue_aps_ack(
        &mut self,
        src_addr: u16,
        aps: &ApsHeader,
        now_us: u64,
    ) {
        self.maybe_enqueue_aps_ack_with_direct_pjt(src_addr, aps, None, false, now_us);
    }

    pub(in crate::host) fn maybe_enqueue_aps_ack_critical(
        &mut self,
        src_addr: u16,
        aps: &ApsHeader,
        now_us: u64,
    ) {
        self.maybe_enqueue_aps_ack_with_direct_pjt(src_addr, aps, None, true, now_us);
    }

    pub(in crate::host) fn maybe_enqueue_aps_ack_with_relays(
        &mut self,
        src_addr: u16,
        aps: &ApsHeader,
        relay_override: &[u16],
        exempt_headroom: bool,
    ) {
        if !self.current_rx_mac_src_ok {
            return;
        }
        if aps.ack_request
            && aps.delivery_mode == ApsDeliveryMode::Unicast
            && src_addr != COORDINATOR_SHORT_ADDR
            && src_addr < 0xFFF8
        {
            if !exempt_headroom
                && self.immediate_tx.len() >= crate::host::MAX_IMMEDIATE_TX.saturating_sub(8)
            {
                return;
            }
            let mut ack_buf = [0u8; 9];
            let ack_len = build_aps_ack_into(aps, &mut ack_buf);
            if let Ok(frame) = self.build_encrypted_nwk_data_spinel_with_relays(
                src_addr,
                true,
                Some(relay_override),
                &ack_buf[..ack_len],
            ) {
                self.push_immediate_tx_slice(&frame);
            }
        }
    }

    fn maybe_enqueue_aps_ack_with_direct_pjt(
        &mut self,
        src_addr: u16,
        aps: &ApsHeader,
        direct_pjt: Option<(u64, crate::host::PendingJoinTimeout)>,
        exempt_headroom: bool,
        now_us: u64,
    ) {
        if !self.current_rx_mac_src_ok {
            return;
        }
        if aps.ack_request
            && aps.delivery_mode == ApsDeliveryMode::Unicast
            && src_addr != COORDINATOR_SHORT_ADDR
            && src_addr < 0xFFF8
        {
            let is_sleepy_direct_pjt =
                direct_pjt.is_some_and(|(_, p)| p.is_direct_end_device && !p.rx_on_when_idle);
            if !exempt_headroom
                && !is_sleepy_direct_pjt
                && !self.is_sleepy_reply_target(src_addr, now_us)
                && self.immediate_tx.len() >= crate::host::MAX_IMMEDIATE_TX.saturating_sub(8)
            {
                return;
            }
            let mut ack_buf = [0u8; 9];
            let ack_len = build_aps_ack_into(aps, &mut ack_buf);
            if let Some((ieee, pjt)) = direct_pjt {
                let mut spinel_buf = [0u8; 3 + MAX_PSDU_LEN];
                if let Ok(len) = self.build_encrypted_nwk_data_spinel_direct_into(
                    src_addr,
                    true,
                    &ack_buf[..ack_len],
                    &mut spinel_buf,
                ) {
                    if pjt.is_direct_end_device && !pjt.rx_on_when_idle {
                        let is_denied = !self.end_device_children.contains(&ieee);
                        let _ = self.enqueue_direct_pjt_indirect_spinel(
                            ieee,
                            spinel_buf[..len].to_vec(),
                            now_us,
                            is_denied,
                        );
                    } else {
                        self.enqueue_reply_spinel_slice(src_addr, &spinel_buf[..len], now_us);
                    }
                }
            } else {
                self.enqueue_aps_ack_raw(src_addr, &ack_buf[..ack_len], now_us);
            }
        }
    }

    fn enqueue_aps_frag_ack(
        &mut self,
        src_addr: u16,
        aps: &ApsHeader,
        block_number: u8,
        ack_bitfield: u8,
        now_us: u64,
    ) {
        if !self.current_rx_mac_src_ok {
            return;
        }
        if aps.delivery_mode == ApsDeliveryMode::Unicast
            && src_addr != COORDINATOR_SHORT_ADDR
            && src_addr < 0xFFF8
        {
            if !self.is_sleepy_reply_target(src_addr, now_us)
                && self.immediate_tx.len() >= crate::host::MAX_IMMEDIATE_TX.saturating_sub(8)
            {
                return;
            }
            let mut ack_buf = [0u8; 11];
            let ack_len = build_aps_frag_ack_into(aps, block_number, ack_bitfield, &mut ack_buf);
            self.enqueue_aps_ack_raw(src_addr, &ack_buf[..ack_len], now_us);
        }
    }

    fn enqueue_aps_ack_raw(&mut self, src_addr: u16, ack_bytes: &[u8], now_us: u64) {
        let mut spinel_buf = [0u8; 3 + MAX_PSDU_LEN];
        if let Ok(len) =
            self.build_encrypted_nwk_data_spinel_into(src_addr, true, ack_bytes, &mut spinel_buf)
        {
            self.enqueue_reply_spinel_slice(src_addr, &spinel_buf[..len], now_us);
        }
    }

    /// Handle an incoming fragmented APS Data frame (`05-3474-23` §2.2.8.4.5.4, p. 105,
    /// `apscWindowSize = 1`).
    #[cold]
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn handle_aps_fragmented_data_rx(
        &mut self,
        nwk_header: &NwkHeader,
        mac_src: Addr,
        auth_src_ieee: u64,
        aps: &ApsHeader,
        aps_originator_ieee: u64,
        frag_payload: &[u8],
        now_us: u64,
        incoming_cost: u8,
        lqi: u8,
        capture_meta: bool,
        raw_zcl_only: bool,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        if nwk_header.dst_addr >= 0xFFF8
            || aps.delivery_mode != ApsDeliveryMode::Unicast
            || !aps.ack_request
        {
            return Err(HostError::ApsZcl(ApsZclError::UnsupportedExtendedHeader));
        }
        let src_addr = nwk_header.src_addr;
        let eh = aps
            .ext_hdr
            .ok_or(HostError::ApsZcl(ApsZclError::UnsupportedExtendedHeader))?;
        let blk_field = eh
            .block_number
            .ok_or(HostError::ApsZcl(ApsZclError::TooShort))?;

        // Expire stale reassembly slots (zeroizing any buffered plaintext).
        for slot in self.aps_frag_slots.iter_mut() {
            if slot.in_use && now_us.saturating_sub(slot.last_rx_us) >= APS_FRAG_TTL_US {
                slot.clear();
            }
        }

        if (eh.fragmentation == 0x02 && blk_field == 0)
            || (eh.fragmentation == 0x01 && (blk_field == 0 || blk_field > APS_FRAG_MAX_BLOCKS))
        {
            return Err(HostError::ApsZcl(ApsZclError::UnsupportedExtendedHeader));
        }

        // Reject duplicates of already-completed fragmented transactions (§2.2.8.4.5.4 p. 105).
        if self
            .aps_dup_table
            .contains(src_addr, aps.aps_counter, now_us)
        {
            let ack_blk = if eh.fragmentation == 0x01 {
                0
            } else {
                blk_field
            };
            self.enqueue_aps_frag_ack(src_addr, aps, ack_blk, 0xFF, now_us);
            return Ok((
                HostEvent::DuplicateApsFrame {
                    src_addr,
                    aps_counter: aps.aps_counter,
                },
                None,
            ));
        }

        if eh.fragmentation == 0x01 {
            // First fragment: block_number carries total_blocks (1..=APS_FRAG_MAX_BLOCKS).
            let total_blocks = blk_field;
            if total_blocks == 0
                || total_blocks > APS_FRAG_MAX_BLOCKS
                || frag_payload.len() > APS_FRAG_MAX_PAYLOAD
            {
                return Err(HostError::ApsZcl(ApsZclError::UnsupportedExtendedHeader));
            }
            if total_blocks == 1 {
                // Fast path: single-block fragmented payload needs no reassembly slot or copy.
                self.enqueue_aps_frag_ack(src_addr, aps, 0, 0xFF, now_us);
                self.aps_dup_table
                    .check_and_insert(src_addr, aps.aps_counter, now_us);
                return self.dispatch_aps_data_payload(
                    nwk_header,
                    mac_src,
                    auth_src_ieee,
                    aps,
                    frag_payload,
                    false,
                    now_us,
                    incoming_cost,
                    lqi,
                    capture_meta,
                    raw_zcl_only,
                );
            }
            // Check for an existing in-use slot matching (src_addr, aps_counter, security, originator_ieee)
            // before allocating or overwriting.
            if let Some(existing_idx) = self.aps_frag_slots.iter().position(|s| {
                s.in_use
                    && s.src_addr == src_addr
                    && s.aps_counter == aps.aps_counter
                    && s.security == aps.security
                    && s.originator_ieee == aps_originator_ieee
                    && s.dst_endpoint == aps.dst_endpoint
                    && s.src_endpoint == aps.src_endpoint
                    && s.cluster_id == aps.cluster_id
                    && s.profile_id == aps.profile_id
            }) {
                if self.aps_frag_slots[existing_idx].next_expected_block == 1 {
                    self.enqueue_aps_frag_ack(src_addr, aps, 0, 0xFF, now_us);
                }
                return Ok((
                    HostEvent::DuplicateApsFrame {
                        src_addr,
                        aps_counter: aps.aps_counter,
                    },
                    None,
                ));
            }
            // Allocate first free slot, else evict oldest eligible slot (zeroizing previous
            // payload). Never let an unauthenticated (`!aps.security`) fragment evict an
            // APS-secured (`s.security == true`) reassembly slot.
            let slot_idx = match self.aps_frag_slots.iter().position(|s| !s.in_use) {
                Some(idx) => idx,
                None => {
                    let candidate = self
                        .aps_frag_slots
                        .iter()
                        .enumerate()
                        .filter(|(_, s)| aps.security || !s.security)
                        .min_by_key(|(_, s)| s.last_rx_us)
                        .map(|(i, _)| i);
                    match candidate {
                        Some(idx) => idx,
                        None => {
                            return Ok((
                                HostEvent::IgnoredMacFrame(ieee802154_core::frame::FrameType::Data),
                                None,
                            ))
                        }
                    }
                }
            };
            let slot = &mut self.aps_frag_slots[slot_idx];
            if slot.in_use {
                slot.clear();
            }
            slot.in_use = true;
            slot.src_addr = src_addr;
            slot.aps_counter = aps.aps_counter;
            slot.security = aps.security;
            slot.originator_ieee = aps_originator_ieee;
            slot.dst_endpoint = aps.dst_endpoint;
            slot.src_endpoint = aps.src_endpoint;
            slot.cluster_id = aps.cluster_id;
            slot.profile_id = aps.profile_id;
            slot.total_blocks = total_blocks;
            slot.next_expected_block = 1;
            slot.buf[..frag_payload.len()].copy_from_slice(frag_payload);
            slot.len = frag_payload.len();
            slot.last_rx_us = now_us;

            // Window size 1: ACK block 0 with ack_bitfield = 0xFF (§2.2.8.4.5.4 p. 105).
            self.enqueue_aps_frag_ack(src_addr, aps, 0, 0xFF, now_us);

            return Ok((
                HostEvent::ApsFragmentReceived {
                    src_addr,
                    aps_counter: aps.aps_counter,
                    block_number: 0,
                    total_blocks,
                },
                None,
            ));
        }

        // Subsequent fragment (`fragmentation == 0x02`): blk_field is 0-based block index (>= 1).
        let block_idx = blk_field;
        if block_idx == 0 {
            return Err(HostError::ApsZcl(ApsZclError::UnsupportedExtendedHeader));
        }
        let Some(slot_idx) = self.aps_frag_slots.iter().position(|s| {
            s.in_use
                && s.src_addr == src_addr
                && s.aps_counter == aps.aps_counter
                && s.security == aps.security
                && s.originator_ieee == aps_originator_ieee
                && s.dst_endpoint == aps.dst_endpoint
                && s.src_endpoint == aps.src_endpoint
                && s.cluster_id == aps.cluster_id
                && s.profile_id == aps.profile_id
        }) else {
            // No active reassembly slot -> drop without ACK (§2.2.8.4.5.4 p. 105).
            return Ok((
                HostEvent::IgnoredMacFrame(ieee802154_core::frame::FrameType::Data),
                None,
            ));
        };

        let total_blocks = self.aps_frag_slots[slot_idx].total_blocks;
        let expected = self.aps_frag_slots[slot_idx].next_expected_block;
        if block_idx < expected {
            // Duplicate retransmit of the most recently received block: re-ACK so sender advances.
            if block_idx + 1 == expected {
                self.enqueue_aps_frag_ack(src_addr, aps, block_idx, 0xFF, now_us);
            }
            return Ok((
                HostEvent::DuplicateApsFrame {
                    src_addr,
                    aps_counter: aps.aps_counter,
                },
                None,
            ));
        }
        if block_idx != expected || block_idx >= total_blocks {
            // Out-of-window for apscWindowSize=1 -> drop WITHOUT ACK (§2.2.8.4.5.4 p. 105).
            return Ok((
                HostEvent::IgnoredMacFrame(ieee802154_core::frame::FrameType::Data),
                None,
            ));
        }

        let cur_len = self.aps_frag_slots[slot_idx].len;
        if cur_len + frag_payload.len() > APS_FRAG_MAX_PAYLOAD {
            self.aps_frag_slots[slot_idx].clear();
            return Err(HostError::ApsZcl(ApsZclError::BufferTooSmall));
        }
        self.aps_frag_slots[slot_idx].buf[cur_len..cur_len + frag_payload.len()]
            .copy_from_slice(frag_payload);
        self.aps_frag_slots[slot_idx].len = cur_len + frag_payload.len();
        self.aps_frag_slots[slot_idx].next_expected_block = expected + 1;
        self.aps_frag_slots[slot_idx].last_rx_us = now_us;

        self.enqueue_aps_frag_ack(src_addr, aps, block_idx, 0xFF, now_us);

        if self.aps_frag_slots[slot_idx].next_expected_block == total_blocks {
            let mut reassembled = Zeroizing::new([0u8; APS_FRAG_MAX_PAYLOAD]);
            let total_len = self.aps_frag_slots[slot_idx].len;
            reassembled[..total_len]
                .copy_from_slice(&self.aps_frag_slots[slot_idx].buf[..total_len]);
            self.aps_frag_slots[slot_idx].clear();
            self.aps_dup_table
                .check_and_insert(src_addr, aps.aps_counter, now_us);
            return self.dispatch_aps_data_payload(
                nwk_header,
                mac_src,
                auth_src_ieee,
                aps,
                &reassembled[..total_len],
                false,
                now_us,
                incoming_cost,
                lqi,
                capture_meta,
                raw_zcl_only,
            );
        }

        Ok((
            HostEvent::ApsFragmentReceived {
                src_addr,
                aps_counter: aps.aps_counter,
                block_number: block_idx,
                total_blocks,
            },
            None,
        ))
    }

    #[inline(never)]
    pub(in crate::host) fn build_groupcast_on_off_spinel_into(
        &mut self,
        group_id: u16,
        on: bool,
        now_us: u64,
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        let tsn = self.shaper.alloc_zcl_tsn();
        let cmd = if on { OnOffCmd::On } else { OnOffCmd::Off };
        let aps_cnt = self.shaper.alloc_aps_counter();

        let mut aps_buf = [0u8; 16];
        let aps_hdr = ApsHeader::groupcast_ha(group_id, 1, CLUSTER_ON_OFF, aps_cnt);
        let aps_len = aps_hdr.try_encode_into(&mut aps_buf)?;
        let zcl_len =
            ZclHeader::cluster_cmd(tsn, cmd as u8).try_encode_into(&mut aps_buf[aps_len..])?;

        // Zigbee PRO APS Groupcast uses NWK broadcast to 0xFFFD (all RxOnWhenIdle devices)
        // and MAC broadcast 0xFFFF (no MAC ACK), with §3.6.6 passive-ACK retry protection.
        self.build_broadcast_parts_spinel_into(
            NWK_BROADCAST_RX_ON_IDLE,
            30,
            false,
            &aps_buf[..aps_len + zcl_len],
            now_us,
            true,
            out,
        )
    }

    #[inline(never)]
    pub(in crate::host) fn build_groupcast_zcl_spinel_into(
        &mut self,
        group_id: u16,
        src_ep: u8,
        cmd: &CoalescedZclCmd,
        now_us: u64,
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        let tsn = self.shaper.alloc_zcl_tsn();
        let aps_cnt = self.shaper.alloc_aps_counter();

        let mut aps_buf = [0u8; 24];
        let aps_hdr = ApsHeader::groupcast_ha(group_id, src_ep, cmd.cluster_id, aps_cnt);
        let aps_len = aps_hdr.try_encode_into(&mut aps_buf)?;
        // ZCL §2.5.12.2: Groupcast commands MUST set disable_default_response = true.
        let zcl_len =
            ZclHeader::cluster_cmd(tsn, cmd.cmd_id).try_encode_into(&mut aps_buf[aps_len..])?;
        let body = cmd.payload_slice();
        let total = aps_len + zcl_len + body.len();
        if total > aps_buf.len() {
            return Err(HostError::Frame(FrameError::BufferTooSmall));
        }
        aps_buf[aps_len + zcl_len..total].copy_from_slice(body);

        self.build_broadcast_parts_spinel_into(
            NWK_BROADCAST_RX_ON_IDLE,
            30,
            false,
            &aps_buf[..total],
            now_us,
            true,
            out,
        )
    }

    /// Maximum APS unicast payload length (in bytes) that fits within [`MAX_PSDU_LEN`] (127 B)
    /// for `dst_addr`, accounting for MAC+FCS (11 B), NWK header (8 B), current source-route
    /// relay subframe (`2 + 2 * relays.len()` if routed), NWK AuxSec (6 B or 14 B), NWK MIC-32
    /// (4 B), and APS unicast header (8 B).
    pub fn max_unicast_payload_len(&self, dst_addr: u16) -> usize {
        const MAC_AND_FCS_LEN: usize = 11;
        const NWK_BASE_LEN: usize = 8;
        const NWK_MIC_LEN: usize = 4;
        const APS_UNICAST_HDR_LEN: usize = 8;

        let sr_relays = if self.should_skip_source_route(dst_addr) {
            None
        } else {
            self.source_routes.get_relays(dst_addr)
        };
        let sr_len = sr_relays.map_or(0, |r| 2 + r.len() * 2);
        let mac_dst = sr_relays
            .and_then(|r| r.last().copied())
            .unwrap_or(dst_addr);
        let use_compact =
            self.config.compact_unicast_nonce && self.is_established_next_hop(mac_dst);
        let aux_len = if use_compact { 6 } else { 14 };
        let overhead =
            MAC_AND_FCS_LEN + NWK_BASE_LEN + sr_len + aux_len + NWK_MIC_LEN + APS_UNICAST_HDR_LEN;
        MAX_PSDU_LEN.saturating_sub(overhead)
    }

    #[inline(never)]
    pub(in crate::host) fn build_in_flight_unicast_spinel_into(
        &mut self,
        dst_addr: u16,
        aps_counter: u8,
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        let mut payload_buf = [0u8; MAX_PSDU_LEN];
        let (dst_ep, src_ep, cluster_id, profile_id, ack_request, radius, payload_len) = {
            let Some(tx) = self.shaper.get_in_flight(dst_addr, aps_counter) else {
                return Err(HostError::Frame(FrameError::TooShort));
            };
            let len = tx.payload.len();
            if len > MAX_PSDU_LEN {
                return Err(HostError::Frame(FrameError::BufferTooSmall));
            }
            payload_buf[..len].copy_from_slice(&tx.payload);
            (
                tx.dst_ep,
                tx.src_ep,
                tx.cluster_id,
                tx.profile_id,
                tx.ack_request,
                tx.radius,
                len,
            )
        };
        self.build_unicast_parts_spinel_into(
            dst_addr,
            dst_ep,
            src_ep,
            cluster_id,
            profile_id,
            aps_counter,
            ack_request,
            radius,
            &payload_buf[..payload_len],
            out,
        )
    }

    #[inline(never)]
    pub(in crate::host) fn build_unicast_tx_spinel_into(
        &mut self,
        tx: &crate::storm_shaper::UnicastTx,
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        self.build_unicast_parts_spinel_into(
            tx.dst_addr,
            tx.dst_ep,
            tx.src_ep,
            tx.cluster_id,
            tx.profile_id,
            tx.aps_counter,
            tx.ack_request,
            tx.radius,
            tx.payload.as_slice(),
            out,
        )
    }

    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn build_unicast_parts_spinel_into(
        &mut self,
        dst_addr: u16,
        dst_ep: u8,
        src_ep: u8,
        cluster_id: u16,
        profile_id: u16,
        aps_counter: u8,
        ack_request: bool,
        radius: u8,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        let mut aps_hdr =
            ApsHeader::unicast_ha(dst_ep, src_ep, cluster_id, aps_counter, ack_request);
        aps_hdr.profile_id = Some(profile_id);
        let mut aps_hdr_buf = [0u8; 9];
        let aps_len = aps_hdr.try_encode_into(&mut aps_hdr_buf)?;

        let nwk_seq = self.nwk_seq;
        self.nwk_seq = self.nwk_seq.wrapping_add(1);
        let nwk_fc = self.nwk_frame_counter;
        self.nwk_frame_counter = self
            .nwk_frame_counter
            .checked_add(1)
            .ok_or(NwkError::FrameCounterExhausted)?;

        let sr_relays = if self.should_skip_source_route(dst_addr) {
            None
        } else {
            self.source_routes.get_relays(dst_addr)
        };
        let mut nwk_fcf = NwkFrameControl::data_secured();
        if sr_relays.is_some() {
            nwk_fcf.source_route = true;
            nwk_fcf.discover_route = NwkDiscoverRoute::Suppress;
        }

        let mac_dst = if let Some(relays) = sr_relays {
            *relays.last().unwrap_or(&dst_addr)
        } else {
            dst_addr
        };

        let nwk_hdr = NwkHeader {
            frame_ctrl: nwk_fcf,
            dst_addr,
            src_addr: COORDINATOR_SHORT_ADDR,
            radius: if radius == 0 { 30 } else { radius },
            seq_num: nwk_seq,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        // EDGE-CASE: Only omit extended_nonce on unicast to an established next-hop
        // (has_nwk_fc && sent_ext_nonce); initial/unestablished peers always receive the full
        // 8-byte source_ieee.
        let use_compact =
            self.config.compact_unicast_nonce && self.is_established_next_hop(mac_dst);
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
            &aps_hdr_buf[..aps_len],
            payload,
            &self.nwk_cipher,
            &mut nwk_buf,
        )?;
        let total_len = self.wrap_mac_data_spinel_into(mac_dst, true, &nwk_buf[..nwk_len], out)?;
        if !use_compact {
            self.mark_sent_ext_nonce_short(mac_dst);
        }
        Ok(total_len)
    }
}
