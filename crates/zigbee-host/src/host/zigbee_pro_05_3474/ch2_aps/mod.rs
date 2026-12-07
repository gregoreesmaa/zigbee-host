//! Zigbee PRO Application Support Sub-layer (APS) (`05-3474-23` §2.2, `specs/INDEX.md` #1):
//! - APS Data / Command / ACK RX dispatch, `ApsDupTable` duplicate filtering, and APS ACK generation.
//! - Outbound APS unicast and groupcast Spinel frame builders.
//! - Submodule: `zdp_zdo` (`05-3474-23` §2.4–2.5).

mod zdp_zdo;

use alloc::vec::Vec;

use ieee802154_core::frame::{Addr, FrameError, MAX_PSDU_LEN};

use crate::aps_zcl::{
    build_aps_ack_into, parse_zcl_read_attributes_response, parse_zcl_report_attributes,
    scan_zcl_read_attr_rsp_on_off, scan_zcl_report_on_off, ApsDeliveryMode, ApsFrameType,
    ApsHeader, ApsZclError, OnOffCmd, ZclFrameType, ZclHeader, CLUSTER_ON_OFF, PROFILE_HA,
    PROFILE_ZDO, ZCL_CMD_READ_ATTRIBUTES_RESPONSE, ZCL_CMD_REPORT_ATTRIBUTES,
};
use crate::host::bdb_13_0402::sec10_tclk::DIAG_APS_CMD_ERR;
use crate::host::{
    HostError, HostEvent, RxApsMeta, ZigbeeHost, COORDINATOR_SHORT_ADDR, DEV_FLAG_HAS_APS_FC,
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
        nwk_payload: &[u8],
        now_us: u64,
        incoming_cost: u8,
        lqi: u8,
        capture_meta: bool,
        raw_zcl_only: bool,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        let src_addr = nwk_header.src_addr;
        let (aps, aps_len) = ApsHeader::parse(nwk_payload)?;

        if aps.frame_type == ApsFrameType::Ack {
            let matched = self.shaper.on_aps_ack_at(src_addr, aps.aps_counter, now_us);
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
        let aps_originator_ieee = nwk_header
            .src_ieee
            .or_else(|| self.short_to_ieee.get(&src_addr).copied())
            .or(aps_aux_source_ieee)
            .or(aux.source_ieee)
            .unwrap_or(auth_src_ieee);

        if aps.frame_type == ApsFrameType::Command {
            return self.handle_aps_command_rx(
                nwk_header,
                &aps,
                aps_len,
                nwk_payload,
                aps_originator_ieee,
                now_us,
            );
        }

        if aps.security {
            return self.handle_aps_encrypted_data_rx(
                nwk_header,
                mac_src,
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
        // O(1) APS duplicate rejection BEFORE dispatching ZCL/ZDO.
        // Per Zigbee PRO `05-3474-23` §2.2.8.4.2 (PDF pp. 101-102), ALL incoming APS frames
        // (including unicast with `ack_request == false`) are subject to duplicate rejection.
        // When a duplicate APS Data frame requests an APS ACK (`ack_request == true`), we MUST
        // still send the APS ACK so the sender stops retrying, while suppressing duplicate
        // ZCL/ZDO application dispatch. When `ack_request == false`, `maybe_enqueue_aps_ack`
        // emits no ACK per §2.2.8.4.3.1 (PDF p. 102).
        if self
            .aps_dup_table
            .check_and_insert(src_addr, aps.aps_counter, now_us)
        {
            self.maybe_enqueue_aps_ack(src_addr, &aps, now_us);
            return Ok((
                HostEvent::DuplicateApsFrame {
                    src_addr,
                    aps_counter: aps.aps_counter,
                },
                None,
            ));
        }
        self.maybe_enqueue_aps_ack(src_addr, &aps, now_us);

        self.dispatch_aps_data_payload(
            nwk_header,
            mac_src,
            &aps,
            &nwk_payload[aps_len..],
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
        let mut aps_dec_buf = [0u8; MAX_PSDU_LEN];
        let (aps_fc, dec_len) = self.decrypt_aps_with_device_key(
            nwk_payload,
            aps_len,
            aps_originator_ieee,
            &mut aps_dec_buf,
        )?;
        let Some(rec) = self.ensure_device_entry_mut(aps_originator_ieee) else {
            return Err(HostError::ApsZcl(ApsZclError::ReplayDetected));
        };
        if rec.has_aps_fc() && aps_fc <= rec.incoming_aps_fc {
            if aps_fc == rec.incoming_aps_fc
                && aps.ack_request
                && self
                    .aps_dup_table
                    .contains(src_addr, aps.aps_counter, now_us)
            {
                self.maybe_enqueue_aps_ack(src_addr, aps, now_us);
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
        rec.incoming_aps_fc = aps_fc;
        rec.flags |= DEV_FLAG_HAS_APS_FC;
        self.rx_fc_dirty = true;
        if self
            .aps_dup_table
            .check_and_insert(src_addr, aps.aps_counter, now_us)
        {
            self.maybe_enqueue_aps_ack(src_addr, aps, now_us);
            return Ok((
                HostEvent::DuplicateApsFrame {
                    src_addr,
                    aps_counter: aps.aps_counter,
                },
                None,
            ));
        }
        self.maybe_enqueue_aps_ack(src_addr, aps, now_us);
        self.dispatch_aps_data_payload(
            nwk_header,
            mac_src,
            aps,
            &aps_dec_buf[..dec_len],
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
        aps: &ApsHeader,
        aps_payload: &[u8],
        now_us: u64,
        incoming_cost: u8,
        lqi: u8,
        capture_meta: bool,
        raw_zcl_only: bool,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        let src_addr = nwk_header.src_addr;

        if aps.profile_id == Some(PROFILE_ZDO) {
            if let Some(res) = self.dispatch_zdo_data_payload(
                nwk_header,
                mac_src,
                aps,
                aps_payload,
                now_us,
                incoming_cost,
                lqi,
            )? {
                return Ok(res);
            }
        }

        let src_ep = aps.src_endpoint.unwrap_or(0);
        let cluster_id = aps.cluster_id.unwrap_or(0);

        if aps.profile_id == Some(PROFILE_HA) {
            if let Ok((zcl_hdr, _)) = ZclHeader::parse(aps_payload) {
                if zcl_hdr.frame_type == ZclFrameType::Global {
                    if raw_zcl_only {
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
                    } else if zcl_hdr.cmd_id == ZCL_CMD_REPORT_ATTRIBUTES {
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
                            Err(ApsZclError::UnsupportedDataType(_)) => {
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
                                        self.shaper.confirm_light_state(src_addr, is_on, now_us);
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
                            Err(ApsZclError::UnsupportedDataType(_)) => {
                                if zcl_hdr.manufacturer_code.is_none()
                                    && cluster_id == CLUSTER_ON_OFF
                                    && src_ep == 1
                                {
                                    scan_zcl_read_attr_rsp_on_off(aps_payload, |is_on| {
                                        self.shaper.confirm_light_state(src_addr, is_on, now_us);
                                    });
                                }
                            }
                            Err(e) => return Err(e.into()),
                        }
                    }
                }
            }
        }

        let meta =
            capture_meta.then(|| self.build_rx_aps_meta(nwk_header, mac_src, aps, Vec::new()));
        Ok((
            HostEvent::ZclFrame {
                src_addr,
                src_ep,
                cluster_id,
                payload: aps_payload.to_vec(),
            },
            meta,
        ))
    }

    pub(in crate::host) fn maybe_enqueue_aps_ack(
        &mut self,
        src_addr: u16,
        aps: &ApsHeader,
        now_us: u64,
    ) {
        if aps.ack_request
            && aps.delivery_mode == ApsDeliveryMode::Unicast
            && src_addr != COORDINATOR_SHORT_ADDR
            && src_addr < 0xFFF8
        {
            let mut ack_buf = [0u8; 8];
            let ack_len = build_aps_ack_into(aps, &mut ack_buf);
            if let Ok(ack_spinel) =
                self.build_encrypted_nwk_data_spinel(src_addr, true, &ack_buf[..ack_len])
            {
                self.enqueue_reply_spinel(src_addr, ack_spinel, now_us);
            }
        }
    }

    #[inline(never)]
    pub(in crate::host) fn build_groupcast_on_off_spinel_into(
        &mut self,
        group_id: u16,
        on: bool,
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
        // and MAC broadcast 0xFFFF (no MAC ACK).
        self.build_encrypted_nwk_data_spinel_into(
            NWK_BROADCAST_RX_ON_IDLE,
            false,
            &aps_buf[..aps_len + zcl_len],
            out,
        )
    }

    #[inline(never)]
    pub(in crate::host) fn build_groupcast_zcl_spinel_into(
        &mut self,
        group_id: u16,
        src_ep: u8,
        cmd: &CoalescedZclCmd,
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

        self.build_encrypted_nwk_data_spinel_into(
            NWK_BROADCAST_RX_ON_IDLE,
            false,
            &aps_buf[..total],
            out,
        )
    }

    #[inline(never)]
    pub(in crate::host) fn build_in_flight_unicast_spinel_into(
        &mut self,
        dst_addr: u16,
        aps_counter: u8,
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        let Some(tx) = self.shaper.get_in_flight(dst_addr, aps_counter).cloned() else {
            return Err(HostError::Frame(FrameError::TooShort));
        };
        self.build_unicast_tx_spinel_into(&tx, out)
    }

    #[inline(never)]
    pub(in crate::host) fn build_unicast_tx_spinel_into(
        &mut self,
        tx: &crate::storm_shaper::UnicastTx,
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        let dst_addr = tx.dst_addr;
        let mut aps_hdr = ApsHeader::unicast_ha(
            tx.dst_ep,
            tx.src_ep,
            tx.cluster_id,
            tx.aps_counter,
            tx.ack_request,
        );
        aps_hdr.profile_id = Some(tx.profile_id);
        let mut aps_hdr_buf = [0u8; 9];
        let aps_len = aps_hdr.try_encode_into(&mut aps_hdr_buf)?;
        let payload = tx.payload.as_slice();

        let nwk_seq = self.nwk_seq;
        self.nwk_seq = self.nwk_seq.wrapping_add(1);
        let nwk_fc = self.nwk_frame_counter;
        self.nwk_frame_counter = self
            .nwk_frame_counter
            .checked_add(1)
            .ok_or(NwkError::FrameCounterExhausted)?;

        let sr_relays = self.source_routes.get_relays(dst_addr);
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
            radius: if tx.radius == 0 { 30 } else { tx.radius },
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
