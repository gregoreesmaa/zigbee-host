//! TI Z-Stack `MT_AF` Subsystem (`SWRA198` §3.2, `specs/INDEX.md` #4):
//! - `AF_DATA_REQUEST`, `AF_DATA_REQUEST_EXT`, `AF_DATA_REQUEST_SRC_RTG` outbound translation.
//! - `AF_INCOMING_MSG` & `AF_INCOMING_MSG_EXT` (Inter-PAN) AREQ emission.
//! - `AF_DATA_CONFIRM` AREQ emission.
//! - `AF_INTER_PAN_CTL` channel switching.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use ieee802154_core::frame::MAX_PSDU_LEN;
use ieee802154_core::spinel::SpinelProp;
use zigbee_host::{
    ApsDeliveryMode, ApsFrameType, ApsHeader, GpReplayTable, RxApsMeta, ZigbeeHost,
    CLUSTER_GREEN_POWER, CLUSTER_GROUPS, CLUSTER_ON_OFF, CLUSTER_TOUCHLINK, ENDPOINT_GREEN_POWER,
    PROFILE_GP, PROFILE_HA, PROFILE_ZLL,
};
use zigbee_znp::{
    af_cmd, AfIncomingMsgExtRef, AfIncomingMsgRef, AfSendRequestRef, InterPanCtlCmd, MtCmdType,
    MtFrameRef, MtSubsys, NvStore, ZnpStatus, MAX_PAYLOAD_LEN,
};

use crate::ncp::{
    flush_host_spinel_into, is_zcl_remove_all_groups, parse_coalesced_light_zcl,
    parse_zcl_add_group_id, parse_zcl_on_off_state, parse_zcl_remove_group_id,
    push_spinel_tx_with_channel_into, register_group_member_ep_in, remove_from_all_groups_ep_in,
    remove_from_group_ep_in, FrameQueue, ZigbeeNcp, COORD_SHORT_ADDR, MAC_BROADCAST_ADDR,
    NWK_BROADCAST_RX_ON_IDLE,
};
use crate::zstack_mt_swra198::mt_gp::{
    sniff_zcl_gp_commissioning_mode, sniff_zcl_gp_pairing, GpKeyEntry,
};

impl<N: NvStore> ZigbeeNcp<N> {
    /// Emit an `AF_INCOMING_MSG` (`SWRA198` §3.2.2.8) AREQ frame.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn emit_af_incoming(
        &mut self,
        src_addr: u16,
        src_ep: u8,
        cluster_id: u16,
        data: &[u8],
        link_quality: u8,
        now_us: u64,
        aps_meta: Option<&RxApsMeta>,
    ) {
        let (
            dst_endpoint,
            group_id,
            was_broadcast,
            trans_seq_num,
            security_use,
            mac_src_addr,
            msg_result_radius,
        ) = match aps_meta {
            Some(m) => (
                m.dst_endpoint,
                m.group_id,
                u8::from(m.was_broadcast),
                m.aps_counter,
                u8::from(m.security_use),
                m.mac_src_addr,
                m.radius,
            ),
            None => (
                1,
                0x0000,
                0,
                data.get(1).copied().unwrap_or(0),
                1,
                src_addr,
                30,
            ),
        };
        let msg = AfIncomingMsgRef {
            group_id,
            cluster_id,
            src_addr,
            src_endpoint: src_ep,
            dst_endpoint,
            was_broadcast,
            link_quality,
            security_use,
            timestamp: (now_us / 1_000) as u32,
            trans_seq_num,
            data,
            mac_src_addr: Some(mac_src_addr),
            msg_result_radius: Some(msg_result_radius),
        };
        self.push_znp_frame_with(
            MtCmdType::Areq,
            MtSubsys::Af,
            af_cmd::INCOMING_MSG,
            MAX_PAYLOAD_LEN,
            |buf| msg.encode_payload_into(buf).ok(),
        );
    }

    /// Emit an `AF_INCOMING_MSG_EXT` (`SWRA198` §3.2.2.9) AREQ frame for an incoming
    /// Inter-PAN / Touchlink frame (`13-0402-13` §8.7–8.8).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn emit_af_interpan_incoming(
        &mut self,
        src_pan_id: u16,
        src_ieee: Option<u64>,
        src_short: Option<u16>,
        cluster_id: u16,
        group_id: Option<u16>,
        was_broadcast: bool,
        payload: &[u8],
        link_quality: u8,
        now_us: u64,
    ) {
        let (src_addr_mode, src_addr) = if let Some(ieee) = src_ieee {
            (0x03, ieee.to_le_bytes())
        } else if let Some(short) = src_short {
            let mut buf = [0u8; 8];
            buf[..2].copy_from_slice(&short.to_le_bytes());
            (0x02, buf)
        } else {
            (0x00, [0u8; 8])
        };
        let tsn = payload.get(1).copied().unwrap_or(0);
        let msg = AfIncomingMsgExtRef {
            group_id: group_id.unwrap_or(0),
            cluster_id,
            src_addr_mode,
            src_addr,
            src_endpoint: 0xFE,
            src_pan_id,
            dst_endpoint: self.server.interpan_endpoint().unwrap_or(12),
            was_broadcast: u8::from(was_broadcast),
            link_quality,
            security_use: 0,
            timestamp: (now_us / 1_000) as u32,
            trans_seq_num: tsn,
            data: payload,
        };
        self.push_znp_frame_with(
            MtCmdType::Areq,
            MtSubsys::Af,
            af_cmd::INCOMING_MSG_EXT,
            MAX_PAYLOAD_LEN,
            |buf| msg.encode_payload_into(buf).ok(),
        );
    }

    /// Emit an `AF_DATA_CONFIRM` (`SWRA198` §3.2.2.1) AREQ frame.
    pub(crate) fn push_af_data_confirm(&mut self, status: u8, endpoint: u8, trans_id: u8) {
        let payload = [status, endpoint, trans_id];
        self.push_znp_frame_ref(MtFrameRef::areq(
            MtSubsys::Af,
            af_cmd::DATA_CONFIRM,
            &payload,
        ));
    }

    /// Execute a deferred `AF_INTER_PAN_CTL` (`SWRA198` §3.2.1.6) channel control command.
    pub(crate) fn handle_interpan_ctl(&mut self, cmd: u8, channel: Option<u8>) {
        match InterPanCtlCmd::from_u8(cmd) {
            Some(InterPanCtlCmd::Set) => {
                if self.host.is_some() {
                    if let Some(ch) = channel {
                        self.push_spinel_set(SpinelProp::PhyChan, &[ch]);
                    }
                }
            }
            Some(InterPanCtlCmd::Clr) => {
                if let Some(ch) = self.host.as_ref().map(|h| h.config().channel) {
                    self.push_spinel_set(SpinelProp::PhyChan, &[ch]);
                }
            }
            Some(InterPanCtlCmd::Reg | InterPanCtlCmd::Chk) | None => {}
        }
    }
}

/// Translate `AF_DATA_REQUEST`, `AF_DATA_REQUEST_EXT`, and `AF_DATA_REQUEST_SRC_RTG`
/// (`SWRA198` §3.2.1.2–3.2.1.4) into [`ZigbeeHost`] unicast, groupcast, broadcast, or
/// Inter-PAN TX frames.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_send_af_data(
    host: Option<&mut ZigbeeHost>,
    group_members: &mut BTreeMap<u16, Vec<u16>>,
    non_ep1_group_members: &mut BTreeMap<u16, Vec<(u16, u8)>>,
    non_ep1_overflowed: &mut bool,
    gp_keys: &mut Vec<GpKeyEntry>,
    gp_replay: &mut Option<Box<GpReplayTable>>,
    gp_commissioning_until_us: &mut Option<u64>,
    gp_commissioning_exit_on_pairing: &mut bool,
    spinel_tx: &mut FrameQueue,
    use_ot_stream_raw_meta: bool,
    interpan_channel: Option<u8>,
    fc_persist_blocked: bool,
    last_tick_us: u64,
    registered_profile_id: Option<u16>,
    req: AfSendRequestRef<'_>,
    now_us: u64,
) -> (u8, bool, Option<(u16, u8)>) {
    const AF_OPT_ACK_REQUEST: u8 = 0x10;
    let interpan_active = interpan_channel.is_some();
    let Some(host) = host else {
        return (ZnpStatus::Failure.as_u8(), false, None);
    };

    // Inter-PAN / Touchlink TX (13-0402 §10.2.1): matches TI Z-Stack's
    // `StubAPS_InterPan(panId, endPoint)` rule so normal intra-PAN ZLL traffic
    // from an endpoint registered via `AF_INTER_PAN_CTL(Reg)` is never hijacked.
    let is_interpan =
        req.dst_endpoint == 0xFE || (req.dst_pan_id != 0 && req.dst_pan_id != host.config().pan_id);
    if is_interpan {
        let dst_pan_id = if req.dst_pan_id == 0 {
            MAC_BROADCAST_ADDR
        } else {
            req.dst_pan_id
        };
        let profile_id = if req.cluster_id == CLUSTER_TOUCHLINK {
            PROFILE_ZLL
        } else {
            registered_profile_id.unwrap_or(PROFILE_HA)
        };
        let mut spinel_buf = [0u8; MAX_PSDU_LEN + 3];
        let status = match host.build_interpan_spinel_into(
            dst_pan_id,
            req.dst_addr_mode,
            req.dst_addr,
            req.cluster_id,
            profile_id,
            req.data,
            &mut spinel_buf,
        ) {
            Ok(len) => {
                push_spinel_tx_with_channel_into(
                    spinel_tx,
                    use_ot_stream_raw_meta,
                    interpan_channel.unwrap_or(0),
                    &spinel_buf[..len],
                );
                ZnpStatus::Success.as_u8()
            }
            Err(_) => ZnpStatus::BufferFull.as_u8(),
        };
        return (status, false, None);
    }

    if fc_persist_blocked {
        return (ZnpStatus::Failure.as_u8(), false, None);
    }

    // Green Power (14-0563 §A.1.1): EP 242 / cluster 0x0021 frames MUST be sent
    // with `profile_id = PROFILE_GP (0xA1E0)` and `src_endpoint = 242` even when
    // the host (e.g. zigbee-herdsman) submits `AF_DATA_REQUEST` from EP 1
    // (registered as `PROFILE_HA = 0x0104`). The caller still emits
    // `AF_DATA_CONFIRM` with `req.src_endpoint` so Z2M matches its pending TX.
    let is_green_power = req.dst_endpoint == ENDPOINT_GREEN_POWER
        || req.src_endpoint == ENDPOINT_GREEN_POWER
        || req.cluster_id == CLUSTER_GREEN_POWER;
    let (profile_id, effective_src_ep) = if is_green_power {
        (PROFILE_GP, ENDPOINT_GREEN_POWER)
    } else {
        (
            registered_profile_id.unwrap_or(PROFILE_HA),
            req.src_endpoint,
        )
    };

    let dst_short = if req.dst_addr_mode == 0x03 {
        let dst_ieee = u64::from_le_bytes(req.dst_addr);
        match host.ieee_to_short(dst_ieee) {
            Some(short) => short,
            None => return (ZnpStatus::Failure.as_u8(), false, None),
        }
    } else {
        req.dst_short_addr()
    };

    let mut async_confirm: Option<(u16, u8)> = None;
    let tx_ok = match req.dst_addr_mode {
        // Groupcast
        0x01 => {
            let aps_counter = host.alloc_aps_counter();
            let mut aps =
                ApsHeader::groupcast_ha(dst_short, effective_src_ep, req.cluster_id, aps_counter);
            aps.profile_id = Some(profile_id);
            let mut aps_buf = [0u8; MAX_PSDU_LEN];
            let hdr_len = aps.encode_into(&mut aps_buf);
            let total = hdr_len + req.data.len();
            if total > MAX_PSDU_LEN - 37 {
                return (ZnpStatus::InvalidParam.as_u8(), false, None);
            }
            aps_buf[hdr_len..total].copy_from_slice(req.data);
            let ok = host.enqueue_aps_broadcast(
                NWK_BROADCAST_RX_ON_IDLE,
                req.radius,
                aps_buf[..total].to_vec(),
            );
            if !interpan_active {
                flush_host_spinel_into(Some(host), spinel_tx, use_ot_stream_raw_meta, now_us);
            }
            ok
        }
        // Broadcast
        0x0F => {
            let nwk_dst = if dst_short >= 0xFFF8 {
                dst_short
            } else {
                NWK_BROADCAST_RX_ON_IDLE
            };
            let aps_counter = host.alloc_aps_counter();
            let aps = ApsHeader {
                frame_type: ApsFrameType::Data,
                delivery_mode: ApsDeliveryMode::Broadcast,
                ack_format: false,
                security: false,
                ack_request: false,
                extended_header: false,
                dst_endpoint: Some(req.dst_endpoint),
                group_id: None,
                cluster_id: Some(req.cluster_id),
                profile_id: Some(profile_id),
                src_endpoint: Some(effective_src_ep),
                aps_counter,
                ext_hdr: None,
            };
            let mut aps_buf = [0u8; MAX_PSDU_LEN];
            let hdr_len = aps.encode_into(&mut aps_buf);
            let total = hdr_len + req.data.len();
            if total > MAX_PSDU_LEN - 37 {
                return (ZnpStatus::InvalidParam.as_u8(), false, None);
            }
            aps_buf[hdr_len..total].copy_from_slice(req.data);
            let ok = host.enqueue_aps_broadcast(nwk_dst, req.radius, aps_buf[..total].to_vec());
            if !interpan_active {
                flush_host_spinel_into(Some(host), spinel_tx, use_ot_stream_raw_meta, now_us);
            }
            ok
        }
        // Short unicast (or broadcast if dst_short >= 0xFFF8) or IEEE unicast (0x03)
        0x02 | 0x03 => {
            if dst_short >= 0xFFF8 && req.dst_addr_mode == 0x02 {
                let aps_counter = host.alloc_aps_counter();
                let aps = ApsHeader {
                    frame_type: ApsFrameType::Data,
                    delivery_mode: ApsDeliveryMode::Broadcast,
                    ack_format: false,
                    security: false,
                    ack_request: false,
                    extended_header: false,
                    dst_endpoint: Some(req.dst_endpoint),
                    group_id: None,
                    cluster_id: Some(req.cluster_id),
                    profile_id: Some(profile_id),
                    src_endpoint: Some(effective_src_ep),
                    aps_counter,
                    ext_hdr: None,
                };
                let mut aps_buf = [0u8; MAX_PSDU_LEN];
                let hdr_len = aps.encode_into(&mut aps_buf);
                let total = hdr_len + req.data.len();
                if total > MAX_PSDU_LEN - 37 {
                    return (ZnpStatus::InvalidParam.as_u8(), false, None);
                }
                aps_buf[hdr_len..total].copy_from_slice(req.data);
                let ok =
                    host.enqueue_aps_broadcast(dst_short, req.radius, aps_buf[..total].to_vec());
                if !interpan_active {
                    flush_host_spinel_into(Some(host), spinel_tx, use_ot_stream_raw_meta, now_us);
                }
                ok
            } else {
                // Seed any caller-provided source route (AF_DATA_REQUEST_SRC_RTG) into
                // ZigbeeHost's source route cache and fall through into StormShaper so
                // multi-hop devices get full coalescing and 20 ms MultiPAN pacing.
                if !req.relay_list.is_empty() {
                    host.seed_source_route(dst_short, req.relay_list, last_tick_us);
                }

                if req.data.len() > host.max_unicast_payload_len(dst_short) {
                    return (ZnpStatus::InvalidParam.as_u8(), false, None);
                }

                let ack_req = (req.options & AF_OPT_ACK_REQUEST) != 0;
                let ok = if !ack_req
                    && profile_id == PROFILE_HA
                    && effective_src_ep == 1
                    && req.dst_endpoint == 1
                    && host.is_in_registered_group(dst_short)
                {
                    if req.cluster_id == CLUSTER_ON_OFF {
                        if let Some(on) = parse_zcl_on_off_state(req.data) {
                            // `false` from `command_light_on_off` means state-deduped (not full).
                            let _ = host.command_light_on_off(dst_short, on, now_us);
                            true
                        } else if let Some(aps_cnt) = host.enqueue_unicast_with_options(
                            dst_short,
                            req.dst_endpoint,
                            effective_src_ep,
                            req.cluster_id,
                            profile_id,
                            ack_req,
                            req.radius,
                            req.data.to_vec(),
                        ) {
                            if ack_req {
                                async_confirm = Some((dst_short, aps_cnt));
                            }
                            true
                        } else {
                            false
                        }
                    } else if let Some(cmd) = parse_coalesced_light_zcl(req.cluster_id, req.data) {
                        host.command_light_zcl(dst_short, effective_src_ep, cmd, now_us)
                    } else if let Some(aps_cnt) = host.enqueue_unicast_with_options(
                        dst_short,
                        req.dst_endpoint,
                        effective_src_ep,
                        req.cluster_id,
                        profile_id,
                        ack_req,
                        req.radius,
                        req.data.to_vec(),
                    ) {
                        if ack_req {
                            async_confirm = Some((dst_short, aps_cnt));
                        }
                        true
                    } else {
                        false
                    }
                } else if let Some(aps_cnt) = host.enqueue_unicast_with_options(
                    dst_short,
                    req.dst_endpoint,
                    effective_src_ep,
                    req.cluster_id,
                    profile_id,
                    ack_req,
                    req.radius,
                    req.data.to_vec(),
                ) {
                    if ack_req {
                        async_confirm = Some((dst_short, aps_cnt));
                    }
                    true
                } else {
                    false
                };
                // Y4-1: Sniff ZCL Groups commands across ALL dst_endpoint values ONLY AFTER
                // enqueue succeeds. Any non-EP1 member taints the group in StormShaper so
                // EP-1-only coalescing never actuates an EP-11 Hue bulb or EP-2 relay.
                if ok && req.cluster_id == CLUSTER_GROUPS {
                    if let Some(group_id) = parse_zcl_add_group_id(req.data) {
                        register_group_member_ep_in(
                            group_members,
                            non_ep1_group_members,
                            non_ep1_overflowed,
                            Some(host),
                            group_id,
                            dst_short,
                            req.dst_endpoint,
                        );
                    } else if let Some(group_id) = parse_zcl_remove_group_id(req.data) {
                        remove_from_group_ep_in(
                            group_members,
                            non_ep1_group_members,
                            Some(host),
                            group_id,
                            dst_short,
                            req.dst_endpoint,
                        );
                    } else if is_zcl_remove_all_groups(req.data) {
                        remove_from_all_groups_ep_in(
                            group_members,
                            non_ep1_group_members,
                            Some(host),
                            dst_short,
                            req.dst_endpoint,
                        );
                    }
                }
                // Y4-2: When `async_confirm` is Some, defer `flush_host_spinel_into` until
                // `ncp.rs` registers `async_af_confirm` into `pending_af_confirms`.
                if !interpan_active && async_confirm.is_none() {
                    flush_host_spinel_into(Some(host), spinel_tx, use_ot_stream_raw_meta, now_us);
                }
                ok
            }
        }
        _ => return (ZnpStatus::UnsupportedMode.as_u8(), false, None),
    };

    let gp_keys_mutated = if tx_ok
        && req.cluster_id == CLUSTER_GREEN_POWER
        && (matches!(req.dst_addr_mode, 0x01 | 0x0F)
            || dst_short == COORD_SHORT_ADDR
            || dst_short >= 0xFFF8)
    {
        sniff_zcl_gp_commissioning_mode(
            gp_commissioning_until_us,
            gp_commissioning_exit_on_pairing,
            req.data,
            now_us,
        );
        sniff_zcl_gp_pairing(
            gp_keys,
            gp_replay,
            gp_commissioning_until_us,
            gp_commissioning_exit_on_pairing,
            Some(&host.config().network_key),
            req.data,
        )
    } else {
        false
    };

    let status = if tx_ok {
        ZnpStatus::Success.as_u8()
    } else {
        ZnpStatus::BufferFull.as_u8()
    };
    (status, gp_keys_mutated, async_confirm)
}
