//! Zigbee Device Profile (ZDP) & Zigbee Device Objects (ZDO) (`05-3474-23` §2.4–2.5,
//! `specs/INDEX.md` #1):
//! - `Device_annce` RX processing and coordinator ZDO server responses (`Node_Desc`, `Active_EP`,
//!   `Match_Desc`, `NWK_addr`, `IEEE_addr`, `Power_Desc`, `Simple_Desc`, `Mgmt_Lqi`, `Mgmt_Rtg`).

use ieee802154_core::frame::{Addr, FrameType};

use crate::aps_zcl::{
    parse_active_ep_req, parse_match_desc_req_header, parse_mgmt_lqi_req, parse_mgmt_rtg_req,
    parse_node_desc_req, parse_parent_annce_header, parse_power_desc_req, parse_simple_desc_req,
    ActiveEpRsp, AddrRsp, ApsDeliveryMode, ApsHeader, ApsZclError, DeviceAnnce, IeeeAddrReq,
    MgmtLqiNeighborEntry, MgmtLqiRsp, MgmtRtgEntry, MgmtRtgRsp, NodeDescRsp, NwkAddrReq,
    ParentAnnceRsp, PowerDescRsp, SimpleDescRsp, SimpleDescriptor, MGMT_LQI_MAX_ENTRIES_PER_RSP,
    MGMT_RTG_MAX_ENTRIES_PER_RSP, PROFILE_HA, ZDO_ACTIVE_EP_REQ, ZDO_ACTIVE_EP_RSP,
    ZDO_DEVICE_ANNCE, ZDO_IEEE_ADDR_REQ, ZDO_IEEE_ADDR_RSP, ZDO_MATCH_DESC_REQ, ZDO_MATCH_DESC_RSP,
    ZDO_MGMT_LQI_REQ, ZDO_MGMT_LQI_RSP, ZDO_MGMT_RTG_REQ, ZDO_MGMT_RTG_RSP, ZDO_NODE_DESC_REQ,
    ZDO_NODE_DESC_RSP, ZDO_NWK_ADDR_REQ, ZDO_NWK_ADDR_RSP, ZDO_PARENT_ANNCE, ZDO_PARENT_ANNCE_RSP,
    ZDO_POWER_DESC_REQ, ZDO_POWER_DESC_RSP, ZDO_SIMPLE_DESC_REQ, ZDO_SIMPLE_DESC_RSP,
    ZDO_STATUS_DEVICE_NOT_FOUND, ZDO_STATUS_INVALID_EP, ZDO_STATUS_INV_REQUESTTYPE,
    ZDO_STATUS_NOT_ACTIVE, ZDO_STATUS_NOT_SUPPORTED, ZDO_STATUS_NO_DESCRIPTOR, ZDO_STATUS_SUCCESS,
};
use crate::host::bdb_13_0402::sec10_tclk::DIAG_NODE_DESC_REQ0;
use crate::host::{
    HostError, HostEvent, RxApsMeta, ZigbeeHost, COORDINATOR_SHORT_ADDR, MAX_LOCAL_ENDPOINTS,
};
use crate::nwk::{
    DeviceType, NeighborEntry, NwkHeader, NWK_BROADCAST_ALL, NWK_BROADCAST_ROUTERS,
    NWK_BROADCAST_RX_ON_IDLE,
};

impl ZigbeeHost {
    #[inline]
    pub(in crate::host) fn build_zdo_reply_spinel(
        &mut self,
        src_addr: u16,
        rsp_cluster: u16,
        now_us: u64,
        encode_body: impl FnOnce(&Self, &mut [u8]) -> Result<usize, ApsZclError>,
    ) -> bool {
        let mut encode_once = Some(encode_body);
        self.build_zdo_reply_spinel_inner(src_addr, rsp_cluster, None, now_us, &mut |host, buf| {
            let f = encode_once.take().ok_or(ApsZclError::TooShort)?;
            f(host, buf)
        })
    }

    #[inline]
    fn build_zdo_reply_spinel_with_direct_pjt(
        &mut self,
        src_addr: u16,
        rsp_cluster: u16,
        direct_pjt: Option<(u64, crate::host::PendingJoinTimeout)>,
        now_us: u64,
        encode_body: impl FnOnce(&Self, &mut [u8]) -> Result<usize, ApsZclError>,
    ) -> bool {
        let mut encode_once = Some(encode_body);
        self.build_zdo_reply_spinel_inner(
            src_addr,
            rsp_cluster,
            direct_pjt,
            now_us,
            &mut |host, buf| {
                let f = encode_once.take().ok_or(ApsZclError::TooShort)?;
                f(host, buf)
            },
        )
    }

    #[inline(never)]
    fn build_zdo_reply_spinel_inner(
        &mut self,
        src_addr: u16,
        rsp_cluster: u16,
        direct_pjt: Option<(u64, crate::host::PendingJoinTimeout)>,
        now_us: u64,
        encode_body: &mut dyn FnMut(&Self, &mut [u8]) -> Result<usize, ApsZclError>,
    ) -> bool {
        if src_addr == COORDINATOR_SHORT_ADDR || src_addr >= 0xFFF8 {
            return false;
        }
        const ZDO_REPLY_WINDOW_US: u64 = 1_000_000;
        const ZDO_REPLY_MAX_PER_SEC: u8 = 32;
        let is_sleepy_direct_pjt =
            direct_pjt.is_some_and(|(_, p)| p.is_direct_end_device && !p.rx_on_when_idle);
        if !is_sleepy_direct_pjt
            && self.immediate_tx.len() >= crate::host::MAX_IMMEDIATE_TX.saturating_sub(8)
        {
            return false;
        }
        if now_us.saturating_sub(self.zdo_reply_window_start_us) >= ZDO_REPLY_WINDOW_US {
            self.zdo_reply_window_start_us = now_us;
            self.zdo_reply_window_count = 0;
        }
        if self.zdo_reply_window_count >= ZDO_REPLY_MAX_PER_SEC {
            return false;
        }
        let aps_cnt = self.shaper.alloc_aps_counter();
        let mut buf = [0u8; 96];
        let Ok(hdr_len) = ApsHeader::zdo(ApsDeliveryMode::Unicast, rsp_cluster, aps_cnt, true)
            .try_encode_into(&mut buf)
        else {
            return false;
        };
        let Ok(body_len) = encode_body(self, &mut buf[hdr_len..]) else {
            return false;
        };
        let mut spinel_buf = [0u8; 3 + ieee802154_core::frame::MAX_PSDU_LEN];
        let built = if direct_pjt.is_some() {
            self.build_encrypted_nwk_data_spinel_direct_into(
                src_addr,
                true,
                &buf[..hdr_len + body_len],
                &mut spinel_buf,
            )
        } else {
            self.build_encrypted_nwk_data_spinel_into(
                src_addr,
                true,
                &buf[..hdr_len + body_len],
                &mut spinel_buf,
            )
        };
        if let Ok(len) = built {
            self.zdo_reply_window_count = self.zdo_reply_window_count.saturating_add(1);
            if let Some((ieee, pjt)) = direct_pjt {
                if pjt.is_direct_end_device && !pjt.rx_on_when_idle {
                    let is_denied = !self.end_device_children.contains(&ieee);
                    self.enqueue_indirect_spinel_for_ieee_with_denied(
                        ieee,
                        spinel_buf[..len].to_vec(),
                        now_us,
                        is_denied,
                    );
                } else {
                    self.enqueue_reply_spinel_slice(src_addr, &spinel_buf[..len], now_us);
                }
            } else {
                self.enqueue_reply_spinel_slice(src_addr, &spinel_buf[..len], now_us);
            }
            true
        } else {
            false
        }
    }

    #[inline(never)]
    pub(in crate::host) fn collect_assoc_dev_page(
        &self,
        target_nwk: u16,
        start_index: u8,
    ) -> (u8, [u16; 20], usize) {
        let mut page = [0u16; 20];
        if target_nwk != COORDINATOR_SHORT_ADDR {
            return (0, page, 0);
        }
        // `NeighborTable` is `BTreeMap`-backed (`FxHashMap<u16, NeighborEntry>`), so
        // `self.neighbors.iter()` yields entries in strictly ascending `short_addr` order.
        let start = usize::from(start_index);
        let mut count = 0usize;
        for short in self
            .neighbors
            .iter()
            .filter(|n| n.device_type == DeviceType::EndDevice)
            .map(|n| n.short_addr)
            .skip(start)
            .take(page.len())
        {
            page[count] = short;
            count += 1;
        }
        (count as u8, page, count)
    }

    /// Dispatch a ZDO (`PROFILE_ZDO`) APS Data payload (`05-3474-23` §2.4–2.5).
    /// Returns `Ok(Some(...))` if handled by the coordinator ZDO server, or `Ok(None)`
    /// to fall through to generic `HostEvent::ApsData` delivery.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::host) fn dispatch_zdo_data_payload(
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
    ) -> Result<Option<(HostEvent, Option<RxApsMeta>)>, HostError> {
        let src_addr = nwk_header.src_addr;
        let is_broadcast =
            nwk_header.dst_addr >= 0xFFF8 || aps.delivery_mode == ApsDeliveryMode::Broadcast;
        match aps.cluster_id {
            Some(ZDO_DEVICE_ANNCE) => {
                let annce = DeviceAnnce::parse(aps_payload)?;
                if annce.nwk_addr == COORDINATOR_SHORT_ADDR
                    || annce.nwk_addr >= 0xFFF8
                    || annce.ieee_addr == self.config.ext_addr
                    || annce.ieee_addr == 0
                    || annce.ieee_addr == u64::MAX
                {
                    return Ok(Some((HostEvent::IgnoredMacFrame(FrameType::Data), None)));
                }
                let is_direct_hop = mac_src == Addr::Short(annce.nwk_addr)
                    || mac_src == Addr::Extended(annce.ieee_addr);
                // S11-2: Verify Device_annce origin matches NWK header and (when 1-hop)
                // authenticated MAC/NWK source IEEE, and never displace an existing bound
                // device that holds a verified TCLK (or any existing bound device while
                // permit-join is closed).
                if annce.nwk_addr != nwk_header.src_addr
                    || (is_direct_hop && annce.ieee_addr != auth_src_ieee)
                    || nwk_header
                        .src_ieee
                        .is_some_and(|hdr_ieee| hdr_ieee != annce.ieee_addr)
                {
                    return Ok(Some((HostEvent::IgnoredMacFrame(FrameType::Data), None)));
                }
                let tc_rejoin_parent = self
                    .pending_tc_rejoin_fc_reset
                    .get(&annce.ieee_addr)
                    .filter(|e| {
                        now_us.saturating_sub(e.ts_us)
                            <= crate::host::PENDING_TC_REJOIN_FC_RESET_TTL_US
                    })
                    .and_then(|e| e.tc_rejoin_new_short)
                    .filter(|&(new_short, _)| new_short == annce.nwk_addr)
                    .map(|(_, parent_short)| parent_short);
                if let Some(&existing_ieee) = self.short_to_ieee.get(&annce.nwk_addr) {
                    if existing_ieee != annce.ieee_addr {
                        let existing_has_tclk = self
                            .devices
                            .get(&existing_ieee)
                            .and_then(|r| r.link_key.as_ref())
                            .is_some();
                        if existing_has_tclk
                            || (!self.is_permit_join_open(now_us) && tc_rejoin_parent.is_none())
                        {
                            return Ok(Some((HostEvent::IgnoredMacFrame(FrameType::Data), None)));
                        }
                    }
                }
                if !is_direct_hop
                    && annce.is_ffd()
                    && self.end_device_children.contains(&annce.ieee_addr)
                {
                    return Ok(Some((HostEvent::IgnoredMacFrame(FrameType::Data), None)));
                }
                let mut child_state_changed = false;
                let mut cleared_sleepy = false;
                if let Some(parent_short) = tc_rejoin_parent {
                    self.handle_direct_child_roamed(parent_short, annce.nwk_addr, annce.ieee_addr);
                    if !self.bind_short_to_ieee_with_eviction(
                        annce.nwk_addr,
                        annce.ieee_addr,
                        true,
                    ) {
                        return Ok(Some((HostEvent::IgnoredMacFrame(FrameType::Data), None)));
                    }
                    self.seed_fallback_source_route_from_parent(
                        parent_short,
                        annce.nwk_addr,
                        now_us,
                    );
                    if let Some(entry) = self.pending_tc_rejoin_fc_reset.get_mut(&annce.ieee_addr) {
                        entry.tc_rejoin_new_short = None;
                    }
                    if is_direct_hop {
                        self.pending_tc_rejoin_fc_reset.remove(&annce.ieee_addr);
                    }
                } else if let Some(old_short) = self
                    .ieee_to_short(annce.ieee_addr)
                    .filter(|&s| s != annce.nwk_addr)
                {
                    let annce_has_tclk = self
                        .devices
                        .get(&annce.ieee_addr)
                        .and_then(|r| r.link_key.as_ref())
                        .is_some();
                    if annce_has_tclk || !self.is_permit_join_open(now_us) {
                        return Ok(Some((HostEvent::IgnoredMacFrame(FrameType::Data), None)));
                    } else {
                        self.neighbors.remove(old_short);
                        self.neighbor_link_costs.remove(&old_short);
                        let old_sleepy = self.sleepy_neighbors.remove(&old_short);
                        let old_timeout = self.end_device_timeouts.remove(&old_short).is_some();
                        if old_sleepy {
                            cleared_sleepy = true;
                            child_state_changed = true;
                        }
                        if old_timeout {
                            child_state_changed = true;
                        }
                        if !is_direct_hop {
                            child_state_changed |= self.remove_end_device_child(annce.ieee_addr);
                            self.clear_aged_out_child(annce.ieee_addr);
                            self.pending_rejoin_sleepy.remove(&annce.ieee_addr);
                        }
                        self.source_routes.invalidate_addr(old_short);
                    }
                }
                self.clear_pending_tunnel_retry(annce.ieee_addr);
                let annce_known = self
                    .devices
                    .get(&annce.ieee_addr)
                    .is_some_and(|rec| rec.short_opt().is_some() || rec.link_key.is_some());
                let permit_open = self.is_permit_join_open(now_us);
                let allow_annce_bind = annce_known
                    || self.install_code_keys.contains_key(&annce.ieee_addr)
                    || (permit_open && !self.join_uses_install_code_key);
                let bound = (allow_annce_bind
                    && self.bind_short_to_ieee_with_eviction(
                        annce.nwk_addr,
                        annce.ieee_addr,
                        permit_open || tc_rejoin_parent.is_some(),
                    ))
                    || (self.short_to_ieee.get(&annce.nwk_addr) == Some(&annce.ieee_addr)
                        && self.ieee_to_short(annce.ieee_addr) == Some(annce.nwk_addr));
                if !bound {
                    if child_state_changed {
                        self.addr_table_dirty = true;
                    }
                    return Ok(Some((HostEvent::IgnoredMacFrame(FrameType::Data), None)));
                }
                if bound {
                    let dev_type = if annce.is_ffd() {
                        self.pending_rejoin_sleepy.remove(&annce.ieee_addr);
                        child_state_changed |= self.remove_end_device_child(annce.ieee_addr);
                        if self.sleepy_neighbors.remove(&annce.nwk_addr) {
                            child_state_changed = true;
                            cleared_sleepy = true;
                        }
                        child_state_changed |=
                            self.end_device_timeouts.remove(&annce.nwk_addr).is_some();
                        DeviceType::Router
                    } else {
                        DeviceType::EndDevice
                    };
                    // Only populate 1-hop neighbor table when the Device_annce arrived
                    // directly from the announcing device (not relayed by a router).
                    if is_direct_hop {
                        if dev_type == DeviceType::EndDevice
                            && !self.end_device_children.contains(&annce.ieee_addr)
                            && (self.restore_pending_rejoin_sleepy_on_device_annce(
                                annce.ieee_addr,
                                now_us,
                            ) || (had_pending_tc_rejoin
                                && tc_rejoin_parent.is_none()
                                && self.config.max_end_device_children > 0
                                && self.end_device_children.len()
                                    < usize::from(self.config.max_end_device_children)
                                && self
                                    .neighbors
                                    .get(annce.nwk_addr)
                                    .is_none_or(|n| n.device_type != DeviceType::Router)
                                && self.add_end_device_child(annce.ieee_addr)))
                        {
                            self.child_keepalive_received.insert(annce.ieee_addr);
                            child_state_changed = true;
                        }
                        let allow_neighbor = if dev_type == DeviceType::EndDevice {
                            self.end_device_children.contains(&annce.ieee_addr)
                        } else {
                            true
                        };
                        if allow_neighbor {
                            let has_seeded_source_route = annce.is_ffd()
                                && self.source_routes.get_relays(annce.nwk_addr).is_some();
                            if !has_seeded_source_route {
                                self.source_routes.remove(annce.nwk_addr);
                            }
                            let rx_on_when_idle =
                                dev_type == DeviceType::Router || annce.rx_on_when_idle();
                            if self.set_neighbor_rx_on_when_idle(annce.nwk_addr, rx_on_when_idle) {
                                child_state_changed = true;
                                if rx_on_when_idle {
                                    cleared_sleepy = true;
                                }
                            }
                            let outgoing_cost = if has_seeded_source_route { 0 } else { 1 };
                            self.upsert_neighbor(NeighborEntry {
                                short_addr: annce.nwk_addr,
                                ext_addr: Some(annce.ieee_addr),
                                device_type: dev_type,
                                incoming_cost,
                                outgoing_cost,
                                age: 0,
                                lqi,
                                last_seen_us: now_us,
                            });
                        }
                    }
                    if cleared_sleepy && self.indirect_tx_queue.remove(&annce.ieee_addr).is_some() {
                        if self.indirect_tx_queue.is_empty() {
                            self.next_indirect_tx_expiry_us = u64::MAX;
                        }
                        for frame in self.build_src_match_remove_frames(annce.ieee_addr) {
                            self.push_immediate_tx(frame);
                        }
                    }
                }
                if child_state_changed {
                    self.addr_table_dirty = true;
                }
                return Ok(Some((HostEvent::DeviceAnnounced(annce), None)));
            }
            Some(ZDO_NODE_DESC_REQ) => {
                let (tsn, nwk_addr) = parse_node_desc_req(aps_payload)?;
                if nwk_addr == COORDINATOR_SHORT_ADDR {
                    self.record_tclk_diag(
                        DIAG_NODE_DESC_REQ0,
                        aps.aps_counter,
                        src_addr,
                        u16::from(tsn),
                        now_us,
                    );
                    let direct_pjt = self
                        .direct_pending_join_reply_target(src_addr, mac_src, auth_src_ieee, now_us)
                        .map(|pjt| (auth_src_ieee, pjt));
                    let rsp_bytes = NodeDescRsp::coordinator_z30(tsn, 0x0000).encode();
                    let replied = self.build_zdo_reply_spinel_with_direct_pjt(
                        src_addr,
                        ZDO_NODE_DESC_RSP,
                        direct_pjt,
                        now_us,
                        |_, buf| {
                            if buf.len() < rsp_bytes.len() {
                                return Err(ApsZclError::BufferTooSmall);
                            }
                            buf[..rsp_bytes.len()].copy_from_slice(&rsp_bytes);
                            Ok(rsp_bytes.len())
                        },
                    );
                    return Ok(Some((
                        if replied {
                            HostEvent::ZdoRequestReplied {
                                src_addr,
                                cluster_id: ZDO_NODE_DESC_REQ,
                                tsn,
                            }
                        } else {
                            HostEvent::IgnoredMacFrame(FrameType::Data)
                        },
                        None,
                    )));
                } else if !is_broadcast {
                    let status = self.zdo_non_coord_desc_status(nwk_addr);
                    let replied = self.build_zdo_reply_spinel(
                        src_addr,
                        ZDO_NODE_DESC_RSP,
                        now_us,
                        |_, buf| {
                            if buf.len() < 4 {
                                return Err(ApsZclError::BufferTooSmall);
                            }
                            buf[0] = tsn;
                            buf[1] = status;
                            buf[2..4].copy_from_slice(&nwk_addr.to_le_bytes());
                            Ok(4)
                        },
                    );
                    return Ok(Some((
                        if replied {
                            HostEvent::ZdoRequestReplied {
                                src_addr,
                                cluster_id: ZDO_NODE_DESC_REQ,
                                tsn,
                            }
                        } else {
                            HostEvent::IgnoredMacFrame(FrameType::Data)
                        },
                        None,
                    )));
                }
            }
            Some(ZDO_ACTIVE_EP_REQ) => {
                let (tsn, nwk_addr) = parse_active_ep_req(aps_payload)?;
                if nwk_addr == COORDINATOR_SHORT_ADDR {
                    let mut ep_buf = [0u8; MAX_LOCAL_ENDPOINTS];
                    let ep_slice: &[u8] = if self.local_endpoints.is_empty() {
                        &[1]
                    } else {
                        let count = self.local_endpoints.len().min(MAX_LOCAL_ENDPOINTS);
                        for (dst, ep) in ep_buf[..count]
                            .iter_mut()
                            .zip(self.local_endpoints[..count].iter())
                        {
                            *dst = ep.endpoint;
                        }
                        &ep_buf[..count]
                    };
                    let replied = self.build_zdo_reply_spinel(
                        src_addr,
                        ZDO_ACTIVE_EP_RSP,
                        now_us,
                        |_, buf| {
                            ActiveEpRsp::encode_slice_into(
                                tsn,
                                ZDO_STATUS_SUCCESS,
                                COORDINATOR_SHORT_ADDR,
                                ep_slice,
                                buf,
                            )
                        },
                    );
                    return Ok(Some((
                        if replied {
                            HostEvent::ZdoRequestReplied {
                                src_addr,
                                cluster_id: ZDO_ACTIVE_EP_REQ,
                                tsn,
                            }
                        } else {
                            HostEvent::IgnoredMacFrame(FrameType::Data)
                        },
                        None,
                    )));
                } else if !is_broadcast {
                    let status = self.zdo_non_coord_desc_status(nwk_addr);
                    let replied = self.build_zdo_reply_spinel(
                        src_addr,
                        ZDO_ACTIVE_EP_RSP,
                        now_us,
                        |_, buf| ActiveEpRsp::encode_slice_into(tsn, status, nwk_addr, &[], buf),
                    );
                    return Ok(Some((
                        if replied {
                            HostEvent::ZdoRequestReplied {
                                src_addr,
                                cluster_id: ZDO_ACTIVE_EP_REQ,
                                tsn,
                            }
                        } else {
                            HostEvent::IgnoredMacFrame(FrameType::Data)
                        },
                        None,
                    )));
                }
            }
            Some(ZDO_MATCH_DESC_REQ) => {
                let (tsn, nwk_addr_of_interest, profile_id, in_cluster_bytes, out_cluster_bytes) =
                    parse_match_desc_req_header(aps_payload)?;
                if nwk_addr_of_interest == COORDINATOR_SHORT_ADDR
                    || nwk_addr_of_interest == NWK_BROADCAST_RX_ON_IDLE
                    || nwk_addr_of_interest == NWK_BROADCAST_ROUTERS
                    || nwk_addr_of_interest == NWK_BROADCAST_ALL
                {
                    #[inline]
                    fn cluster_list_intersects(req_bytes: &[u8], ep_clusters: &[u16]) -> bool {
                        req_bytes.as_chunks::<2>().0.iter().any(|&c| {
                            let cid = u16::from_le_bytes(c);
                            ep_clusters.contains(&cid)
                        })
                    }
                    const DEFAULT_EP1_IN: [u16; 4] = [0x0000, 0x0003, 0x000A, 0x0019];
                    const DEFAULT_EP1_OUT: [u16; 3] = [0x0004, 0x0006, 0x0008];

                    let mut match_buf = [0u8; MAX_LOCAL_ENDPOINTS];
                    let mut match_len = 0usize;
                    if self.local_endpoints.is_empty() {
                        if (profile_id == PROFILE_HA || profile_id == 0xFFFF)
                            && (cluster_list_intersects(in_cluster_bytes, &DEFAULT_EP1_IN)
                                || cluster_list_intersects(out_cluster_bytes, &DEFAULT_EP1_OUT))
                        {
                            match_buf[0] = 1;
                            match_len = 1;
                        }
                    } else {
                        for ep in &self.local_endpoints {
                            if (ep.profile_id == profile_id || profile_id == 0xFFFF)
                                && (cluster_list_intersects(in_cluster_bytes, &ep.in_clusters)
                                    || cluster_list_intersects(out_cluster_bytes, &ep.out_clusters))
                                && match_len < match_buf.len()
                            {
                                match_buf[match_len] = ep.endpoint;
                                match_len += 1;
                            }
                        }
                    }
                    // Per Zigbee PRO §2.4.3.1.7, suppress Match_Desc_rsp on broadcast when
                    // no local endpoints match.
                    if match_len == 0 && is_broadcast {
                        return Ok(Some((HostEvent::IgnoredMacFrame(FrameType::Data), None)));
                    }
                    let replied = self.build_zdo_reply_spinel(
                        src_addr,
                        ZDO_MATCH_DESC_RSP,
                        now_us,
                        |_, buf| {
                            ActiveEpRsp::encode_slice_into(
                                tsn,
                                ZDO_STATUS_SUCCESS,
                                COORDINATOR_SHORT_ADDR,
                                &match_buf[..match_len],
                                buf,
                            )
                        },
                    );
                    return Ok(Some((
                        if replied {
                            HostEvent::ZdoRequestReplied {
                                src_addr,
                                cluster_id: ZDO_MATCH_DESC_REQ,
                                tsn,
                            }
                        } else {
                            HostEvent::IgnoredMacFrame(FrameType::Data)
                        },
                        None,
                    )));
                } else if !is_broadcast && nwk_addr_of_interest < 0xFFF8 {
                    let status = self.zdo_non_coord_desc_status(nwk_addr_of_interest);
                    let replied = self.build_zdo_reply_spinel(
                        src_addr,
                        ZDO_MATCH_DESC_RSP,
                        now_us,
                        |_, buf| {
                            ActiveEpRsp::encode_slice_into(
                                tsn,
                                status,
                                nwk_addr_of_interest,
                                &[],
                                buf,
                            )
                        },
                    );
                    return Ok(Some((
                        if replied {
                            HostEvent::ZdoRequestReplied {
                                src_addr,
                                cluster_id: ZDO_MATCH_DESC_REQ,
                                tsn,
                            }
                        } else {
                            HostEvent::IgnoredMacFrame(FrameType::Data)
                        },
                        None,
                    )));
                }
            }
            Some(ZDO_NWK_ADDR_REQ) => {
                let req = NwkAddrReq::parse(aps_payload)?;
                let resolved = if req.ieee_addr == self.config.ext_addr {
                    Some(COORDINATOR_SHORT_ADDR)
                } else {
                    self.ieee_to_short(req.ieee_addr)
                        .filter(|&s| {
                            self.neighbors
                                .get(s)
                                .is_some_and(|n| n.device_type == DeviceType::EndDevice)
                        })
                        .or_else(|| {
                            self.neighbors
                                .iter()
                                .find(|n| {
                                    n.device_type == DeviceType::EndDevice
                                        && n.ext_addr == Some(req.ieee_addr)
                                })
                                .map(|n| n.short_addr)
                        })
                };
                if let Some(nwk_addr) = resolved {
                    if req.request_type > 0x01 {
                        if is_broadcast {
                            return Ok(Some((HostEvent::IgnoredMacFrame(FrameType::Data), None)));
                        }
                        let replied = self.build_zdo_reply_spinel(
                            src_addr,
                            ZDO_NWK_ADDR_RSP,
                            now_us,
                            |_, buf| {
                                AddrRsp::encode_basic_into(
                                    req.tsn,
                                    ZDO_STATUS_INV_REQUESTTYPE,
                                    req.ieee_addr,
                                    nwk_addr,
                                    buf,
                                )
                            },
                        );
                        return Ok(Some((
                            if replied {
                                HostEvent::ZdoRequestReplied {
                                    src_addr,
                                    cluster_id: ZDO_NWK_ADDR_REQ,
                                    tsn: req.tsn,
                                }
                            } else {
                                HostEvent::IgnoredMacFrame(FrameType::Data)
                            },
                            None,
                        )));
                    }
                    let replied = self.build_zdo_reply_spinel(
                        src_addr,
                        ZDO_NWK_ADDR_RSP,
                        now_us,
                        |host, buf| {
                            if req.request_type == 0x01 {
                                let (num_assoc, page_buf, page_len) =
                                    host.collect_assoc_dev_page(nwk_addr, req.start_index);
                                AddrRsp::encode_extended_into(
                                    req.tsn,
                                    ZDO_STATUS_SUCCESS,
                                    req.ieee_addr,
                                    nwk_addr,
                                    num_assoc,
                                    req.start_index,
                                    &page_buf[..page_len],
                                    buf,
                                )
                            } else {
                                AddrRsp::encode_basic_into(
                                    req.tsn,
                                    ZDO_STATUS_SUCCESS,
                                    req.ieee_addr,
                                    nwk_addr,
                                    buf,
                                )
                            }
                        },
                    );
                    return Ok(Some((
                        if replied {
                            HostEvent::ZdoRequestReplied {
                                src_addr,
                                cluster_id: ZDO_NWK_ADDR_REQ,
                                tsn: req.tsn,
                            }
                        } else {
                            HostEvent::IgnoredMacFrame(FrameType::Data)
                        },
                        None,
                    )));
                } else if !is_broadcast {
                    let replied = self.build_zdo_reply_spinel(
                        src_addr,
                        ZDO_NWK_ADDR_RSP,
                        now_us,
                        |_, buf| {
                            AddrRsp::encode_basic_into(
                                req.tsn,
                                ZDO_STATUS_DEVICE_NOT_FOUND,
                                req.ieee_addr,
                                0xFFFF,
                                buf,
                            )
                        },
                    );
                    return Ok(Some((
                        if replied {
                            HostEvent::ZdoRequestReplied {
                                src_addr,
                                cluster_id: ZDO_NWK_ADDR_REQ,
                                tsn: req.tsn,
                            }
                        } else {
                            HostEvent::IgnoredMacFrame(FrameType::Data)
                        },
                        None,
                    )));
                }
            }
            Some(ZDO_IEEE_ADDR_REQ) => {
                let req = IeeeAddrReq::parse(aps_payload)?;
                let resolved = if req.nwk_addr_of_interest == COORDINATOR_SHORT_ADDR {
                    Some(self.config.ext_addr)
                } else {
                    self.neighbors
                        .get(req.nwk_addr_of_interest)
                        .filter(|n| n.device_type == DeviceType::EndDevice)
                        .and_then(|n| {
                            n.ext_addr.or_else(|| {
                                self.short_to_ieee.get(&req.nwk_addr_of_interest).copied()
                            })
                        })
                };
                if let Some(ieee_addr) = resolved {
                    if req.request_type > 0x01 {
                        if is_broadcast {
                            return Ok(Some((HostEvent::IgnoredMacFrame(FrameType::Data), None)));
                        }
                        let replied = self.build_zdo_reply_spinel(
                            src_addr,
                            ZDO_IEEE_ADDR_RSP,
                            now_us,
                            |_host, buf| {
                                AddrRsp::encode_basic_into(
                                    req.tsn,
                                    ZDO_STATUS_INV_REQUESTTYPE,
                                    ieee_addr,
                                    req.nwk_addr_of_interest,
                                    buf,
                                )
                            },
                        );
                        return Ok(Some((
                            if replied {
                                HostEvent::ZdoRequestReplied {
                                    src_addr,
                                    cluster_id: ZDO_IEEE_ADDR_REQ,
                                    tsn: req.tsn,
                                }
                            } else {
                                HostEvent::IgnoredMacFrame(FrameType::Data)
                            },
                            None,
                        )));
                    }
                    let replied = self.build_zdo_reply_spinel(
                        src_addr,
                        ZDO_IEEE_ADDR_RSP,
                        now_us,
                        |host, buf| {
                            if req.request_type == 0x01 {
                                let (num_assoc, page_buf, page_len) = host.collect_assoc_dev_page(
                                    req.nwk_addr_of_interest,
                                    req.start_index,
                                );
                                AddrRsp::encode_extended_into(
                                    req.tsn,
                                    ZDO_STATUS_SUCCESS,
                                    ieee_addr,
                                    req.nwk_addr_of_interest,
                                    num_assoc,
                                    req.start_index,
                                    &page_buf[..page_len],
                                    buf,
                                )
                            } else {
                                AddrRsp::encode_basic_into(
                                    req.tsn,
                                    ZDO_STATUS_SUCCESS,
                                    ieee_addr,
                                    req.nwk_addr_of_interest,
                                    buf,
                                )
                            }
                        },
                    );
                    return Ok(Some((
                        if replied {
                            HostEvent::ZdoRequestReplied {
                                src_addr,
                                cluster_id: ZDO_IEEE_ADDR_REQ,
                                tsn: req.tsn,
                            }
                        } else {
                            HostEvent::IgnoredMacFrame(FrameType::Data)
                        },
                        None,
                    )));
                } else if !is_broadcast {
                    let replied = self.build_zdo_reply_spinel(
                        src_addr,
                        ZDO_IEEE_ADDR_RSP,
                        now_us,
                        |_, buf| {
                            AddrRsp::encode_basic_into(
                                req.tsn,
                                ZDO_STATUS_DEVICE_NOT_FOUND,
                                u64::MAX,
                                req.nwk_addr_of_interest,
                                buf,
                            )
                        },
                    );
                    return Ok(Some((
                        if replied {
                            HostEvent::ZdoRequestReplied {
                                src_addr,
                                cluster_id: ZDO_IEEE_ADDR_REQ,
                                tsn: req.tsn,
                            }
                        } else {
                            HostEvent::IgnoredMacFrame(FrameType::Data)
                        },
                        None,
                    )));
                }
            }
            Some(ZDO_PARENT_ANNCE) => {
                let (tsn, _count, child_bytes) = parse_parent_annce_header(aps_payload)?;
                let mut chunk_buf = [0u64; 7];
                let max_chunk = (self.max_unicast_payload_len(src_addr).saturating_sub(3) / 8)
                    .clamp(1, chunk_buf.len());
                let mut chunk_len = 0usize;
                let mut any_replied = false;
                let mut child_state_changed = false;
                let mut seen_ieees = [0u64; 32];
                let mut seen_len = 0usize;
                let mut seen_overflow: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
                for chunk in child_bytes.as_chunks::<8>().0 {
                    let child_ieee = u64::from_le_bytes(*chunk);
                    if seen_ieees[..seen_len].contains(&child_ieee)
                        || seen_overflow.contains(&child_ieee)
                    {
                        continue;
                    }
                    if seen_len < seen_ieees.len() {
                        seen_ieees[seen_len] = child_ieee;
                        seen_len += 1;
                    } else {
                        seen_overflow.push(child_ieee);
                    }
                    if !self.end_device_children.contains(&child_ieee) {
                        continue;
                    }
                    let active_in_neighbors = self
                        .ieee_to_short(child_ieee)
                        .and_then(|s| self.neighbors.get(s))
                        .is_some_and(|n| n.device_type == DeviceType::EndDevice)
                        || self.neighbors.iter().any(|n| {
                            n.device_type == DeviceType::EndDevice && n.ext_addr == Some(child_ieee)
                        });
                    if active_in_neighbors && self.child_keepalive_received.contains(&child_ieee) {
                        // Active child of coordinator: keep coordinator state intact and notify
                        // announcing router via Parent_annce_rsp (chunked <= 7 IEEEs per frame).
                        chunk_buf[chunk_len] = child_ieee;
                        chunk_len += 1;
                        if chunk_len == max_chunk {
                            if self.build_zdo_reply_spinel(
                                src_addr,
                                ZDO_PARENT_ANNCE_RSP,
                                now_us,
                                |_, buf| {
                                    ParentAnnceRsp::encode_slice_into(
                                        tsn,
                                        ZDO_STATUS_SUCCESS,
                                        &chunk_buf[..chunk_len],
                                        buf,
                                    )
                                },
                            ) {
                                any_replied = true;
                            }
                            chunk_len = 0;
                        }
                    } else {
                        // Stale child (no keepalive or absent from neighbor table): evict full
                        // direct-child state (including neighbors/link_costs/source_routes) and
                        // omit from response.
                        let short = self
                            .ieee_to_short(child_ieee)
                            .or_else(|| {
                                self.neighbors
                                    .iter()
                                    .find(|n| {
                                        n.device_type == DeviceType::EndDevice
                                            && n.ext_addr == Some(child_ieee)
                                    })
                                    .map(|n| n.short_addr)
                            })
                            .unwrap_or(0xFFFF);
                        self.handle_direct_child_roamed(src_addr, short, child_ieee);
                        child_state_changed = true;
                    }
                }
                if child_state_changed {
                    self.addr_table_dirty = true;
                }
                if chunk_len > 0
                    && self.build_zdo_reply_spinel(
                        src_addr,
                        ZDO_PARENT_ANNCE_RSP,
                        now_us,
                        |_, buf| {
                            ParentAnnceRsp::encode_slice_into(
                                tsn,
                                ZDO_STATUS_SUCCESS,
                                &chunk_buf[..chunk_len],
                                buf,
                            )
                        },
                    )
                {
                    any_replied = true;
                }
                return Ok(Some((
                    if any_replied {
                        HostEvent::ZdoRequestReplied {
                            src_addr,
                            cluster_id: ZDO_PARENT_ANNCE,
                            tsn,
                        }
                    } else {
                        HostEvent::IgnoredMacFrame(FrameType::Data)
                    },
                    None,
                )));
            }
            Some(ZDO_POWER_DESC_REQ) => {
                let (tsn, nwk_addr) = parse_power_desc_req(aps_payload)?;
                if nwk_addr == COORDINATOR_SHORT_ADDR {
                    let rsp_bytes = PowerDescRsp::coordinator(tsn).encode();
                    let replied = self.build_zdo_reply_spinel(
                        src_addr,
                        ZDO_POWER_DESC_RSP,
                        now_us,
                        |_, buf| {
                            if buf.len() < rsp_bytes.len() {
                                return Err(ApsZclError::BufferTooSmall);
                            }
                            buf[..rsp_bytes.len()].copy_from_slice(&rsp_bytes);
                            Ok(rsp_bytes.len())
                        },
                    );
                    return Ok(Some((
                        if replied {
                            HostEvent::ZdoRequestReplied {
                                src_addr,
                                cluster_id: ZDO_POWER_DESC_REQ,
                                tsn,
                            }
                        } else {
                            HostEvent::IgnoredMacFrame(FrameType::Data)
                        },
                        None,
                    )));
                } else if !is_broadcast {
                    let status = self.zdo_non_coord_desc_status(nwk_addr);
                    let replied = self.build_zdo_reply_spinel(
                        src_addr,
                        ZDO_POWER_DESC_RSP,
                        now_us,
                        |_, buf| {
                            if buf.len() < 4 {
                                return Err(ApsZclError::BufferTooSmall);
                            }
                            buf[0] = tsn;
                            buf[1] = status;
                            buf[2..4].copy_from_slice(&nwk_addr.to_le_bytes());
                            Ok(4)
                        },
                    );
                    return Ok(Some((
                        if replied {
                            HostEvent::ZdoRequestReplied {
                                src_addr,
                                cluster_id: ZDO_POWER_DESC_REQ,
                                tsn,
                            }
                        } else {
                            HostEvent::IgnoredMacFrame(FrameType::Data)
                        },
                        None,
                    )));
                }
            }
            Some(ZDO_SIMPLE_DESC_REQ) => {
                let (tsn, nwk_addr, endpoint) = parse_simple_desc_req(aps_payload)?;
                if nwk_addr == COORDINATOR_SHORT_ADDR {
                    let inactive_status = if matches!(endpoint, 1..=240 | 242) {
                        ZDO_STATUS_NOT_ACTIVE
                    } else {
                        ZDO_STATUS_INVALID_EP
                    };
                    let replied = self.build_zdo_reply_spinel(
                        src_addr,
                        ZDO_SIMPLE_DESC_RSP,
                        now_us,
                        |host, buf| {
                            if host.local_endpoints.is_empty() {
                                let (status, desc_bytes): (u8, &[u8]) = if endpoint == 1 {
                                    (ZDO_STATUS_SUCCESS, &SimpleDescriptor::COORDINATOR_EP1_BYTES)
                                } else {
                                    (inactive_status, &[])
                                };
                                SimpleDescRsp::encode_into(
                                    tsn,
                                    status,
                                    COORDINATOR_SHORT_ADDR,
                                    desc_bytes,
                                    buf,
                                )
                            } else if let Some(ep) = host
                                .local_endpoints
                                .iter()
                                .find(|ep| ep.endpoint == endpoint)
                            {
                                SimpleDescRsp::encode_descriptor_into(
                                    tsn,
                                    ZDO_STATUS_SUCCESS,
                                    COORDINATOR_SHORT_ADDR,
                                    ep.endpoint,
                                    ep.profile_id,
                                    ep.device_id,
                                    ep.device_version,
                                    &ep.in_clusters,
                                    &ep.out_clusters,
                                    buf,
                                )
                            } else {
                                SimpleDescRsp::encode_into(
                                    tsn,
                                    inactive_status,
                                    COORDINATOR_SHORT_ADDR,
                                    &[],
                                    buf,
                                )
                            }
                        },
                    );
                    return Ok(Some((
                        if replied {
                            HostEvent::ZdoRequestReplied {
                                src_addr,
                                cluster_id: ZDO_SIMPLE_DESC_REQ,
                                tsn,
                            }
                        } else {
                            HostEvent::IgnoredMacFrame(FrameType::Data)
                        },
                        None,
                    )));
                } else if !is_broadcast {
                    let status = if !matches!(endpoint, 1..=240 | 242) {
                        ZDO_STATUS_INVALID_EP
                    } else {
                        self.zdo_non_coord_desc_status(nwk_addr)
                    };
                    let replied = self.build_zdo_reply_spinel(
                        src_addr,
                        ZDO_SIMPLE_DESC_RSP,
                        now_us,
                        |_, buf| SimpleDescRsp::encode_into(tsn, status, nwk_addr, &[], buf),
                    );
                    return Ok(Some((
                        if replied {
                            HostEvent::ZdoRequestReplied {
                                src_addr,
                                cluster_id: ZDO_SIMPLE_DESC_REQ,
                                tsn,
                            }
                        } else {
                            HostEvent::IgnoredMacFrame(FrameType::Data)
                        },
                        None,
                    )));
                }
            }
            Some(ZDO_MGMT_LQI_REQ) if !is_broadcast => {
                let (tsn, start_index) = parse_mgmt_lqi_req(aps_payload)?;
                let total_clamped = self.neighbors.len().min(u8::MAX as usize) as u8;
                let start = start_index as usize;
                let mut entries = [MgmtLqiNeighborEntry {
                    extended_pan_id: 0,
                    extended_addr: 0,
                    network_addr: 0,
                    flags1: 0,
                    flags2: 0,
                    depth: 0,
                    lqi: 0,
                }; MGMT_LQI_MAX_ENTRIES_PER_RSP];
                // `NeighborTable` is `BTreeMap`-backed (`FxHashMap<u16, NeighborEntry>`), so
                // `self.neighbors.iter()` yields entries in strictly ascending `short_addr` order.
                let mut entry_count = 0usize;
                for n in self
                    .neighbors
                    .iter()
                    .skip(start)
                    .take(MGMT_LQI_MAX_ENTRIES_PER_RSP)
                {
                    let dev_type: u8 = match n.device_type {
                        DeviceType::Coordinator => 0x00,
                        DeviceType::Router => 0x01,
                        DeviceType::EndDevice => 0x02,
                    };
                    let rx_on: u8 = if self.sleepy_neighbors.contains(&n.short_addr) {
                        0x00
                    } else {
                        0x01
                    };
                    let rel: u8 = if n.device_type == DeviceType::EndDevice {
                        0x01 // Child
                    } else {
                        0x02 // Sibling
                    };
                    let permit_joining: u8 = match n.device_type {
                        DeviceType::EndDevice => 0x00,
                        DeviceType::Router | DeviceType::Coordinator => 0x02,
                    };
                    entries[entry_count] = MgmtLqiNeighborEntry {
                        extended_pan_id: self.config.extended_pan_id,
                        extended_addr: n
                            .ext_addr
                            .or_else(|| self.short_to_ieee.get(&n.short_addr).copied())
                            .unwrap_or(u64::MAX),
                        network_addr: n.short_addr,
                        flags1: (dev_type & 0x03) | ((rx_on & 0x03) << 2) | ((rel & 0x07) << 4),
                        flags2: permit_joining,
                        depth: 1,
                        lqi: n.lqi,
                    };
                    entry_count += 1;
                }
                let replied =
                    self.build_zdo_reply_spinel(src_addr, ZDO_MGMT_LQI_RSP, now_us, |_, buf| {
                        MgmtLqiRsp::encode_entries_into(
                            tsn,
                            ZDO_STATUS_SUCCESS,
                            total_clamped,
                            start_index,
                            &entries[..entry_count],
                            buf,
                        )
                    });
                return Ok(Some((
                    if replied {
                        HostEvent::ZdoRequestReplied {
                            src_addr,
                            cluster_id: ZDO_MGMT_LQI_REQ,
                            tsn,
                        }
                    } else {
                        HostEvent::IgnoredMacFrame(FrameType::Data)
                    },
                    None,
                )));
            }
            Some(ZDO_MGMT_RTG_REQ) if !is_broadcast => {
                let (tsn, start_index) = parse_mgmt_rtg_req(aps_payload)?;
                let start = usize::from(start_index);
                let mut entries = [MgmtRtgEntry {
                    destination_addr: 0,
                    status_and_flags: 0,
                    next_hop_addr: 0,
                }; MGMT_RTG_MAX_ENTRIES_PER_RSP];
                let mut entry_count = 0usize;
                let mut total_count = 0usize;
                for sr in self.source_routes.iter_primary() {
                    if total_count >= start && entry_count < MGMT_RTG_MAX_ENTRIES_PER_RSP {
                        entries[entry_count] = MgmtRtgEntry {
                            destination_addr: sr.dst_addr,
                            status_and_flags: 0x00, // ACTIVE
                            next_hop_addr: *sr.relays.last().unwrap_or(&sr.dst_addr),
                        };
                        entry_count += 1;
                    }
                    total_count += 1;
                }
                let total_entries = total_count.min(u8::MAX as usize) as u8;
                let replied =
                    self.build_zdo_reply_spinel(src_addr, ZDO_MGMT_RTG_RSP, now_us, |_, buf| {
                        MgmtRtgRsp::encode_entries_into(
                            tsn,
                            ZDO_STATUS_SUCCESS,
                            total_entries,
                            start_index,
                            &entries[..entry_count],
                            buf,
                        )
                    });
                return Ok(Some((
                    if replied {
                        HostEvent::ZdoRequestReplied {
                            src_addr,
                            cluster_id: ZDO_MGMT_RTG_REQ,
                            tsn,
                        }
                    } else {
                        HostEvent::IgnoredMacFrame(FrameType::Data)
                    },
                    None,
                )));
            }
            Some(0x0015) => {
                if aps_payload.len() < 3 {
                    return Err(HostError::ApsZcl(ApsZclError::TooShort));
                }
                let tsn = aps_payload[0];
                let req_mask = u16::from_le_bytes([aps_payload[1], aps_payload[2]]);
                // Primary Trust Center (bit 0 = 0x0001) | Network Manager (bit 6 = 0x0040).
                let matched = req_mask & 0x0041;
                if matched == 0 {
                    return Ok(Some((HostEvent::IgnoredMacFrame(FrameType::Data), None)));
                }
                let matched_bytes = matched.to_le_bytes();
                let replied =
                    self.build_zdo_reply_spinel(src_addr, 0x8015, now_us, |_, buf| {
                        if buf.len() < 4 {
                            return Err(ApsZclError::BufferTooSmall);
                        }
                        buf[0] = tsn;
                        buf[1] = ZDO_STATUS_SUCCESS;
                        buf[2] = matched_bytes[0];
                        buf[3] = matched_bytes[1];
                        Ok(4)
                    });
                return Ok(Some((
                    if replied {
                        HostEvent::ZdoRequestReplied {
                            src_addr,
                            cluster_id: 0x0015,
                            tsn,
                        }
                    } else {
                        HostEvent::IgnoredMacFrame(FrameType::Data)
                    },
                    None,
                )));
            }
            Some(cluster_id @ (0x0010 | 0x0011 | 0x0014))
                if !is_broadcast && aps_payload.len() >= 3 =>
            {
                let tsn = aps_payload[0];
                let nwk_lo = aps_payload[1];
                let nwk_hi = aps_payload[2];
                let has_len_byte = matches!(cluster_id, 0x0010 | 0x0011);
                let rsp_len = if has_len_byte { 5 } else { 4 };
                let replied =
                    self.build_zdo_reply_spinel(src_addr, cluster_id | 0x8000, now_us, |_, buf| {
                        if buf.len() < rsp_len {
                            return Err(ApsZclError::BufferTooSmall);
                        }
                        buf[0] = tsn;
                        buf[1] = ZDO_STATUS_NOT_SUPPORTED;
                        buf[2] = nwk_lo;
                        buf[3] = nwk_hi;
                        if has_len_byte {
                            buf[4] = 0x00;
                        }
                        Ok(rsp_len)
                    });
                return Ok(Some((
                    if replied {
                        HostEvent::ZdoRequestReplied {
                            src_addr,
                            cluster_id,
                            tsn,
                        }
                    } else {
                        HostEvent::IgnoredMacFrame(FrameType::Data)
                    },
                    None,
                )));
            }
            Some(cluster_id) if !is_broadcast && cluster_id < 0x8000 && !aps_payload.is_empty() => {
                let tsn = aps_payload[0];
                let replied =
                    self.build_zdo_reply_spinel(src_addr, cluster_id | 0x8000, now_us, |_, buf| {
                        if buf.len() < 2 {
                            return Err(ApsZclError::BufferTooSmall);
                        }
                        buf[0] = tsn;
                        buf[1] = ZDO_STATUS_NOT_SUPPORTED;
                        Ok(2)
                    });
                return Ok(Some((
                    if replied {
                        HostEvent::ZdoRequestReplied {
                            src_addr,
                            cluster_id,
                            tsn,
                        }
                    } else {
                        HostEvent::IgnoredMacFrame(FrameType::Data)
                    },
                    None,
                )));
            }
            _ => {}
        }

        Ok(None)
    }

    #[inline]
    fn zdo_non_coord_desc_status(&self, nwk_addr: u16) -> u8 {
        if self
            .short_to_ieee
            .get(&nwk_addr)
            .is_some_and(|ieee| self.end_device_children.contains(ieee))
        {
            ZDO_STATUS_NO_DESCRIPTOR
        } else {
            ZDO_STATUS_DEVICE_NOT_FOUND
        }
    }
}
