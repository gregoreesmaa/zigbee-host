//! Zigbee Device Profile (ZDP) & Zigbee Device Objects (ZDO) (`05-3474-23` §2.4–2.5,
//! `specs/INDEX.md` #1):
//! - `Device_annce` RX processing and coordinator ZDO server responses (`Node_Desc`, `Active_EP`,
//!   `Match_Desc`, `NWK_addr`, `IEEE_addr`, `Power_Desc`, `Simple_Desc`, `Mgmt_Lqi`, `Mgmt_Rtg`).

use alloc::vec::Vec;

use ieee802154_core::frame::{Addr, FrameType};

use crate::aps_zcl::{
    parse_active_ep_req, parse_match_desc_req_header, parse_mgmt_lqi_req, parse_mgmt_rtg_req,
    parse_node_desc_req, parse_power_desc_req, parse_simple_desc_req, ActiveEpRsp, AddrRsp,
    ApsDeliveryMode, ApsHeader, ApsZclError, DeviceAnnce, IeeeAddrReq, MgmtLqiNeighborEntry,
    MgmtLqiRsp, MgmtRtgEntry, MgmtRtgRsp, NodeDescRsp, NwkAddrReq, PowerDescRsp, SimpleDescRsp,
    SimpleDescriptor, MGMT_LQI_MAX_ENTRIES_PER_RSP, MGMT_RTG_MAX_ENTRIES_PER_RSP, PROFILE_HA,
    ZDO_ACTIVE_EP_REQ, ZDO_ACTIVE_EP_RSP, ZDO_DEVICE_ANNCE, ZDO_IEEE_ADDR_REQ, ZDO_IEEE_ADDR_RSP,
    ZDO_MATCH_DESC_REQ, ZDO_MATCH_DESC_RSP, ZDO_MGMT_LQI_REQ, ZDO_MGMT_LQI_RSP, ZDO_MGMT_RTG_REQ,
    ZDO_MGMT_RTG_RSP, ZDO_NODE_DESC_REQ, ZDO_NODE_DESC_RSP, ZDO_NWK_ADDR_REQ, ZDO_NWK_ADDR_RSP,
    ZDO_POWER_DESC_REQ, ZDO_POWER_DESC_RSP, ZDO_SIMPLE_DESC_REQ, ZDO_SIMPLE_DESC_RSP,
    ZDO_STATUS_INVALID_EP, ZDO_STATUS_SUCCESS,
};
use crate::fxhash::insertion_sort_by_key;
use crate::host::bdb_13_0402::sec10_tclk::DIAG_NODE_DESC_REQ0;
use crate::host::{
    HostError, HostEvent, RxApsMeta, ZigbeeHost, COORDINATOR_SHORT_ADDR, MAX_LOCAL_ENDPOINTS,
};
use crate::nwk::{
    DeviceType, NeighborEntry, NwkHeader, NWK_BROADCAST_ALL, NWK_BROADCAST_ROUTERS,
    NWK_BROADCAST_RX_ON_IDLE,
};

impl ZigbeeHost {
    #[inline(never)]
    pub(in crate::host) fn build_zdo_reply_spinel(
        &mut self,
        src_addr: u16,
        rsp_cluster: u16,
        now_us: u64,
        encode_body: impl FnOnce(&Self, &mut [u8]) -> Result<usize, ApsZclError>,
    ) {
        let aps_cnt = self.shaper.alloc_aps_counter();
        let mut buf = [0u8; 96];
        let Ok(hdr_len) = ApsHeader::zdo(ApsDeliveryMode::Unicast, rsp_cluster, aps_cnt, true)
            .try_encode_into(&mut buf)
        else {
            return;
        };
        let Ok(body_len) = encode_body(self, &mut buf[hdr_len..]) else {
            return;
        };
        if let Ok(frame) =
            self.build_encrypted_nwk_data_spinel(src_addr, true, &buf[..hdr_len + body_len])
        {
            self.enqueue_reply_spinel(src_addr, frame, now_us);
        }
    }

    pub(in crate::host) fn collect_assoc_dev_page(
        &self,
        target_nwk: u16,
        start_index: u8,
    ) -> (u8, [u16; 20], usize) {
        let mut page = [0u16; 20];
        if target_nwk != COORDINATOR_SHORT_ADDR {
            return (0, page, 0);
        }
        let mut all: Vec<u16> = self.neighbors.iter().map(|n| n.short_addr).collect();
        insertion_sort_by_key(&mut all, |&s| s);
        let num_assoc = all.len().min(u8::MAX as usize) as u8;
        let start = usize::from(start_index);
        let mut count = 0usize;
        for &short in all.iter().skip(start).take(page.len()) {
            page[count] = short;
            count += 1;
        }
        (num_assoc, page, count)
    }

    /// Dispatch a ZDO (`PROFILE_ZDO`) APS Data payload (`05-3474-23` §2.4–2.5).
    /// Returns `Ok(Some(...))` if handled by the coordinator ZDO server, or `Ok(None)`
    /// to fall through to generic `HostEvent::ApsData` delivery.
    #[allow(clippy::too_many_arguments)]
    pub(in crate::host) fn dispatch_zdo_data_payload(
        &mut self,
        nwk_header: &NwkHeader,
        mac_src: Addr,
        aps: &ApsHeader,
        aps_payload: &[u8],
        now_us: u64,
        incoming_cost: u8,
        lqi: u8,
    ) -> Result<Option<(HostEvent, Option<RxApsMeta>)>, HostError> {
        let src_addr = nwk_header.src_addr;
        match aps.cluster_id {
            Some(ZDO_DEVICE_ANNCE) => {
                let annce = DeviceAnnce::parse(aps_payload)?;
                if annce.nwk_addr != COORDINATOR_SHORT_ADDR
                    && annce.nwk_addr < 0xFFF8
                    && annce.ieee_addr != self.config.ext_addr
                    && annce.ieee_addr != 0
                    && annce.ieee_addr != u64::MAX
                {
                    self.bind_short_to_ieee(annce.nwk_addr, annce.ieee_addr);
                    let mut child_state_changed = false;
                    let mut cleared_sleepy = false;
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
                    let is_direct_hop = mac_src == Addr::Short(annce.nwk_addr)
                        || mac_src == Addr::Extended(annce.ieee_addr);
                    if is_direct_hop {
                        if dev_type == DeviceType::EndDevice
                            && !self.end_device_children.contains(&annce.ieee_addr)
                            && self.restore_pending_rejoin_sleepy_on_device_annce(
                                annce.ieee_addr,
                                now_us,
                            )
                        {
                            child_state_changed = true;
                        }
                        let allow_neighbor = if dev_type == DeviceType::EndDevice {
                            self.end_device_children.contains(&annce.ieee_addr)
                        } else {
                            true
                        };
                        if allow_neighbor {
                            self.source_routes.remove(annce.nwk_addr);
                            let rx_on_when_idle =
                                dev_type == DeviceType::Router || annce.rx_on_when_idle();
                            if self.set_neighbor_rx_on_when_idle(annce.nwk_addr, rx_on_when_idle) {
                                child_state_changed = true;
                                if rx_on_when_idle {
                                    cleared_sleepy = true;
                                }
                            }
                            self.upsert_neighbor(NeighborEntry {
                                short_addr: annce.nwk_addr,
                                ext_addr: Some(annce.ieee_addr),
                                device_type: dev_type,
                                incoming_cost,
                                outgoing_cost: 1,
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
                            self.immediate_tx.push_back(frame);
                        }
                    }
                    if child_state_changed {
                        self.addr_table_dirty = true;
                    }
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
                    let rsp_bytes = NodeDescRsp::coordinator_z30(tsn, 0x0000).encode();
                    self.build_zdo_reply_spinel(src_addr, ZDO_NODE_DESC_RSP, now_us, |_, buf| {
                        if buf.len() < rsp_bytes.len() {
                            return Err(ApsZclError::BufferTooSmall);
                        }
                        buf[..rsp_bytes.len()].copy_from_slice(&rsp_bytes);
                        Ok(rsp_bytes.len())
                    });
                    return Ok(Some((
                        HostEvent::ZdoRequestReplied {
                            src_addr,
                            cluster_id: ZDO_NODE_DESC_REQ,
                            tsn,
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
                    self.build_zdo_reply_spinel(src_addr, ZDO_ACTIVE_EP_RSP, now_us, |_, buf| {
                        ActiveEpRsp::encode_slice_into(
                            tsn,
                            ZDO_STATUS_SUCCESS,
                            COORDINATOR_SHORT_ADDR,
                            ep_slice,
                            buf,
                        )
                    });
                    return Ok(Some((
                        HostEvent::ZdoRequestReplied {
                            src_addr,
                            cluster_id: ZDO_ACTIVE_EP_REQ,
                            tsn,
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
                    if match_len == 0 && nwk_addr_of_interest >= 0xFFF8 {
                        return Ok(Some((HostEvent::IgnoredMacFrame(FrameType::Data), None)));
                    }
                    self.build_zdo_reply_spinel(src_addr, ZDO_MATCH_DESC_RSP, now_us, |_, buf| {
                        ActiveEpRsp::encode_slice_into(
                            tsn,
                            ZDO_STATUS_SUCCESS,
                            COORDINATOR_SHORT_ADDR,
                            &match_buf[..match_len],
                            buf,
                        )
                    });
                    return Ok(Some((
                        HostEvent::ZdoRequestReplied {
                            src_addr,
                            cluster_id: ZDO_MATCH_DESC_REQ,
                            tsn,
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
                };
                if let Some(nwk_addr) = resolved {
                    self.build_zdo_reply_spinel(src_addr, ZDO_NWK_ADDR_RSP, now_us, |host, buf| {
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
                    });
                    return Ok(Some((
                        HostEvent::ZdoRequestReplied {
                            src_addr,
                            cluster_id: ZDO_NWK_ADDR_REQ,
                            tsn: req.tsn,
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
                    self.short_to_ieee.get(&req.nwk_addr_of_interest).copied()
                };
                if let Some(ieee_addr) = resolved {
                    self.build_zdo_reply_spinel(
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
                        HostEvent::ZdoRequestReplied {
                            src_addr,
                            cluster_id: ZDO_IEEE_ADDR_REQ,
                            tsn: req.tsn,
                        },
                        None,
                    )));
                }
            }
            Some(ZDO_POWER_DESC_REQ) => {
                let (tsn, nwk_addr) = parse_power_desc_req(aps_payload)?;
                if nwk_addr == COORDINATOR_SHORT_ADDR {
                    let rsp_bytes = PowerDescRsp::coordinator(tsn).encode();
                    self.build_zdo_reply_spinel(src_addr, ZDO_POWER_DESC_RSP, now_us, |_, buf| {
                        if buf.len() < rsp_bytes.len() {
                            return Err(ApsZclError::BufferTooSmall);
                        }
                        buf[..rsp_bytes.len()].copy_from_slice(&rsp_bytes);
                        Ok(rsp_bytes.len())
                    });
                    return Ok(Some((
                        HostEvent::ZdoRequestReplied {
                            src_addr,
                            cluster_id: ZDO_POWER_DESC_REQ,
                            tsn,
                        },
                        None,
                    )));
                }
            }
            Some(ZDO_SIMPLE_DESC_REQ) => {
                let (tsn, nwk_addr, endpoint) = parse_simple_desc_req(aps_payload)?;
                if nwk_addr == COORDINATOR_SHORT_ADDR {
                    self.build_zdo_reply_spinel(
                        src_addr,
                        ZDO_SIMPLE_DESC_RSP,
                        now_us,
                        |host, buf| {
                            if host.local_endpoints.is_empty() {
                                let (status, desc_bytes): (u8, &[u8]) = if endpoint == 1 {
                                    (ZDO_STATUS_SUCCESS, &SimpleDescriptor::COORDINATOR_EP1_BYTES)
                                } else {
                                    (ZDO_STATUS_INVALID_EP, &[])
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
                                    ZDO_STATUS_INVALID_EP,
                                    COORDINATOR_SHORT_ADDR,
                                    &[],
                                    buf,
                                )
                            }
                        },
                    );
                    return Ok(Some((
                        HostEvent::ZdoRequestReplied {
                            src_addr,
                            cluster_id: ZDO_SIMPLE_DESC_REQ,
                            tsn,
                        },
                        None,
                    )));
                }
            }
            Some(ZDO_MGMT_LQI_REQ) => {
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
                            .unwrap_or(0),
                        network_addr: n.short_addr,
                        flags1: (dev_type & 0x03) | ((rx_on & 0x03) << 2) | ((rel & 0x07) << 4),
                        flags2: permit_joining,
                        depth: 1,
                        lqi: n.lqi,
                    };
                    entry_count += 1;
                }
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
                    HostEvent::ZdoRequestReplied {
                        src_addr,
                        cluster_id: ZDO_MGMT_LQI_REQ,
                        tsn,
                    },
                    None,
                )));
            }
            Some(ZDO_MGMT_RTG_REQ) => {
                let (tsn, start_index) = parse_mgmt_rtg_req(aps_payload)?;
                let total_entries = self
                    .source_routes
                    .iter_primary()
                    .count()
                    .min(u8::MAX as usize) as u8;
                let start = usize::from(start_index);
                let mut entries = [MgmtRtgEntry {
                    destination_addr: 0,
                    status_and_flags: 0,
                    next_hop_addr: 0,
                }; MGMT_RTG_MAX_ENTRIES_PER_RSP];
                let mut entry_count = 0usize;
                for sr in self
                    .source_routes
                    .iter_primary()
                    .skip(start)
                    .take(MGMT_RTG_MAX_ENTRIES_PER_RSP)
                {
                    entries[entry_count] = MgmtRtgEntry {
                        destination_addr: sr.dst_addr,
                        status_and_flags: 0x00, // ACTIVE
                        next_hop_addr: *sr.relays.last().unwrap_or(&sr.dst_addr),
                    };
                    entry_count += 1;
                }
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
                    HostEvent::ZdoRequestReplied {
                        src_addr,
                        cluster_id: ZDO_MGMT_RTG_REQ,
                        tsn,
                    },
                    None,
                )));
            }
            _ => {}
        }

        Ok(None)
    }
}
