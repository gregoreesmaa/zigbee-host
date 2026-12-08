//! TI Z-Stack `MT_ZDO` Subsystem (`SWRA198` §3.12, `specs/INDEX.md` #4):
//! - Outbound ZDO SREQ -> OTA ZDO TX translation (`handle_send_zdo`).
//! - Typed `ZDO_*_RSP` (`0x4580..=0x45B8`) and `ZDO_MSG_CB_INCOMING` (`0x45FF`) AREQ emission.
//! - `END_DEVICE_ANNCE_IND`, `LEAVE_IND`, `TC_DEV_IND`, `SRC_RTG_IND`, `PERMIT_JOIN_IND`, and
//!   `MGMT_PERMIT_JOIN_RSP` AREQ helpers.

use alloc::vec::Vec;

use ieee802154_core::frame::MAX_PSDU_LEN;
use zigbee_host::{
    ApsDeliveryMode, ApsHeader, DeviceAnnce, DeviceType, RxApsMeta, ZigbeeHost, PROFILE_ZDO,
};
use zigbee_znp::{
    zdo_cmd, MtCmdType, MtFrameRef, MtSubsys, NvStore, ZdoLeaveInd, ZdoMsgCbIncomingRef, ZnpStatus,
    MAX_PAYLOAD_LEN,
};

use crate::ncp::{
    first_channel_from_mask, flush_host_spinel_into, FrameQueue, ZigbeeNcp, COORD_SHORT_ADDR,
    MAC_BROADCAST_ADDR, NWK_BROADCAST_RX_ON_IDLE, ZDO_DEVICE_ANNCE_CLUSTER,
};

impl<N: NvStore> ZigbeeNcp<N> {
    /// Emit `ZDO_PERMIT_JOIN_IND` (`SWRA198` §3.12.2.28).
    pub(crate) fn push_zdo_permit_join_ind(&mut self, duration: u8) {
        let payload = [duration];
        self.push_znp_frame_ref(MtFrameRef::areq(
            MtSubsys::Zdo,
            zdo_cmd::PERMIT_JOIN_IND,
            &payload,
        ));
    }

    /// Emit `ZDO_MGMT_PERMIT_JOIN_RSP` (`SWRA198` §3.12.2.21).
    pub(crate) fn push_zdo_mgmt_permit_join_rsp(&mut self, src_addr: u16, status: u8) {
        let s = src_addr.to_le_bytes();
        let payload = [s[0], s[1], status];
        self.push_znp_frame_ref(MtFrameRef::areq(
            MtSubsys::Zdo,
            zdo_cmd::MGMT_PERMIT_JOIN_RSP,
            &payload,
        ));
    }

    /// Emit `ZDO_TC_DEV_IND` (`SWRA198` §3.12.2.30) after synchronizing the address table.
    pub(crate) fn push_zdo_tc_dev_ind(
        &mut self,
        src_nwk_addr: u16,
        ext_addr: [u8; 8],
        parent_addr: u16,
    ) {
        self.register_device_addr_synced(ext_addr, src_nwk_addr);
        let mut payload = [0u8; 12];
        payload[0..2].copy_from_slice(&src_nwk_addr.to_le_bytes());
        payload[2..10].copy_from_slice(&ext_addr);
        payload[10..12].copy_from_slice(&parent_addr.to_le_bytes());
        self.push_znp_frame_ref(MtFrameRef::areq(
            MtSubsys::Zdo,
            zdo_cmd::TC_DEV_IND,
            &payload,
        ));
    }

    /// Emit `ZDO_END_DEVICE_ANNCE_IND` (`SWRA198` §3.12.2.25) after synchronizing the address table.
    pub(crate) fn push_zdo_end_device_annce_ind(
        &mut self,
        src_addr: u16,
        nwk_addr: u16,
        ieee_addr: [u8; 8],
        capabilities: u8,
    ) {
        self.register_device_addr_synced(ieee_addr, nwk_addr);
        let mut payload = [0u8; 13];
        payload[0..2].copy_from_slice(&src_addr.to_le_bytes());
        payload[2..4].copy_from_slice(&nwk_addr.to_le_bytes());
        payload[4..12].copy_from_slice(&ieee_addr);
        payload[12] = capabilities;
        self.push_znp_frame_ref(MtFrameRef::areq(
            MtSubsys::Zdo,
            zdo_cmd::END_DEVICE_ANNCE_IND,
            &payload,
        ));
    }

    /// Emit `ZDO_END_DEVICE_ANNCE_IND` + optional `ZDO_MSG_CB_INCOMING` (`0x0013`) and persist
    /// the host snapshot if the address table changed.
    pub(crate) fn emit_zdo_device_announced(&mut self, annce: &DeviceAnnce, now_us: u64) {
        self.push_zdo_end_device_annce_ind(
            annce.nwk_addr,
            annce.nwk_addr,
            annce.ieee_addr.to_le_bytes(),
            annce.capability,
        );
        // Record real Z-Stack nodeRelation (`SWRA198` pp. 128–129):
        // 0x05 = neighbor (FFD router), 0x02 = child_rfd_rx_idle, 0x01 = child_rfd (sleepy).
        let node_relation = if annce.is_ffd() {
            0x05
        } else if (annce.capability & 0x08) != 0 {
            0x02
        } else {
            0x01
        };
        self.server
            .set_assoc_node_relation(annce.nwk_addr, node_relation);

        // Also emit ZDO_MSG_CB_INCOMING if the host registered for 0x0013.
        if self.server.has_zdo_callback(ZDO_DEVICE_ANNCE_CLUSTER) {
            let mut zdo_data = [0u8; 11];
            zdo_data[0..2].copy_from_slice(&annce.nwk_addr.to_le_bytes());
            zdo_data[2..10].copy_from_slice(&annce.ieee_addr.to_le_bytes());
            zdo_data[10] = annce.capability;
            let cb = ZdoMsgCbIncomingRef {
                src_addr: annce.nwk_addr,
                was_broadcast: 1,
                cluster_id: ZDO_DEVICE_ANNCE_CLUSTER,
                security_use: 1,
                seq_num: annce.tsn,
                mac_dst_addr: MAC_BROADCAST_ADDR,
                data: &zdo_data,
            };
            let mut buf = [0u8; 20];
            if let Ok(len) = cb.encode_payload_into(&mut buf) {
                self.push_znp_frame_ref(MtFrameRef::areq(
                    MtSubsys::Zdo,
                    zdo_cmd::MSG_CB_INCOMING,
                    &buf[..len],
                ));
            }
        }
        if self
            .host
            .as_deref_mut()
            .is_some_and(ZigbeeHost::take_addr_table_dirty)
        {
            let _ = now_us;
            self.snapshot_dirty = true;
        }
    }

    /// Emit `ZDO_MSG_CB_INCOMING (0x45FF)` (`SWRA198` §3.12.2.31 p. 201) for a coordinator-handled
    /// ZDO request (`Node_Desc_req`, `Match_Desc_req`, etc.) if the host registered that cluster ID.
    pub(crate) fn emit_zdo_request_cb_incoming(
        &mut self,
        src_addr: u16,
        cluster_id: u16,
        tsn: u8,
        aps_meta: Option<&zigbee_host::RxApsMeta>,
    ) {
        if !self.server.has_zdo_callback(cluster_id) {
            return;
        }
        let (was_broadcast, mac_dst_addr, data): (u8, u16, &[u8]) = match aps_meta {
            Some(m) => {
                let zdo_body = if m.raw_zcl.len() > 1 {
                    &m.raw_zcl[1..]
                } else {
                    &[]
                };
                (
                    u8::from(m.was_broadcast),
                    if m.was_broadcast {
                        MAC_BROADCAST_ADDR
                    } else {
                        COORD_SHORT_ADDR
                    },
                    zdo_body,
                )
            }
            None => (0, COORD_SHORT_ADDR, &[]),
        };
        let cb = ZdoMsgCbIncomingRef {
            src_addr,
            was_broadcast,
            cluster_id,
            security_use: 1,
            seq_num: tsn,
            mac_dst_addr,
            data,
        };
        self.push_znp_frame_with(
            MtCmdType::Areq,
            MtSubsys::Zdo,
            zdo_cmd::MSG_CB_INCOMING,
            MAX_PAYLOAD_LEN,
            |buf| cb.encode_payload_into(buf).ok(),
        );
    }

    /// Emit `ZDO_LEAVE_IND` (`SWRA198` §3.12.2.29), purge group membership when not rejoining,
    /// and persist the host snapshot.
    pub(crate) fn emit_zdo_leave_ind(
        &mut self,
        short_addr: u16,
        ieee: u64,
        rejoin: bool,
        now_us: u64,
    ) {
        if !rejoin {
            self.remove_from_all_groups(short_addr);
            self.server.remove_assoc_short_addr(short_addr);
        }
        let (request, remove_children) = self
            .host
            .as_deref()
            .map_or((false, false), ZigbeeHost::last_device_left_flags);
        let ind = self.server.build_zdo_leave_ind(&ZdoLeaveInd {
            src_addr: short_addr,
            ext_addr: ieee.to_le_bytes(),
            request: u8::from(request),
            remove: u8::from(remove_children),
            rejoin: u8::from(rejoin),
        });
        self.push_znp_frame(&ind);
        if self
            .host
            .as_deref_mut()
            .is_some_and(ZigbeeHost::take_addr_table_dirty)
        {
            self.save_snapshot_ota(now_us);
        }
    }

    /// Emit `ZDO_SRC_RTG_IND` (`SWRA198` §3.12.2.27) when a NWK Route Record is received.
    pub(crate) fn emit_zdo_src_rtg_ind(&mut self, src_addr: u16) {
        let mut relays = [0u16; zigbee_host::MAX_SOURCE_ROUTE_HOPS];
        let count = match self
            .host
            .as_ref()
            .and_then(|h| h.source_routes().get_relays(src_addr))
        {
            Some(slice) => {
                let n = slice.len().min(relays.len()).min((MAX_PAYLOAD_LEN - 3) / 2);
                relays[..n].copy_from_slice(&slice[..n]);
                n
            }
            None => return,
        };
        self.push_znp_frame_with(
            MtCmdType::Areq,
            MtSubsys::Zdo,
            zdo_cmd::SRC_RTG_IND,
            3 + count * 2,
            |buf| {
                buf[0..2].copy_from_slice(&src_addr.to_le_bytes());
                buf[2] = count as u8;
                let mut pos = 3;
                for &hop in &relays[..count] {
                    buf[pos..pos + 2].copy_from_slice(&hop.to_le_bytes());
                    pos += 2;
                }
                Some(pos)
            },
        );
    }

    /// Emit typed MT `ZDO_*_RSP` (`0x4580..=0x45B8`) and optional `ZDO_MSG_CB_INCOMING`
    /// (`0x45FF`) AREQ frames for an incoming ZDO response on endpoint 0.
    pub(crate) fn emit_zdo_incoming_rsp(
        &mut self,
        src_addr: u16,
        cluster_id: u16,
        payload: &[u8],
        aps_meta: Option<&RxApsMeta>,
    ) {
        // 1. Emit typed MT ZDO response AREQ (0x4580..=0x45B8) for remote
        //    0x80xx ZDO responses. `zigbee-herdsman`'s `zStackAdapter.sendZdo()`
        //    waits on these typed AREQs rather than `ZDO_MSG_CB_INCOMING`.
        if payload.len() >= 2 {
            if let Some(cmd1) = zdo_rsp_cluster_to_mt_cmd1(cluster_id) {
                let zdo_body = &payload[1..];
                if matches!(cmd1, zdo_cmd::NWK_ADDR_RSP | zdo_cmd::IEEE_ADDR_RSP) {
                    // TI Z-Stack MT omits leading SrcAddr for NWK/IEEE_ADDR_RSP,
                    // mandates a 13-byte minimum payload (SWRA198 §3.12.2.1–3.12.2.2,
                    // pp. 165–166), and places `startindex` before `numassocdev`
                    // (bytes 11 & 12 swapped relative to OTA ZDO).
                    let out_len = zdo_body.len().max(13);
                    self.push_znp_frame_with(
                        MtCmdType::Areq,
                        MtSubsys::Zdo,
                        cmd1,
                        out_len,
                        |buf| {
                            if out_len > buf.len() {
                                return None;
                            }
                            if zdo_body.len() < 12 {
                                buf[..zdo_body.len()].copy_from_slice(zdo_body);
                                buf[zdo_body.len()..13].fill(0);
                            } else if zdo_body.len() == 12 {
                                buf[..11].copy_from_slice(&zdo_body[..11]);
                                buf[11] = 0; // StartIndex
                                buf[12] = 0; // NumAssocDev (0 entries present in 12-byte body)
                            } else {
                                buf[..zdo_body.len()].copy_from_slice(zdo_body);
                                buf.swap(11, 12);
                                let max_entries =
                                    ((out_len - 13) / 2).min(usize::from(u8::MAX)) as u8;
                                buf[12] = buf[12].min(max_entries);
                            }
                            Some(out_len)
                        },
                    );
                } else {
                    let min_len: usize = match cmd1 {
                        zdo_cmd::NODE_DESC_RSP => 18,
                        zdo_cmd::POWER_DESC_RSP => 7,
                        zdo_cmd::SIMPLE_DESC_RSP
                        | zdo_cmd::ACTIVE_EP_RSP
                        | zdo_cmd::MATCH_DESC_RSP
                        | zdo_cmd::COMPLEX_DESC_RSP
                        | zdo_cmd::USER_DESC_RSP
                        | zdo_cmd::MGMT_NWK_DISC_RSP
                        | zdo_cmd::MGMT_LQI_RSP
                        | zdo_cmd::MGMT_RTG_RSP
                        | zdo_cmd::MGMT_BIND_RSP => 6,
                        zdo_cmd::MGMT_NWK_UPDATE_NOTIFY => 12,
                        zdo_cmd::SERVER_DISC_RSP | zdo_cmd::USER_DESC_CONF => 5,
                        _ => 3,
                    };
                    let body_end = 2 + zdo_body.len();
                    let total = body_end.max(min_len);
                    self.push_znp_frame_with(MtCmdType::Areq, MtSubsys::Zdo, cmd1, total, |buf| {
                        if total > buf.len() {
                            return None;
                        }
                        buf[0..2].copy_from_slice(&src_addr.to_le_bytes());
                        buf[2..body_end].copy_from_slice(zdo_body);
                        if body_end < total {
                            buf[body_end..total].fill(0);
                        }
                        Some(total)
                    });
                }
            }
        }

        // 2. Also emit ZDO_MSG_CB_INCOMING (0x45FF) when the host registered
        //    a callback for this cluster (matching TI Z-Stack behavior).
        if self.server.has_zdo_callback(cluster_id) {
            let (seq_num, data): (u8, &[u8]) = if let Some((&seq, rest)) = payload.split_first() {
                (seq, rest)
            } else {
                (0, &[])
            };
            let was_broadcast = aps_meta.map_or(0, |m| u8::from(m.was_broadcast));
            let mac_dst_addr = if was_broadcast != 0 {
                MAC_BROADCAST_ADDR
            } else {
                COORD_SHORT_ADDR
            };
            let cb = ZdoMsgCbIncomingRef {
                src_addr,
                was_broadcast,
                cluster_id,
                security_use: 1,
                seq_num,
                mac_dst_addr,
                data,
            };
            self.push_znp_frame_with(
                MtCmdType::Areq,
                MtSubsys::Zdo,
                zdo_cmd::MSG_CB_INCOMING,
                MAX_PAYLOAD_LEN,
                |buf| cb.encode_payload_into(buf).ok(),
            );
        }
    }
}

/// Outcome of [`handle_send_zdo`].
pub(crate) enum SendZdoOutcome {
    /// Answered locally with a typed MT `ZDO_*_RSP` AREQ `(cmd1, payload)` (no RF TX).
    LocalRsp(u8, Vec<u8>),
    /// Enqueued an OTA ZDO frame over RF (with optional newly-bumped `nwkUpdateId` and
    /// optional deferred 9 s channel switch target from `ZDO_MGMT_NWK_UPDATE_REQ` `0xFE`).
    SentRf {
        bumped_nwk_update_id: Option<u8>,
        scheduled_channel_switch: Option<u8>,
    },
    /// Handled locally without transmitting an RF frame (e.g., `ZDO_MGMT_NWK_UPDATE_REQ`
    /// `0xFE`/`0xFF` addressed unicast to the local coordinator).
    Handled {
        bumped_nwk_update_id: Option<u8>,
        scheduled_channel_switch: Option<u8>,
    },
    /// Dropped (no host, FC persist blocked, or malformed payload).
    None,
}

/// Translate an outbound `MT_ZDO` SREQ (`SWRA198` §3.12.1) into either a local coordinator
/// typed MT `ZDO_*_RSP` AREQ (when targeting `0x0000` / coordinator IEEE) or an OTA ZDO
/// broadcast/unicast frame via [`ZigbeeHost`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_send_zdo(
    host: Option<&mut ZigbeeHost>,
    spinel_tx: &mut FrameQueue,
    use_ot_stream_raw_meta: bool,
    interpan_active: bool,
    fc_persist_blocked: bool,
    coord_ieee: u64,
    zdo_tsn: &mut u8,
    cluster_id: u16,
    payload: &[u8],
    now_us: u64,
) -> SendZdoOutcome {
    // 1. Intercept local coordinator (0x0000 / coord_ieee) ZDO queries so Z2M Network Map
    //    and coordinator discovery are answered locally with typed MT AREQs instead of
    //    transmitting over RF to self (SWRA198 §3.12.1.1–3.12.1.2, §3.12.1.17–3.12.1.19).
    match cluster_id {
        // ZDO_NWK_ADDR_REQ (0x0000): [IEEE(8), ReqType(1), StartIndex(1)]
        0x0000 if payload.len() >= 10 => {
            let req_ieee = u64::from_le_bytes([
                payload[0], payload[1], payload[2], payload[3], payload[4], payload[5], payload[6],
                payload[7],
            ]);
            if req_ieee == coord_ieee {
                let rsp = build_local_addr_rsp(
                    host.as_deref(),
                    coord_ieee,
                    COORD_SHORT_ADDR,
                    payload[8],
                    payload[9],
                );
                return SendZdoOutcome::LocalRsp(zdo_cmd::NWK_ADDR_RSP, rsp);
            }
            if let Some(h) = host.as_deref() {
                let child_short = h
                    .ieee_to_short(req_ieee)
                    .filter(|&s| {
                        h.neighbors()
                            .get(s)
                            .is_some_and(|n| n.device_type == DeviceType::EndDevice)
                    })
                    .or_else(|| {
                        h.neighbors()
                            .iter()
                            .find(|n| {
                                n.device_type == DeviceType::EndDevice
                                    && n.ext_addr == Some(req_ieee)
                            })
                            .map(|n| n.short_addr)
                    });
                if let Some(short) = child_short {
                    let rsp =
                        build_local_addr_rsp(Some(h), req_ieee, short, payload[8], payload[9]);
                    return SendZdoOutcome::LocalRsp(zdo_cmd::NWK_ADDR_RSP, rsp);
                }
            }
        }
        // ZDO_IEEE_ADDR_REQ (0x0001): [ShortAddr(2), ReqType(1), StartIndex(1)]
        0x0001 if payload.len() >= 4 => {
            let short_addr = u16::from_le_bytes([payload[0], payload[1]]);
            if short_addr == COORD_SHORT_ADDR {
                let rsp = build_local_addr_rsp(
                    host.as_deref(),
                    coord_ieee,
                    COORD_SHORT_ADDR,
                    payload[2],
                    payload[3],
                );
                return SendZdoOutcome::LocalRsp(zdo_cmd::IEEE_ADDR_RSP, rsp);
            }
            if let Some(h) = host.as_deref() {
                if let Some(child_ieee) = h
                    .neighbors()
                    .get(short_addr)
                    .filter(|n| n.device_type == DeviceType::EndDevice)
                    .and_then(|n| n.ext_addr.or_else(|| h.short_to_ieee(short_addr)))
                {
                    let rsp = build_local_addr_rsp(
                        Some(h),
                        child_ieee,
                        short_addr,
                        payload[2],
                        payload[3],
                    );
                    return SendZdoOutcome::LocalRsp(zdo_cmd::IEEE_ADDR_RSP, rsp);
                }
            }
        }
        // ZDO_BIND_REQ (0x0021) / ZDO_UNBIND_REQ (0x0022): [DstAddr(2), ...]
        0x0021 | 0x0022 if payload.len() >= 16 => {
            let dst_addr = u16::from_le_bytes([payload[0], payload[1]]);
            if dst_addr == COORD_SHORT_ADDR {
                let rsp_cmd = if cluster_id == 0x0021 {
                    zdo_cmd::BIND_RSP
                } else {
                    zdo_cmd::UNBIND_RSP
                };
                // 0x84 = ZDO_STATUS_NOT_SUPPORTED (coordinator has no local binding table).
                return SendZdoOutcome::LocalRsp(rsp_cmd, alloc::vec![0x00, 0x00, 0x84]);
            }
        }
        // ZDO_MGMT_LQI_REQ (0x0031): [DstAddr(2), StartIndex(1)]
        0x0031 if payload.len() >= 3 => {
            let dst_addr = u16::from_le_bytes([payload[0], payload[1]]);
            if dst_addr == COORD_SHORT_ADDR {
                let rsp = build_local_mgmt_lqi_rsp(host.as_deref(), payload[2]);
                return SendZdoOutcome::LocalRsp(zdo_cmd::MGMT_LQI_RSP, rsp);
            }
        }
        // ZDO_MGMT_RTG_REQ (0x0032): [DstAddr(2), StartIndex(1)]
        0x0032 if payload.len() >= 3 => {
            let dst_addr = u16::from_le_bytes([payload[0], payload[1]]);
            if dst_addr == COORD_SHORT_ADDR {
                let rsp = build_local_mgmt_rtg_rsp(host.as_deref(), payload[2]);
                return SendZdoOutcome::LocalRsp(zdo_cmd::MGMT_RTG_RSP, rsp);
            }
        }
        // ZDO_MGMT_BIND_REQ (0x0033): [DstAddr(2), StartIndex(1)]
        0x0033 if payload.len() >= 3 => {
            let dst_addr = u16::from_le_bytes([payload[0], payload[1]]);
            if dst_addr == COORD_SHORT_ADDR {
                let rsp = alloc::vec![
                    0x00,
                    0x00,
                    ZnpStatus::Success.as_u8(),
                    0x00,
                    payload[2],
                    0x00,
                ];
                return SendZdoOutcome::LocalRsp(zdo_cmd::MGMT_BIND_RSP, rsp);
            }
        }
        // ZDO_MGMT_LEAVE_REQ (0x0034): [DstAddr(2), DeviceAddress(8), RemoveChildren_Rejoin(1)]
        0x0034 if payload.len() >= 11 => {
            let dst_addr = u16::from_le_bytes([payload[0], payload[1]]);
            if dst_addr == COORD_SHORT_ADDR {
                let device_ieee = u64::from_le_bytes([
                    payload[2], payload[3], payload[4], payload[5], payload[6], payload[7],
                    payload[8], payload[9],
                ]);
                let raw = payload[10];
                let rejoin = (raw & 0x01) != 0;
                let remove_children = (raw & 0x02) != 0;
                let status = if let Some(host) = host {
                    if device_ieee != 0 && device_ieee != coord_ieee {
                        if let Some(child_short) = host
                            .ieee_to_short(device_ieee)
                            .filter(|&s| s != COORD_SHORT_ADDR && s < 0xFFF8)
                        {
                            if fc_persist_blocked {
                                ZnpStatus::Failure.as_u8()
                            } else {
                                match host.build_encrypted_nwk_leave_request_spinel(
                                    child_short,
                                    device_ieee,
                                    remove_children,
                                    rejoin,
                                ) {
                                    Ok(frame) => {
                                        host.enqueue_indirect_or_immediate_for_ieee(
                                            device_ieee,
                                            child_short,
                                            frame,
                                            now_us,
                                        );
                                        if !interpan_active {
                                            flush_host_spinel_into(
                                                Some(host),
                                                spinel_tx,
                                                use_ot_stream_raw_meta,
                                                now_us,
                                            );
                                        }
                                        ZnpStatus::Success.as_u8()
                                    }
                                    Err(_) => ZnpStatus::Failure.as_u8(),
                                }
                            }
                        } else {
                            0x81 // ZDO_STATUS_DEVICE_NOT_FOUND
                        }
                    } else {
                        0x81 // ZDO_STATUS_DEVICE_NOT_FOUND
                    }
                } else {
                    0x81 // ZDO_STATUS_DEVICE_NOT_FOUND
                };
                return SendZdoOutcome::LocalRsp(
                    zdo_cmd::MGMT_LEAVE_RSP,
                    alloc::vec![0x00, 0x00, status],
                );
            }
        }
        // ZDO_MGMT_NWK_UPDATE_REQ (0x0038): [DstAddr(2), DstAddrMode(1), ChannelMask(4),
        // ScanDuration(1), ScanCount(1), NwkManagerAddr(2)]
        0x0038 if payload.len() >= 11 => {
            let raw_dst = u16::from_le_bytes([payload[0], payload[1]]);
            let dst_addr_mode = payload[2];
            if raw_dst == COORD_SHORT_ADDR && dst_addr_mode != 0xFF {
                let scan_duration = payload[7];
                match scan_duration {
                    0x00..=0x05 => {
                        return SendZdoOutcome::LocalRsp(
                            zdo_cmd::MGMT_NWK_UPDATE_NOTIFY,
                            alloc::vec![0x00, 0x00, 0x84, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                        );
                    }
                    0xFE => {
                        let channel_mask =
                            u32::from_le_bytes([payload[3], payload[4], payload[5], payload[6]]);
                        if (channel_mask & !0x07FFF800) != 0 || channel_mask.count_ones() != 1 {
                            return SendZdoOutcome::LocalRsp(
                                zdo_cmd::MGMT_NWK_UPDATE_NOTIFY,
                                alloc::vec![0x00, 0x00, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                            );
                        }
                        let scheduled_channel_switch = first_channel_from_mask(channel_mask);
                        let bumped_nwk_update_id = host.map(ZigbeeHost::bump_nwk_update_id);
                        return SendZdoOutcome::Handled {
                            bumped_nwk_update_id,
                            scheduled_channel_switch,
                        };
                    }
                    0xFF => {
                        let bumped_nwk_update_id = host.map(ZigbeeHost::bump_nwk_update_id);
                        return SendZdoOutcome::Handled {
                            bumped_nwk_update_id,
                            scheduled_channel_switch: None,
                        };
                    }
                    _ => {
                        return SendZdoOutcome::LocalRsp(
                            zdo_cmd::MGMT_NWK_UPDATE_NOTIFY,
                            alloc::vec![0x00, 0x00, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                        );
                    }
                }
            }
        }
        _ => {}
    }

    let Some(host) = host else {
        return SendZdoOutcome::None;
    };
    if fc_persist_blocked {
        return SendZdoOutcome::None;
    }
    let mut leave_body = [0u8; 9];
    let mut nwk_upd_body = [0u8; 8];
    let mut bumped_nwk_update_id: Option<u8> = None;
    let mut scheduled_channel_switch: Option<u8> = None;
    let (dst_short, body): (u16, &[u8]) = match cluster_id {
        // ZDO_NWK_ADDR_REQ (0x0000): MT payload is [IEEE(8), ReqType(1), StartIndex(1)]
        // with no leading DstAddr; broadcast to all rx-on-when-idle devices (0xFFFD).
        0x0000 => {
            if payload.len() < 10 {
                return SendZdoOutcome::None;
            }
            (NWK_BROADCAST_RX_ON_IDLE, payload)
        }
        // ZDO_IEEE_ADDR_REQ (0x0001): MT payload starts with ShortAddr(2) which is
        // both the destination address and the first field of the OTA ZDO body.
        0x0001 => {
            if payload.len() < 4 {
                return SendZdoOutcome::None;
            }
            (u16::from_le_bytes([payload[0], payload[1]]), payload)
        }
        // ZDO_BIND_REQ (0x0021) / ZDO_UNBIND_REQ (0x0022): ZNP MT pads DstAddress to
        // 8 B + DstEndpoint (1 B), whereas Zigbee PRO §2.4.3.2.2 group mode
        // (DstAddrMode == 0x01 at body[11]) carries only 2-byte GroupId (14 B total),
        // and IEEE mode (DstAddrMode == 0x03) carries 8-byte IEEE + 1-byte Ep (21 B total).
        0x0021 | 0x0022 => {
            if payload.len() < 16 {
                return SendZdoOutcome::None;
            }
            let dst = u16::from_le_bytes([payload[0], payload[1]]);
            let mut body = &payload[2..];
            match body[11] {
                0x01 => {
                    if body.len() < 14 {
                        return SendZdoOutcome::None;
                    }
                    body = &body[..14];
                }
                0x03 => {
                    if body.len() < 21 {
                        return SendZdoOutcome::None;
                    }
                    body = &body[..21];
                }
                _ => return SendZdoOutcome::None,
            }
            (dst, body)
        }
        // ZDO_MGMT_LEAVE_REQ (0x0034): TI ZNP payload is [DstAddr(2), DeviceAddress(8),
        // RemoveChildren_Rejoin(1)] where bit 0 = Rejoin and bit 1 = RemoveChildren.
        // Zigbee PRO §2.4.3.3.4 OTA flags place Rejoin in bit 7 and RemoveChildren in bit 6.
        0x0034 => {
            if payload.len() < 11 {
                return SendZdoOutcome::None;
            }
            let dst = u16::from_le_bytes([payload[0], payload[1]]);
            leave_body[0..8].copy_from_slice(&payload[2..10]);
            let raw = payload[10];
            leave_body[8] = ((raw & 0x01) << 7) | ((raw & 0x02) << 5);
            (dst, &leave_body[..])
        }
        // ZDO_MGMT_NWK_UPDATE_REQ (MT 0x2537 -> OTA cluster 0x0038, Zigbee R23.1 §2.4.3.3.9):
        // MT payload: [DstAddr(2), DstAddrMode(1), ChannelMask(4), ScanDuration(1),
        //              ScanCount(1), NwkManagerAddr(2)]
        // OTA body:   [ScanChannels(4), ScanDuration(1), (ScanCount | nwkUpdateId | nwkUpdateId+NwkManagerAddr)]
        0x0038 => {
            if payload.len() < 11 {
                return SendZdoOutcome::None;
            }
            let raw_dst = u16::from_le_bytes([payload[0], payload[1]]);
            let dst_addr_mode = payload[2];
            let dst = if dst_addr_mode == 0xFF && raw_dst < 0xFFF8 {
                NWK_BROADCAST_RX_ON_IDLE
            } else {
                raw_dst
            };
            nwk_upd_body[0..4].copy_from_slice(&payload[3..7]); // ScanChannels
            let scan_duration = payload[7];
            nwk_upd_body[4] = scan_duration;
            let body_len = match scan_duration {
                0x00..=0x05 => {
                    nwk_upd_body[5] = payload[8]; // ScanCount
                    6
                }
                0xFE => {
                    let channel_mask =
                        u32::from_le_bytes([payload[3], payload[4], payload[5], payload[6]]);
                    if (channel_mask & !0x07FF_F800) != 0 || channel_mask.count_ones() != 1 {
                        return SendZdoOutcome::None;
                    }
                    if dst >= 0xFFF8 {
                        scheduled_channel_switch = first_channel_from_mask(channel_mask);
                    }
                    let new_id = host.bump_nwk_update_id();
                    bumped_nwk_update_id = Some(new_id);
                    nwk_upd_body[5] = new_id;
                    6
                }
                0xFF => {
                    let new_id = host.bump_nwk_update_id();
                    bumped_nwk_update_id = Some(new_id);
                    nwk_upd_body[5] = new_id;
                    nwk_upd_body[6..8].copy_from_slice(&payload[9..11]); // NwkManagerAddr
                    8
                }
                _ => return SendZdoOutcome::None,
            };
            (dst, &nwk_upd_body[..body_len])
        }
        _ => {
            if payload.len() < 2 {
                return SendZdoOutcome::None;
            }
            (u16::from_le_bytes([payload[0], payload[1]]), &payload[2..])
        }
    };
    let tsn = *zdo_tsn;
    *zdo_tsn = zdo_tsn.wrapping_add(1);

    if dst_short >= 0xFFF8 {
        let aps_counter = host.alloc_aps_counter();
        let aps = ApsHeader::zdo(ApsDeliveryMode::Broadcast, cluster_id, aps_counter, false);
        let mut aps_buf = [0u8; MAX_PSDU_LEN];
        let hdr_len = aps.encode_into(&mut aps_buf);
        let total = hdr_len + 1 + body.len();
        if total <= MAX_PSDU_LEN {
            aps_buf[hdr_len] = tsn;
            aps_buf[hdr_len + 1..total].copy_from_slice(body);
            let _ = host.enqueue_aps_broadcast(dst_short, 30, aps_buf[..total].to_vec());
        }
    } else {
        let mut ota_zdo = Vec::with_capacity(1 + body.len());
        ota_zdo.push(tsn);
        ota_zdo.extend_from_slice(body);
        let _ = host.enqueue_unicast(dst_short, 0, 0, cluster_id, PROFILE_ZDO, ota_zdo);
    }
    if !interpan_active {
        flush_host_spinel_into(Some(host), spinel_tx, use_ot_stream_raw_meta, now_us);
    }
    SendZdoOutcome::SentRf {
        bumped_nwk_update_id,
        scheduled_channel_switch,
    }
}

/// Build local coordinator `ZDO_NWK_ADDR_RSP` (`0x4580`) or `ZDO_IEEE_ADDR_RSP` (`0x4581`)
/// payload (`SWRA198` §3.12.2.1–3.12.2.2, pp. 165–166: 13-byte minimum, `startindex` at [11],
/// `numassocdev` at [12]).
fn build_local_addr_rsp(
    host: Option<&ZigbeeHost>,
    target_ieee: u64,
    target_short: u16,
    req_type: u8,
    start_index: u8,
) -> Vec<u8> {
    if req_type > 0x01 {
        let mut out = Vec::with_capacity(13);
        out.push(0x80); // ZDO_STATUS_INV_REQUESTTYPE
        out.extend_from_slice(&target_ieee.to_le_bytes());
        out.extend_from_slice(&target_short.to_le_bytes());
        out.push(0x00); // StartIndex
        out.push(0x00); // NumAssocDev
        return out;
    }
    if req_type == 0x01 && target_short == COORD_SHORT_ADDR {
        if let Some(host) = host {
            let mut out = Vec::with_capacity(13 + 35 * 2);
            out.push(ZnpStatus::Success.as_u8());
            out.extend_from_slice(&target_ieee.to_le_bytes());
            out.extend_from_slice(&target_short.to_le_bytes());
            out.push(start_index);
            out.push(0); // NumAssocDev placeholder
            let mut count = 0u8;
            for n in host
                .neighbors()
                .iter()
                .filter(|n| n.device_type == zigbee_host::DeviceType::EndDevice)
                .skip(usize::from(start_index))
                .take(35)
            {
                out.extend_from_slice(&n.short_addr.to_le_bytes());
                count += 1;
            }
            out[12] = count;
            return out;
        }
    }
    let mut out = Vec::with_capacity(13);
    out.push(ZnpStatus::Success.as_u8());
    out.extend_from_slice(&target_ieee.to_le_bytes());
    out.extend_from_slice(&target_short.to_le_bytes());
    out.push(0x00); // StartIndex
    out.push(0x00); // NumAssocDev
    out
}

/// Build local coordinator `ZDO_MGMT_LQI_RSP` (`0x45B1`, `SWRA198` §3.12.2.16, pp. 177–178).
fn build_local_mgmt_lqi_rsp(host: Option<&ZigbeeHost>, start_index: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + 3 * 22);
    out.extend_from_slice(&COORD_SHORT_ADDR.to_le_bytes());
    out.push(ZnpStatus::Success.as_u8());
    if let Some(host) = host {
        let total = host.neighbors().len().min(usize::from(u8::MAX)) as u8;
        out.push(total);
        out.push(start_index);
        let count_pos = out.len();
        out.push(0);
        let mut count = 0u8;
        let ext_pan = host.config().extended_pan_id.to_le_bytes();
        for n in host
            .neighbors()
            .iter()
            .skip(usize::from(start_index))
            .take(3)
        {
            let dev_type: u8 = match n.device_type {
                DeviceType::Coordinator => 0x00,
                DeviceType::Router => 0x01,
                DeviceType::EndDevice => 0x02,
            };
            let rx_on: u8 = if host.is_sleepy_direct_neighbor(n.short_addr) {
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
            let ext_addr = n
                .ext_addr
                .or_else(|| host.short_to_ieee(n.short_addr))
                .unwrap_or(u64::MAX);
            out.extend_from_slice(&ext_pan);
            out.extend_from_slice(&ext_addr.to_le_bytes());
            out.extend_from_slice(&n.short_addr.to_le_bytes());
            out.push((dev_type & 0x03) | ((rx_on & 0x03) << 2) | ((rel & 0x07) << 4));
            out.push(permit_joining);
            out.push(1); // depth
            out.push(n.lqi);
            count += 1;
        }
        out[count_pos] = count;
    } else {
        out.extend_from_slice(&[0x00, start_index, 0x00]);
    }
    out
}

/// Build local coordinator `ZDO_MGMT_RTG_RSP` (`0x45B2`, `SWRA198` §3.12.2.17, pp. 178–179).
fn build_local_mgmt_rtg_rsp(host: Option<&ZigbeeHost>, start_index: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + 15 * 5);
    out.extend_from_slice(&COORD_SHORT_ADDR.to_le_bytes());
    out.push(ZnpStatus::Success.as_u8());
    if let Some(host) = host {
        let total = host
            .source_routes()
            .iter_primary()
            .count()
            .min(usize::from(u8::MAX)) as u8;
        out.push(total);
        out.push(start_index);
        let count_pos = out.len();
        out.push(0);
        let mut count = 0u8;
        for sr in host
            .source_routes()
            .iter_primary()
            .skip(usize::from(start_index))
            .take(15)
        {
            let next_hop = *sr.relays.last().unwrap_or(&sr.dst_addr);
            out.extend_from_slice(&sr.dst_addr.to_le_bytes());
            out.push(0x00); // Active
            out.extend_from_slice(&next_hop.to_le_bytes());
            count += 1;
        }
        out[count_pos] = count;
    } else {
        out.extend_from_slice(&[0x00, start_index, 0x00]);
    }
    out
}

/// Map a Zigbee ZDO response cluster ID (`0x80xx`) to its typed TI Z-Stack MT
/// `ZDO` (`0x45`) AREQ `cmd1`, or `None` if the cluster has no typed MT AREQ.
pub(crate) const fn zdo_rsp_cluster_to_mt_cmd1(cluster_id: u16) -> Option<u8> {
    match cluster_id {
        0x8000 => Some(zdo_cmd::NWK_ADDR_RSP),
        0x8001 => Some(zdo_cmd::IEEE_ADDR_RSP),
        0x8002 => Some(zdo_cmd::NODE_DESC_RSP),
        0x8003 => Some(zdo_cmd::POWER_DESC_RSP),
        0x8004 => Some(zdo_cmd::SIMPLE_DESC_RSP),
        0x8005 => Some(zdo_cmd::ACTIVE_EP_RSP),
        0x8006 => Some(zdo_cmd::MATCH_DESC_RSP),
        0x8010 => Some(zdo_cmd::COMPLEX_DESC_RSP),
        0x8011 => Some(zdo_cmd::USER_DESC_RSP),
        0x8014 => Some(zdo_cmd::USER_DESC_CONF),
        0x8015 => Some(zdo_cmd::SERVER_DISC_RSP),
        0x8020 => Some(zdo_cmd::END_DEVICE_BIND_RSP),
        0x8021 => Some(zdo_cmd::BIND_RSP),
        0x8022 => Some(zdo_cmd::UNBIND_RSP),
        0x8030 => Some(zdo_cmd::MGMT_NWK_DISC_RSP),
        0x8031 => Some(zdo_cmd::MGMT_LQI_RSP),
        0x8032 => Some(zdo_cmd::MGMT_RTG_RSP),
        0x8033 => Some(zdo_cmd::MGMT_BIND_RSP),
        0x8034 => Some(zdo_cmd::MGMT_LEAVE_RSP),
        0x8035 => Some(zdo_cmd::MGMT_DIRECT_JOIN_RSP),
        0x8036 => Some(zdo_cmd::MGMT_PERMIT_JOIN_RSP),
        0x8038 => Some(zdo_cmd::MGMT_NWK_UPDATE_NOTIFY),
        _ => None,
    }
}
