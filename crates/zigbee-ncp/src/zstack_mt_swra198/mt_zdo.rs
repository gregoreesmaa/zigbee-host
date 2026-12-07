//! TI Z-Stack `MT_ZDO` Subsystem (`SWRA198` §3.12, `specs/INDEX.md` #4):
//! - Outbound ZDO SREQ -> OTA ZDO TX translation (`handle_send_zdo`).
//! - Typed `ZDO_*_RSP` (`0x4580..=0x45B8`) and `ZDO_MSG_CB_INCOMING` (`0x45FF`) AREQ emission.
//! - `END_DEVICE_ANNCE_IND`, `LEAVE_IND`, `TC_DEV_IND`, `SRC_RTG_IND`, `PERMIT_JOIN_IND`, and
//!   `MGMT_PERMIT_JOIN_RSP` AREQ helpers.

use alloc::vec::Vec;

use ieee802154_core::frame::MAX_PSDU_LEN;
use zigbee_host::{ApsDeliveryMode, ApsHeader, DeviceAnnce, RxApsMeta, ZigbeeHost, PROFILE_ZDO};
use zigbee_znp::{
    zdo_cmd, MtCmdType, MtFrameRef, MtSubsys, NvStore, ZdoLeaveInd, ZdoMsgCbIncomingRef,
    MAX_PAYLOAD_LEN,
};

use crate::ncp::{
    flush_host_spinel_into, FrameQueue, ZigbeeNcp, COORD_SHORT_ADDR, MAC_BROADCAST_ADDR,
    NWK_BROADCAST_ROUTERS, NWK_BROADCAST_RX_ON_IDLE, ZDO_DEVICE_ANNCE_CLUSTER,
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
            self.save_snapshot_now(now_us);
        }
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
        }
        let ind = self.server.build_zdo_leave_ind(&ZdoLeaveInd {
            src_addr: short_addr,
            ext_addr: ieee.to_le_bytes(),
            request: 0,
            remove: 0,
            rejoin: u8::from(rejoin),
        });
        self.push_znp_frame(&ind);
        if let Some(host) = self.host.as_mut() {
            let _ = host.take_addr_table_dirty();
        }
        self.save_snapshot_now(now_us);
    }

    /// Emit `ZDO_SRC_RTG_IND` (`SWRA198` §3.12.2.27) when a NWK Route Record is received.
    pub(crate) fn emit_zdo_src_rtg_ind(&mut self, src_addr: u16) {
        if let Some(sub) = self
            .host
            .as_ref()
            .and_then(|h| h.source_routes().build_subframe(src_addr))
        {
            let count = sub.relays.len().min((MAX_PAYLOAD_LEN - 3) / 2);
            let relays = sub.relays;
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
                    // TI Z-Stack MT omits leading SrcAddr for NWK/IEEE_ADDR_RSP
                    // and places `startindex` before `numassocdev` (bytes 11 & 12
                    // swapped relative to OTA ZDO).
                    self.push_znp_frame_with(
                        MtCmdType::Areq,
                        MtSubsys::Zdo,
                        cmd1,
                        zdo_body.len(),
                        |buf| {
                            if zdo_body.len() > buf.len() {
                                return None;
                            }
                            buf[..zdo_body.len()].copy_from_slice(zdo_body);
                            if zdo_body.len() >= 13 {
                                buf.swap(11, 12);
                            }
                            Some(zdo_body.len())
                        },
                    );
                } else {
                    let total = 2 + zdo_body.len();
                    self.push_znp_frame_with(MtCmdType::Areq, MtSubsys::Zdo, cmd1, total, |buf| {
                        if total > buf.len() {
                            return None;
                        }
                        buf[0..2].copy_from_slice(&src_addr.to_le_bytes());
                        buf[2..total].copy_from_slice(zdo_body);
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
            let cb = ZdoMsgCbIncomingRef {
                src_addr,
                was_broadcast,
                cluster_id,
                security_use: 1,
                seq_num,
                mac_dst_addr: COORD_SHORT_ADDR,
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

/// Translate an outbound `MT_ZDO` SREQ (`SWRA198` §3.12.1) into an OTA ZDO broadcast or unicast
/// frame via [`ZigbeeHost`].
#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_send_zdo(
    host: Option<&mut ZigbeeHost>,
    spinel_tx: &mut FrameQueue,
    use_ot_stream_raw_meta: bool,
    interpan_active: bool,
    fc_persist_blocked: bool,
    zdo_tsn: &mut u8,
    cluster_id: u16,
    payload: &[u8],
    now_us: u64,
) {
    let Some(host) = host else {
        return;
    };
    if fc_persist_blocked {
        return;
    }
    let mut leave_body = [0u8; 9];
    let (dst_short, body): (u16, &[u8]) = match cluster_id {
        // ZDO_NWK_ADDR_REQ (0x0000): MT payload is [IEEE(8), ReqType(1), StartIndex(1)]
        // with no leading DstAddr; broadcast to all rx-on-when-idle devices (0xFFFD).
        0x0000 => (NWK_BROADCAST_RX_ON_IDLE, payload),
        // ZDO_IEEE_ADDR_REQ (0x0001): MT payload starts with ShortAddr(2) which is
        // both the destination address and the first field of the OTA ZDO body.
        0x0001 => {
            if payload.len() < 2 {
                return;
            }
            (u16::from_le_bytes([payload[0], payload[1]]), payload)
        }
        // ZDO_BIND_REQ (0x0021) / ZDO_UNBIND_REQ (0x0022): ZNP MT pads DstAddress to
        // 8 B + DstEndpoint (1 B), whereas Zigbee PRO §2.4.3.2.2 group mode
        // (DstAddrMode == 0x01 at body[11]) carries only 2-byte GroupId (14 B total).
        0x0021 | 0x0022 => {
            if payload.len() >= 2 {
                let dst = u16::from_le_bytes([payload[0], payload[1]]);
                let mut body = &payload[2..];
                if body.len() >= 14 && body[11] == 0x01 {
                    body = &body[..14];
                }
                (dst, body)
            } else {
                (NWK_BROADCAST_ROUTERS, &[][..])
            }
        }
        // ZDO_MGMT_LEAVE_REQ (0x0034): TI ZNP payload is [DstAddr(2), DeviceAddress(8),
        // RemoveChildren_Rejoin(1)] where bit 0 = Rejoin and bit 1 = RemoveChildren.
        // Zigbee PRO §2.4.3.3.4 OTA flags place Rejoin in bit 7 and RemoveChildren in bit 6.
        0x0034 => {
            if payload.len() < 11 {
                return;
            }
            let dst = u16::from_le_bytes([payload[0], payload[1]]);
            leave_body[0..8].copy_from_slice(&payload[2..10]);
            let raw = payload[10];
            leave_body[8] = ((raw & 0x01) << 7) | ((raw & 0x02) << 5);
            (dst, &leave_body[..])
        }
        _ => {
            if payload.len() >= 2 {
                (u16::from_le_bytes([payload[0], payload[1]]), &payload[2..])
            } else {
                (NWK_BROADCAST_ROUTERS, &[][..])
            }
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
