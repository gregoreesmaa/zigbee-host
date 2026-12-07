//! Zigbee PRO Network Layer Broadcasts & BTT Helpers (`05-3474-23` §3.6.5, `specs/INDEX.md` #1):
//! - APS broadcast enqueueing, Permit-Join ZDO broadcast, and encrypted NWK broadcast Spinel builder.

use alloc::vec::Vec;

use ieee802154_core::frame::MAX_PSDU_LEN;

use crate::aps_zcl::{
    build_zdo_mgmt_permit_joining_req, ApsDeliveryMode, ApsHeader,
    ZDO_CLUSTER_MGMT_PERMIT_JOINING_REQ,
};
use crate::host::{HostError, ZigbeeHost, COORDINATOR_SHORT_ADDR, MAC_BROADCAST_ADDR};
use crate::nwk::{
    encrypt_nwk_frame_into, NwkAuxSecHeader, NwkDiscoverRoute, NwkFrameControl, NwkHeader,
    NWK_BROADCAST_ROUTERS,
};
use crate::storm_shaper::BroadcastTx;

impl ZigbeeHost {
    /// Enqueue an APS data broadcast frame through the StormShaper broadcast token bucket.
    pub fn enqueue_aps_broadcast(
        &mut self,
        dst_addr: u16,
        radius: u8,
        aps_payload: Vec<u8>,
    ) -> bool {
        self.shaper.enqueue_broadcast(BroadcastTx {
            dst_addr,
            is_nwk_command: false,
            radius,
            payload: aps_payload,
        })
    }

    /// Open or close Zigbee Permit-Join AND enqueue a rate-limited NWK broadcast (`0xFFFC`)
    /// carrying ZDO `Mgmt_Permit_Joining_req` (`0x0036`) through the StormShaper.
    ///
    /// Per Zigbee 3.0 / BDB `13-0402` §8.3, `duration_secs` is clamped to `254` (`0xFE`).
    pub fn enqueue_permit_join_broadcast(&mut self, duration_secs: u8, now_us: u64) -> bool {
        let clamped = duration_secs.min(254);
        self.permit_join(clamped, now_us);
        let tsn = self.shaper.alloc_zcl_tsn();
        let aps_cnt = self.shaper.alloc_aps_counter();
        let mut zdo_aps = ApsHeader::zdo(
            ApsDeliveryMode::Broadcast,
            ZDO_CLUSTER_MGMT_PERMIT_JOINING_REQ,
            aps_cnt,
            false,
        )
        .encode();
        zdo_aps.extend_from_slice(&build_zdo_mgmt_permit_joining_req(tsn, clamped, true));
        self.enqueue_aps_broadcast(NWK_BROADCAST_ROUTERS, 30, zdo_aps)
    }

    #[inline(never)]
    pub(in crate::host) fn build_broadcast_spinel_into(
        &mut self,
        bcast: &BroadcastTx,
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        let mut nwk_fcf = if bcast.is_nwk_command {
            NwkFrameControl::command_secured()
        } else {
            NwkFrameControl::data_secured()
        };
        nwk_fcf.discover_route = NwkDiscoverRoute::Suppress;
        let nwk_hdr = NwkHeader {
            frame_ctrl: nwk_fcf,
            dst_addr: bcast.dst_addr,
            src_addr: COORDINATOR_SHORT_ADDR,
            radius: if bcast.radius == 0 { 30 } else { bcast.radius },
            seq_num: self.alloc_nwk_seq(),
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(
            self.alloc_nwk_frame_counter()?,
            self.config.ext_addr,
            self.config.network_key_seq_num,
        );
        let mut nwk_buf = [0u8; MAX_PSDU_LEN];
        let nwk_len = encrypt_nwk_frame_into(
            &nwk_hdr,
            &aux,
            &bcast.payload,
            &self.nwk_cipher,
            &mut nwk_buf,
        )?;
        self.wrap_mac_data_spinel_into(MAC_BROADCAST_ADDR, false, &nwk_buf[..nwk_len], out)
    }
}
