//! Zigbee Base Device Behavior (BDB) Touchlink / Inter-PAN Commissioning
//! (`13-0402-13` §8.7–8.8 & `07-5123-08` Ch 13, `specs/INDEX.md` #2 / #5):
//! - Unencrypted Inter-PAN stub NWK + APS RX handling.
//! - Outbound Inter-PAN Spinel `StreamRaw` frame builder.

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameError, FrameType, FrameVersion,
    ParsedFrame, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{Iid, SpinelCmd, SpinelHeader, SpinelProp};

use crate::aps_zcl::{ApsDeliveryMode, ApsFrameType, ApsHeader, ApsZclError};
use crate::host::{
    HostError, HostEvent, RxApsMeta, ZigbeeHost, COORDINATOR_SHORT_ADDR, MAC_BROADCAST_ADDR,
};
use crate::nwk::NWK_INTERPAN_FCF;

impl ZigbeeHost {
    /// Process an incoming Inter-PAN / Touchlink frame (`13-0402-13` §8.7–8.8).
    pub(in crate::host) fn handle_interpan_rx(
        &self,
        mac: &ParsedFrame<'_>,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        // 13-0402-13 §8.7–8.8 & IEEE 802.15.4 unicast filtering: drop Inter-PAN frames
        // addressed to a different device's IEEE or short address rather than delivering to Z2M.
        let dst_is_for_us = match mac.prefix.dst_addr {
            Addr::Extended(ieee) => ieee == self.config.ext_addr,
            Addr::Short(short) => {
                matches!(
                    mac.prefix.dst_pan_id,
                    Some(p) if p == self.config.pan_id || p == MAC_BROADCAST_ADDR
                ) && (short == MAC_BROADCAST_ADDR || short == COORDINATOR_SHORT_ADDR)
            }
            Addr::None => false,
        };
        if !dst_is_for_us || mac.prefix.fcf.security_enabled {
            return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
        }
        let (aps, aps_len) = match ApsHeader::parse(&mac.payload[2..]) {
            Ok(parsed) => parsed,
            Err(ApsZclError::UnsupportedExtendedHeader) => {
                return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
            }
            Err(err) => return Err(HostError::ApsZcl(err)),
        };
        if aps.frame_type != ApsFrameType::InterPan {
            return Err(HostError::ApsZcl(ApsZclError::InvalidFrameType(
                aps.frame_type as u8,
            )));
        }
        let src_pan_id = mac
            .prefix
            .src_pan_id
            .or(mac.prefix.dst_pan_id)
            .unwrap_or(MAC_BROADCAST_ADDR);
        let (src_ieee, src_short) = match mac.prefix.src_addr {
            Addr::Extended(e) => (Some(e), None),
            Addr::Short(s) => (None, Some(s)),
            Addr::None => (None, None),
        };
        let was_broadcast = matches!(mac.prefix.dst_addr, Addr::Short(MAC_BROADCAST_ADDR))
            || matches!(
                aps.delivery_mode,
                ApsDeliveryMode::Broadcast | ApsDeliveryMode::Group
            );
        return Ok((
            HostEvent::InterPanFrame {
                src_pan_id,
                src_ieee,
                src_short,
                cluster_id: aps.cluster_id.unwrap_or(0),
                profile_id: aps.profile_id.unwrap_or(0),
                group_id: aps.group_id,
                was_broadcast,
                payload: mac.payload[2 + aps_len..].to_vec(),
            },
            None,
        ));
    }

    /// Encode an IEEE 802.15.4 Inter-PAN / Touchlink (`13-0402` §10.2.1) Data frame directly
    /// into a Spinel `IID 1` `PropValueSet(StreamRaw)` slice `out`, returning total bytes written.
    #[allow(clippy::too_many_arguments)]
    pub fn build_interpan_spinel_into(
        &mut self,
        dst_pan_id: u16,
        dst_addr_mode: u8,
        dst_addr: [u8; 8],
        cluster_id: u16,
        profile_id: u16,
        payload: &[u8],
        out: &mut [u8],
    ) -> Result<usize, HostError> {
        if out.len() < 3 {
            return Err(HostError::Frame(FrameError::BufferTooSmall));
        }

        let (mac_dst_mode, mac_dst_addr, ack_request, aps_delivery, group_id) = match dst_addr_mode
        {
            0x03 => (
                AddrMode::Extended,
                Addr::Extended(u64::from_le_bytes(dst_addr)),
                true,
                ApsDeliveryMode::Unicast,
                None,
            ),
            0x02 => {
                let short = u16::from_le_bytes([dst_addr[0], dst_addr[1]]);
                let is_unicast = short < 0xFFF8;
                (
                    AddrMode::Short,
                    Addr::Short(if is_unicast {
                        short
                    } else {
                        MAC_BROADCAST_ADDR
                    }),
                    is_unicast,
                    if is_unicast {
                        ApsDeliveryMode::Unicast
                    } else {
                        ApsDeliveryMode::Broadcast
                    },
                    None,
                )
            }
            0x01 => {
                let gid = u16::from_le_bytes([dst_addr[0], dst_addr[1]]);
                (
                    AddrMode::Short,
                    Addr::Short(MAC_BROADCAST_ADDR),
                    false,
                    ApsDeliveryMode::Group,
                    Some(gid),
                )
            }
            _ => (
                AddrMode::Short,
                Addr::Short(MAC_BROADCAST_ADDR),
                false,
                ApsDeliveryMode::Broadcast,
                None,
            ),
        };

        let aps = ApsHeader::interpan(aps_delivery, group_id, cluster_id, profile_id);
        let aps_len = aps.encoded_len();
        let mac_payload_len = NWK_INTERPAN_FCF.len() + aps_len + payload.len();
        if mac_payload_len > MAX_PSDU_LEN {
            return Err(HostError::Frame(FrameError::BufferTooSmall));
        }
        let mut mac_payload = [0u8; MAX_PSDU_LEN];
        mac_payload[..2].copy_from_slice(&NWK_INTERPAN_FCF);
        let written_aps = aps.try_encode_into(&mut mac_payload[2..])?;
        mac_payload[2 + written_aps..2 + written_aps + payload.len()].copy_from_slice(payload);

        let tid = self.alloc_spinel_tid();
        let mac_seq = self.alloc_mac_seq();
        let builder = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request,
                pan_id_compression: false,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: mac_dst_mode,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(mac_seq),
            dst_pan_id: Some(dst_pan_id),
            dst_addr: mac_dst_addr,
            src_pan_id: Some(self.config.pan_id),
            src_addr: Addr::Extended(self.config.ext_addr),
            aux_security: None,
            header_ies: &[],
            payload: &mac_payload[..mac_payload_len],
        };
        let psdu_len = build_frame(&builder, &mut out[3..])?;
        out[0] = SpinelHeader::new(Iid::Zigbee, tid).to_byte();
        out[1] = SpinelCmd::PropValueSet as u8;
        out[2] = SpinelProp::StreamRaw.to_u32() as u8;
        Ok(3 + psdu_len)
    }
}
