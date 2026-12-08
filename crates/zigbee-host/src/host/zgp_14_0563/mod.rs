//! Zigbee Green Power (ZGP) Basic Specification (`14-0563-19` v1.1.2, `specs/INDEX.md` #3):
//! - §A.1.5.1.1 (p. 44) cGP stub RX filtering (ApplicationID, Direction == FromZgpd, duplicate drop)
//! - §A.3.6.1.2 / §A.3.6.1.2.1 (p. 182–184) unsecured `gpDuplicateTimeout` (2 s) duplicate filter
//! - §A.3 Proxy/Commissioning integration (`HostEvent::GreenPowerFrame` emission to `zigbee-ncp`)

use ieee802154_core::frame::{Addr, FrameType, ParsedFrame};

use super::{HostError, HostEvent, RxApsMeta, ZigbeeHost, MAC_BROADCAST_ADDR};
use crate::green_power::{
    parse_gp_frame, GpAppId, GpDirection, GpError, GpFrameType, GpSecurityLevel,
};
use crate::nwk::NwkError;

impl ZigbeeHost {
    /// Process an incoming Zigbee Green Power frame (`14-0563-19` §A.1.4–A.1.5, §A.3.6.1.2).
    pub(in crate::host) fn handle_green_power_rx(
        &mut self,
        mac: &ParsedFrame<'_>,
        now_us: u64,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        if mac.prefix.fcf.security_enabled {
            return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
        }
        let mac_src_ieee = match mac.prefix.src_addr {
            Addr::Extended(e) => Some(e),
            _ => None,
        };
        let gp = match parse_gp_frame(mac.payload, mac_src_ieee) {
            Ok(gp) => gp,
            Err(GpError::InvalidNwkFrameControl(_)) => {
                return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
            }
            Err(GpError::TooShort) => return Err(HostError::Nwk(NwkError::TooShort)),
            Err(GpError::MissingMacSrcIeee) => {
                return Err(HostError::Nwk(NwkError::MissingSourceIeee));
            }
            Err(_) => {
                return Err(HostError::Nwk(NwkError::InvalidFrameType(
                    mac.payload.first().copied().unwrap_or(0),
                )));
            }
        };
        // 14-0563-19 §A.1.5.1.1 (p. 44): silently drop frames with Direction = 0b1 (ToZgpd),
        // AutoCommissioning && RxAfterTx, reserved dGP stub command IDs (>= 0xF0), or invalid
        // Data GPDF addressing (SrcID 0 / >=0xFFFF_FFF9, IEEE 0 / u64::MAX, Endpoint 0xF1..=0xFE).
        if gp.direction != GpDirection::FromZgpd || (gp.auto_commissioning && gp.rx_after_tx) {
            return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
        }
        if gp.frame_type == GpFrameType::Data {
            match gp.app_id {
                GpAppId::SrcId => {
                    if gp.src_id.is_none_or(|id| id == 0 || id >= 0xFFFF_FFF9) {
                        return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                    }
                }
                GpAppId::Ieee => {
                    if gp.src_ieee.is_none_or(|ieee| ieee == 0 || ieee == u64::MAX)
                        || gp.endpoint.is_some_and(|ep| matches!(ep, 0xF1..=0xFE))
                    {
                        return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
                    }
                }
            }
        }
        if gp.security_level != GpSecurityLevel::Encrypted4ByteFc4ByteMic && gp.command_id >= 0xF0 {
            return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
        }
        let seq_num = mac.prefix.seq_num.unwrap_or(0);
        // 14-0563-19 §A.1.5.1.1 (p. 44), §A.3.6.1.2 (p. 182–183), §A.3.6.1.2.1 (p. 184):
        // Filter duplicate unsecured (SecurityLevel = 0b00) GPDFs within gpDuplicateTimeout (2 s).
        if self.gp_dup.check_unsecured_frame(&gp, seq_num, now_us) {
            return Ok((HostEvent::IgnoredMacFrame(FrameType::Data), None));
        }
        let (src_addr_mode, src_addr) = match mac.prefix.src_addr {
            Addr::None => (0x00, [0u8; 8]),
            Addr::Short(s) => {
                let mut a = [0u8; 8];
                a[..2].copy_from_slice(&s.to_le_bytes());
                (0x02, a)
            }
            Addr::Extended(e) => (0x03, e.to_le_bytes()),
        };
        let (dst_addr_mode, dst_addr) = match mac.prefix.dst_addr {
            Addr::None => (0x00, [0u8; 8]),
            Addr::Short(s) => {
                let mut a = [0u8; 8];
                a[..2].copy_from_slice(&s.to_le_bytes());
                (0x02, a)
            }
            Addr::Extended(e) => (0x03, e.to_le_bytes()),
        };
        let dst_pan_id = mac.prefix.dst_pan_id.unwrap_or(MAC_BROADCAST_ADDR);
        let src_pan_id = mac.prefix.src_pan_id.unwrap_or(dst_pan_id);
        Ok((
            HostEvent::GreenPowerFrame {
                seq_num,
                src_pan_id,
                src_addr_mode,
                src_addr,
                dst_pan_id,
                dst_addr_mode,
                dst_addr,
                gp_mpdu: mac.payload.to_vec(),
            },
            None,
        ))
    }
}
