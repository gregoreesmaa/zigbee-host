//! Zigbee Green Power (ZGP) Basic Specification (`14-0563-19` v1.1.2, `specs/INDEX.md` #3):
//! - §A.1 Green Power Stub (cGP/dGP frame formats & RX processing) and §A.3 Proxy/Commissioning
//!   integration (`HostEvent::GreenPowerFrame` emission to `zigbee-ncp` GP Proxy).

use ieee802154_core::frame::{Addr, ParsedFrame};

use super::{HostError, HostEvent, RxApsMeta, ZigbeeHost, MAC_BROADCAST_ADDR};
use crate::green_power::{parse_gp_frame, GpError};
use crate::nwk::NwkError;

impl ZigbeeHost {
    /// Process an incoming Zigbee Green Power frame (`14-0563-19` §A.1.4–A.1.5).
    pub(in crate::host) fn handle_green_power_rx(
        &self,
        mac: &ParsedFrame<'_>,
    ) -> Result<(HostEvent, Option<RxApsMeta>), HostError> {
        let mac_src_ieee = match mac.prefix.src_addr {
            Addr::Extended(e) => Some(e),
            _ => None,
        };
        parse_gp_frame(mac.payload, mac_src_ieee).map_err(|e| match e {
            GpError::TooShort => HostError::Nwk(NwkError::TooShort),
            GpError::MissingMacSrcIeee => HostError::Nwk(NwkError::MissingSourceIeee),
            _ => HostError::Nwk(NwkError::InvalidFrameType(
                mac.payload.first().copied().unwrap_or(0),
            )),
        })?;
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
        return Ok((
            HostEvent::GreenPowerFrame {
                seq_num: mac.prefix.seq_num.unwrap_or(0),
                src_pan_id,
                src_addr_mode,
                src_addr,
                dst_pan_id,
                dst_addr_mode,
                dst_addr,
                gp_mpdu: mac.payload.to_vec(),
            },
            None,
        ));
    }
}
