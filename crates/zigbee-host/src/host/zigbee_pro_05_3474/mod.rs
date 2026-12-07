//! Zigbee PRO Specification (`05-3474-23` Rev 23.1, `specs/INDEX.md` #1):
//! - `ch2_aps` — §2.2 APS Sub-Layer & §2.4–2.5 ZDP / ZDO (`zdp_zdo`).
//! - `ch3_nwk` — §3.2–3.4 NWK Frames/Commands/Leave/Rejoin, §3.6.3 `routing`, §3.6.5 `broadcast`,
//!   and §3.6.11 `child_aging`.
//! - `ch4_security` — §4.3–4.7 NWK/APS Security, `Update-Device`, `Tunnel-Data`,
//!   and `Transport-Key` (NWK).
//! - `annex_d_mac` — Annex D + IEEE 802.15.4 MAC Association, Beacons, Data Request,
//!   and Indirect TX queue.

pub(in crate::host) mod annex_d_mac;
pub(in crate::host) mod ch2_aps;
pub(in crate::host) mod ch3_nwk;
pub(in crate::host) mod ch4_security;
