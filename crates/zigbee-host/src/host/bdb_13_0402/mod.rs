//! Zigbee Base Device Behavior (BDB) Specification (`13-0402-13` v1.0, `specs/INDEX.md` #2):
//! - `sec8_touchlink` — §8.7–8.8 Touchlink / Inter-PAN commissioning frames (with `07-5123` Ch 13).
//! - `sec10_tclk` — §10.1–10.3 Install Codes & Trust Center Link Key (TCLK) exchange
//!   (`Request-Key`, `Transport-Key(TCLK)`, `Verify-Key`, `Confirm-Key`, `tclk_cipher_cache`,
//!   and `tclk_diag`).

pub(in crate::host) mod sec10_tclk;
pub(in crate::host) mod sec8_touchlink;
