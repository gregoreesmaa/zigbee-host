//! TI Z-Stack Monitor and Test (MT) API (`SWRA198` Rev 1.178 / R1.19-2020, `specs/INDEX.md` #4):
//! - `mt_af` — §3.2 `MT_AF` (`AF_DATA_REQUEST*`, `AF_INCOMING_MSG(_EXT)`, `AF_DATA_CONFIRM`,
//!   `AF_INTER_PAN_CTL`).
//! - `mt_zdo` — §3.12 `MT_ZDO` (ZDO SREQ/AREQ translation, `ZDO_*_RSP`, `END_DEVICE_ANNCE_IND`,
//!   `LEAVE_IND`, `TC_DEV_IND`, `SRC_RTG_IND`, `PERMIT_JOIN_IND`).
//! - `mt_gp` — §3.14 `MT_GREENPOWER` (`GP_SEC_RSP`, `GP_NOTIFICATION`,
//!   `GP_COMMISSIONING_NOTIFICATION`, and GP key/replay table management).
//!
//! `MT_SYS` (§3.8), `MT_UTIL` (§3.10), and `MT_APP_CONFIG` (§3.13) orchestration remains in
//! [`crate::ncp`].

pub(crate) mod mt_af;
pub(crate) mod mt_gp;
pub(crate) mod mt_zdo;
