//! Zigbee Cluster Library (ZCL) Specification (`07-5123-08` Rev 8, `specs/INDEX.md` #5):
//! - Chapter 2 (Foundation, §2.4 Command Frame Formats: Frame Control, TSN, `Disable Default
//!   Response`; §2.5 General Command Frames: Read/Report/Configure Reporting).
//! - Chapter 3 (General: §3.6 Groups, §3.8 On/Off, §3.10 Level Control) & Chapter 5 (Lighting:
//!   §5.2 Color Control) actuator helpers on [`ZigbeeHost`].
//!
//! Thin spec-documented host wrappers and re-exports over [`crate::aps_zcl`] and
//! [`crate::storm_shaper`] with zero duplicated codec logic.

#[allow(unused_imports)]
pub(in crate::host) use crate::aps_zcl::{
    AttributeReport, MoveToLevelWithOnOff, OnOffCmd, ReadAttributeStatusRecord, ReportingConfig,
    ZclDirection, ZclFrameType, ZclHeader, ZclValue, CLUSTER_COLOR_CONTROL, CLUSTER_GROUPS,
    CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF, ZCL_ATTR_ON_OFF, ZCL_CMD_COLOR_MOVE_TO_COLOR,
    ZCL_CMD_COLOR_MOVE_TO_COLOR_TEMPERATURE, ZCL_CMD_COLOR_MOVE_TO_HUE,
    ZCL_CMD_COLOR_MOVE_TO_HUE_AND_SATURATION, ZCL_CMD_COLOR_MOVE_TO_SATURATION,
    ZCL_CMD_LEVEL_MOVE_TO_LEVEL, ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF, ZCL_CMD_READ_ATTRIBUTES,
    ZCL_CMD_READ_ATTRIBUTES_RESPONSE, ZCL_STATUS_SUCCESS,
};
use crate::host::ZigbeeHost;
use crate::storm_shaper::CoalescedZclCmd;

impl ZigbeeHost {
    /// Register a Zigbee Group (`07-5123-08` §3.6) and its member short addresses for automatic
    /// burst coalescing.
    pub fn register_group(&mut self, group_id: u16, members: impl IntoIterator<Item = u16>) {
        self.shaper.register_group(group_id, members);
    }

    /// Record a light's known On/Off state (`07-5123-08` §3.8) for redundant command
    /// deduplication.
    pub fn update_light_state(&mut self, short_addr: u16, on: bool) {
        self.shaper.update_light_state(short_addr, on);
    }

    /// Record a light's known On/Off state (`07-5123-08` §3.8) with an explicit timestamp for
    /// TTL-bounded dedup.
    pub fn update_light_state_at(&mut self, short_addr: u16, on: bool, now_us: u64) {
        self.shaper.update_light_state_at(short_addr, on, now_us);
    }

    /// Evict a light's cached On/Off state so the next command is never deduplicated.
    pub fn invalidate_light_state(&mut self, short_addr: u16) {
        self.shaper.invalidate_light_state(short_addr);
    }

    /// Configure the deduplication state cache TTL in microseconds (`0` disables dedup).
    pub fn set_state_ttl_us(&mut self, ttl_us: u64) {
        self.shaper.set_state_ttl_us(ttl_us);
    }

    /// Enable or disable the optional post-Groupcast staggered unicast verification sweep.
    pub fn set_verification_sweep(&mut self, enabled: bool, delay_us: u64, stagger_us: u64) {
        self.shaper
            .set_verification_sweep(enabled, delay_us, stagger_us);
    }

    /// Return the number of unconfirmed post-Groupcast verification probes tracked by the shaper.
    pub fn pending_verifications(&self) -> usize {
        self.shaper.pending_verifications()
    }

    /// Report an observed On/Off state (`07-5123-08` §3.8) for `short_addr`, resolving any
    /// pending Groupcast verification (or enqueuing a corrective unicast retry on mismatch).
    pub fn confirm_light_state(&mut self, short_addr: u16, actual_on: bool, now_us: u64) {
        self.shaper
            .confirm_light_state(short_addr, actual_on, now_us);
    }

    /// High-level API: command a light's `OnOff` cluster (`07-5123-08` §3.8) through the storm
    /// shaper & coalescer.
    pub fn command_light_on_off(&mut self, short_addr: u16, on: bool, now_us: u64) -> bool {
        self.shaper.enqueue_light_on_off(short_addr, on, now_us)
    }

    /// High-level API: command a light's Level (`0x0008`, §3.10) or Color (`0x0300`, §5.2)
    /// cluster through the StormShaper full-group coalescer.
    pub fn command_light_zcl(
        &mut self,
        short_addr: u16,
        src_ep: u8,
        cmd: CoalescedZclCmd,
        now_us: u64,
    ) -> bool {
        self.shaper
            .enqueue_light_zcl(short_addr, src_ep, cmd, now_us)
    }
}
