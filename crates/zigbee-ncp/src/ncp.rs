//! Core `ZigbeeNcp<N: NvStore>` state machine wiring `ZnpServer` ↔ `ZigbeeHost`.
//!
//! Z-Stack MT (`SWRA198` §3) subsystem handlers live under [`crate::zstack_mt_swra198`]:
//! - `mt_af` (§3.2 `MT_AF`)
//! - `mt_zdo` (§3.12 `MT_ZDO`)
//! - `mt_gp` (§3.14 `MT_GREENPOWER`)

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use ieee802154_core::frame::MAX_PSDU_LEN;
use ieee802154_core::spinel::{
    decode_spinel_frame, decode_stream_raw_rx, decode_uint21, encode_spinel_frame, Iid, SpinelCmd,
    SpinelFrame, SpinelHeader, SpinelProp, SPINEL_MD_FLAG_BAD_FCS, SPINEL_MD_FLAG_TX,
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};
use zigbee_host::green_power::GpReplayTable;
use zigbee_host::security::ZIGBEE_ALLIANCE_09_KEY;
use zigbee_host::{
    decode_snapshot, derive_domain_key, encode_snapshot, ApsDeliveryMode, ApsHeader,
    CoalescedZclCmd, GpAppId, GpKeySnapshotEntry, GpReplaySnapshotEntry, HostError, HostEvent,
    LocalEndpointDesc, RxApsMeta, UpdateDeviceStatus, ZigbeeHost, ZigbeeHostConfig,
    CLUSTER_COLOR_CONTROL, CLUSTER_LEVEL_CONTROL, LINK_STATUS_JITTER_US, MAC_ASSOC_STATUS_SUCCESS,
    NWK_CMD_ROUTE_RECORD, PROFILE_ZDO, SNAPSHOT_FC_SAFETY_JUMP, ZCL_CMD_COLOR_MOVE_TO_COLOR,
    ZCL_CMD_COLOR_MOVE_TO_COLOR_TEMPERATURE, ZCL_CMD_COLOR_MOVE_TO_HUE_AND_SATURATION,
    ZCL_CMD_LEVEL_MOVE_TO_LEVEL, ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
};
use zigbee_znp::nv::{
    EX_ADDRMGR, EX_APS_KEY_DATA_TABLE, EX_DEVICE_LIST, EX_LEGACY_ZNP, EX_NWK_SEC_MATERIAL_TABLE,
    EX_TCLK_TABLE, NV_APS_LINK_KEY_TABLE, NV_NIB, NV_NWKKEY, NV_NWK_ACTIVE_KEY_INFO,
    NV_OSAL_SUB_ID, NV_PRECFGKEY, NV_SYS_ID_OSAL, NV_SYS_ID_ZSTACK, NV_TCLK_SEED,
};
use zigbee_znp::{
    af_cmd, app_cnf_cmd, bdb_mode, gp_cmd, sys_cmd, zdo_cmd, MtCmdType, MtFrame, MtFrameDecoder,
    MtFrameRef, MtSubsys, NvStore, SysNvKeyReq, SysNvReadReq, SysOsalNvLengthReq,
    SysOsalNvReadExtReq, SysOsalNvReadReq, UtilAssocFindDeviceRsp, ZnpActionRef, ZnpServer,
    ZnpStatus, MAX_PAYLOAD_LEN,
};

use crate::zstack_mt_swra198::mt_af::handle_send_af_data;
use crate::zstack_mt_swra198::mt_gp::{GpKeyEntry, GpKeyId, MAX_GP_KEYS};
use crate::zstack_mt_swra198::mt_zdo::{handle_send_zdo, SendZdoOutcome};

/// Default fallback 128-bit Zigbee network key when the host forms a network
/// without first writing `NV_PRECFGKEY` and no `tclk_seed` was supplied.
const FALLBACK_NETWORK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];

/// Coordinator short address (`0x0000`).
pub(crate) const COORD_SHORT_ADDR: u16 = 0x0000;
/// IEEE 802.15.4 MAC broadcast short address (`0xFFFF`).
pub(crate) const MAC_BROADCAST_ADDR: u16 = 0xFFFF;
/// Zigbee NWK broadcast to all rx-on-when-idle devices (`0xFFFD`).
pub(crate) const NWK_BROADCAST_RX_ON_IDLE: u16 = 0xFFFD;
/// Zigbee ZDO Device_annce cluster ID (`0x0013`).
pub(crate) const ZDO_DEVICE_ANNCE_CLUSTER: u16 = 0x0013;

/// Internal NV storage key for persisting [`CoordinatorSnapshot`].
const NV_SYS_ID_INTERNAL: u8 = 0xFE;
const NV_ITEM_HOST_SNAPSHOT: u16 = 0x0001;
const NV_SUB_HOST_SNAPSHOT: u16 = 0x0000;
/// Internal NV item ID for persisting hot NWK/APS outgoing frame counters (8 bytes:
/// `outgoing_nwk_fc: u32 LE || outgoing_aps_fc: u32 LE`) under `NV_SYS_ID_INTERNAL = 0xFE`,
/// `sub_id = 0x0000`.
pub const NV_ITEM_HOST_FC: u16 = 0x0003;
const NV_SUB_HOST_FC: u16 = 0x0000;

/// Step interval for persisting [`NV_ITEM_HOST_FC`] (strictly less than
/// [`FC_PERSIST_HARD_LIMIT`]).
const FC_PERSIST_STEP: u32 = 512;
/// Hard ceiling for unpersisted frame counter delta before blocking TX.
/// Leaves 64-frame single-tick burst headroom below [`SNAPSHOT_FC_SAFETY_JUMP`] (1024)
/// so no single-tick burst starting below the block threshold can cross
/// `persisted_fc + SNAPSHOT_FC_SAFETY_JUMP`.
const FC_PERSIST_HARD_LIMIT: u32 = SNAPSHOT_FC_SAFETY_JUMP - 64;
const _: () = assert!(
    FC_PERSIST_STEP < FC_PERSIST_HARD_LIMIT && FC_PERSIST_HARD_LIMIT < SNAPSHOT_FC_SAFETY_JUMP
);

/// Periodic dirty-snapshot flush interval in [`ZigbeeNcp::tick`] (60 seconds).
const SNAPSHOT_FLUSH_INTERVAL_US: u64 = 60_000_000;
/// Periodic RX frame-counter-only snapshot flush interval in [`ZigbeeNcp::tick`] (30 minutes).
const RX_FC_SNAPSHOT_FLUSH_INTERVAL_US: u64 = 1_800_000_000;
/// Minimum cooldown between OTA-triggered snapshot writes (5 seconds); earlier OTA triggers
/// defer via `snapshot_dirty = true` to avoid flash wear bursts.
const OTA_SNAPSHOT_COOLDOWN_US: u64 = 5_000_000;
/// Backoff interval after an NV write failure on snapshot or FC persistence (5 seconds) so
/// flash errors never hammer NVS on every `tick()`.
const NV_FAIL_BACKOFF_US: u64 = 5_000_000;
/// Delay after coordinator network start before sending the one-shot post-boot Many-to-One
/// Route Request (`MTORR`) so routers report their `Route Record`s (2 seconds).
const BOOT_MTORR_DELAY_US: u64 = 2_000_000;

/// OpenThread `SPINEL_STATUS_RESET__*` range (`112..=120`).
const SPINEL_STATUS_RESET_MIN: u32 = 112;
const SPINEL_STATUS_RESET_MAX: u32 = 120;

/// Default LQI reported on `AF_INCOMING_MSG` when bare-PSDU Spinel RX has no metadata.
const DEFAULT_LINK_QUALITY: u8 = 200;
/// Maximum number of queued install codes buffered before network formation.
const MAX_PENDING_INSTALL_CODES: usize = 32;
/// Maximum time an async `PendingAfConfirm` entry may remain unresolved before
/// expiring with `AF_DATA_CONFIRM(ZnpStatus::ApsNoAck)` (15 seconds).
const PENDING_AF_CONFIRM_TIMEOUT_US: u64 = 15_000_000;
/// Maximum number of Zigbee groups tracked in `group_members`.
const MAX_GROUPS: usize = 64;

/// Flat byte-arena queue storing variable-length frames with zero per-frame heap allocations
/// in steady state.
pub(crate) struct FrameQueue {
    buf: Vec<u8>,
    lens: Vec<u16>,
}

impl FrameQueue {
    const fn new() -> Self {
        Self {
            buf: Vec::new(),
            lens: Vec::new(),
        }
    }

    fn clear(&mut self) {
        self.buf.as_mut_slice().zeroize();
        self.buf.clear();
        self.lens.clear();
    }

    fn push_slice(&mut self, slice: &[u8]) {
        if let Ok(len) = u16::try_from(slice.len()) {
            self.buf.extend_from_slice(slice);
            self.lens.push(len);
        }
    }

    fn push_with(&mut self, max_len: usize, f: impl FnOnce(&mut [u8]) -> Option<usize>) {
        struct TruncateGuard<'a> {
            buf: &'a mut Vec<u8>,
            target: usize,
        }
        impl Drop for TruncateGuard<'_> {
            fn drop(&mut self) {
                self.buf.truncate(self.target);
            }
        }

        let start = self.buf.len();
        self.buf.resize(start + max_len, 0);
        let mut guard = TruncateGuard {
            buf: &mut self.buf,
            target: start,
        };
        if let Some(written) = f(&mut guard.buf[start..start + max_len]) {
            let clamped = written.min(max_len);
            if let Ok(len_u16) = u16::try_from(clamped) {
                guard.target = start + clamped;
                drop(guard);
                self.lens.push(len_u16);
                return;
            }
        }
        drop(guard);
    }

    fn drain_with(&mut self, mut f: impl FnMut(&[u8])) {
        struct ClearGuard<'a>(&'a mut FrameQueue);
        impl Drop for ClearGuard<'_> {
            fn drop(&mut self) {
                self.0.clear();
            }
        }

        let guard = ClearGuard(self);
        let mut offset = 0usize;
        for &len in &guard.0.lens {
            let end = offset + usize::from(len);
            f(&guard.0.buf[offset..end]);
            offset = end;
        }
        drop(guard);
    }

    fn drain_to_vecs(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::with_capacity(self.lens.len());
        self.drain_with(|frame| out.push(frame.to_vec()));
        out
    }
}

impl Drop for FrameQueue {
    fn drop(&mut self) {
        self.buf.as_mut_slice().zeroize();
    }
}

/// Server actions deferred until `ZnpServer::handle_frame_ref_with_addr_lookup`
/// releases its mutable borrow of `self.server`, preserving SRSP-before-AREQ wire order.
enum DeferredServerAction {
    FormNetwork {
        channel_mask: u32,
        pan_id: u16,
        extended_pan_id: [u8; 8],
        network_key: Option<Zeroizing<[u8; 16]>>,
    },
    StartNetworkSteering,
    PermitJoin {
        dst_addr: u16,
        duration: u8,
        tc_significance: u8,
    },
    SetTxPower {
        dbm: i8,
    },
    InterPanCtl {
        cmd: u8,
        channel: Option<u8>,
    },
    SoftReset {
        clear_config: bool,
        clear_state: bool,
    },
}

/// Owned byte buffer whose contents are zeroized on drop (`no_std` + `alloc`
/// compatible without requiring the `zeroize/alloc` feature).
struct ZeroizedBytes(Vec<u8>);

impl Drop for ZeroizedBytes {
    fn drop(&mut self) {
        self.0.as_mut_slice().zeroize();
    }
}

/// Pending async `AF_DATA_CONFIRM` (`SWRA198` §3.2.2.1) for a unicast `AF_DATA_REQUEST*`
/// with `AF_ACK_REQUEST (0x10)` set, resolved on APS ACK (`0x00`) or retry exhaustion (`0xB7`).
#[derive(Clone, Copy)]
struct PendingAfConfirm {
    dst_addr: u16,
    aps_counter: u8,
    src_endpoint: u8,
    trans_id: u8,
    enqueued_at_us: u64,
}

/// Complete onboard Zigbee 3.0 Network Co-Processor bridging Z-Stack 3.x.0 ZNP
/// serial MT frames to OpenThread Multi-IID Spinel (`IID 1`) radio frames.
pub struct ZigbeeNcp<N: NvStore> {
    pub(crate) server: ZnpServer<N>,
    decoder: MtFrameDecoder,
    pub(crate) host: Option<Box<ZigbeeHost>>,
    coordinator_ieee: u64,
    tclk_seed: Option<[u8; 32]>,
    znp_tx: FrameQueue,
    spinel_tx: FrameQueue,
    permit_join_was_open: bool,
    pending_install_codes: Vec<(u8, u64, ZeroizedBytes)>,
    use_ot_stream_raw_meta: bool,
    tx_power_dbm: Option<i8>,
    pub(crate) snapshot_dirty: bool,
    pub(crate) rx_fc_snapshot_dirty: bool,
    last_snapshot_save_us: u64,
    last_saved_snapshot_hash: Option<u64>,
    snapshot_fail_until_us: Option<u64>,
    snapshot_write_blocked: bool,
    fc_fail_until_us: Option<u64>,
    fc_needs_reconcile: bool,
    last_tick_us: u64,
    boot_mtorr_due_us: Option<u64>,
    pending_channel_switch: Option<(u8, u64)>,
    persisted_nwk_fc: u32,
    persisted_aps_fc: u32,
    assoc_device_ieee: BTreeMap<u16, u64>,
    group_members: BTreeMap<u16, Vec<u16>>,
    non_ep1_group_members: BTreeMap<u16, Vec<(u16, u8)>>,
    non_ep1_overflowed: bool,
    group_member_ieee: BTreeMap<u16, u64>,
    spinel_tid: u8,
    zdo_tsn: u8,
    init_nwk_fc: u32,
    init_aps_fc: u32,
    pub(crate) gp_replay: Option<Box<GpReplayTable>>,
    pub(crate) gp_keys: Vec<GpKeyEntry>,
    pub(crate) gp_commissioning_until_us: Option<u64>,
    pub(crate) gp_commissioning_exit_on_pairing: bool,
    pub(crate) gp_unverified_dedup: Vec<(GpAppId, u64, u8, u32, u64)>,
    pending_af_confirms: Vec<PendingAfConfirm>,
}

impl<N: NvStore> Drop for ZigbeeNcp<N> {
    fn drop(&mut self) {
        if let Some(ref mut seed) = self.tclk_seed {
            seed.zeroize();
        }
    }
}

impl<N: NvStore> ZigbeeNcp<N> {
    /// Construct a heap-allocated [`ZigbeeNcp`] to minimize stack usage on embedded targets.
    #[inline(never)]
    pub fn new_boxed(nv: N, coordinator_ieee: u64, tclk_seed: Option<[u8; 32]>) -> Box<Self> {
        Box::new(Self::new(nv, coordinator_ieee, tclk_seed))
    }

    /// Construct a new `ZigbeeNcp` with the given NV backend, coordinator 64-bit
    /// IEEE address, and optional 32-byte CSPRNG seed for per-device TCLKs.
    pub fn new(nv: N, coordinator_ieee: u64, tclk_seed: Option<[u8; 32]>) -> Self {
        let mut server = ZnpServer::new(nv, coordinator_ieee.to_le_bytes());
        server.set_use_external_addr_mgr(true);
        Self {
            server,
            decoder: MtFrameDecoder::new(),
            host: None,
            coordinator_ieee,
            tclk_seed,
            znp_tx: FrameQueue::new(),
            spinel_tx: FrameQueue::new(),
            permit_join_was_open: false,
            pending_install_codes: Vec::new(),
            use_ot_stream_raw_meta: false,
            tx_power_dbm: None,
            snapshot_dirty: false,
            rx_fc_snapshot_dirty: false,
            last_snapshot_save_us: 0,
            last_saved_snapshot_hash: None,
            snapshot_fail_until_us: None,
            snapshot_write_blocked: false,
            fc_fail_until_us: None,
            fc_needs_reconcile: false,
            last_tick_us: 0,
            boot_mtorr_due_us: None,
            pending_channel_switch: None,
            persisted_nwk_fc: 0,
            persisted_aps_fc: 0,
            assoc_device_ieee: BTreeMap::new(),
            group_members: BTreeMap::new(),
            non_ep1_group_members: BTreeMap::new(),
            non_ep1_overflowed: false,
            group_member_ieee: BTreeMap::new(),
            spinel_tid: 1,
            zdo_tsn: 1,
            init_nwk_fc: 1,
            init_aps_fc: 1,
            gp_replay: None,
            gp_keys: Vec::new(),
            gp_commissioning_until_us: None,
            gp_commissioning_exit_on_pairing: false,
            gp_unverified_dedup: Vec::new(),
            pending_af_confirms: Vec::new(),
        }
    }

    /// Flush dirty snapshot and monotonic NWK/APS frame counters to NV storage.
    pub fn flush_persistence(&mut self, now_us: u64) {
        if let Some(host) = self.host.as_mut() {
            if host.take_addr_table_dirty() {
                self.snapshot_dirty = true;
            }
            if host.take_rx_fc_dirty() {
                self.rx_fc_snapshot_dirty = true;
            }
            if self.snapshot_dirty || self.rx_fc_snapshot_dirty {
                self.save_snapshot_now(now_us);
            }
            let _ = self.persist_host_fc_now(true, now_us);
        }
    }

    /// Set minimum initial outgoing NWK and APS security frame counters used when
    /// forming or restoring a network (e.g. when migrating from another coordinator
    /// stack so existing devices do not reject frames as replays).
    pub fn set_initial_frame_counters(&mut self, nwk_fc: u32, aps_fc: u32) {
        self.init_nwk_fc = nwk_fc.max(1);
        self.init_aps_fc = aps_fc.max(1);
    }

    /// Enable or disable OpenThread `StreamRaw` TX metadata framing
    /// (`u16 LE psdu_len || psdu || StreamRawTxMeta`) on outbound `StreamRaw` frames.
    ///
    /// Default is `false` (bare PSDU) for backwards compatibility with unit tests.
    /// Set to `true` when speaking to live `multipan-rcp` over Spinel `IID 1`.
    pub fn set_ot_stream_raw_meta(&mut self, enabled: bool) {
        self.use_ot_stream_raw_meta = enabled;
    }

    /// Return whether outbound `StreamRaw` TX frames use OpenThread metadata framing.
    pub fn ot_stream_raw_meta(&self) -> bool {
        self.use_ot_stream_raw_meta
    }

    /// Borrow the inner [`ZnpServer`].
    pub fn server(&self) -> &ZnpServer<N> {
        &self.server
    }

    /// Mutably borrow the inner [`ZnpServer`].
    pub fn server_mut(&mut self) -> &mut ZnpServer<N> {
        &mut self.server
    }

    /// Borrow the inner [`ZigbeeHost`], if the network has been formed.
    pub fn host(&self) -> Option<&ZigbeeHost> {
        self.host.as_deref()
    }

    /// Mutably borrow the inner [`ZigbeeHost`], if the network has been formed.
    pub fn host_mut(&mut self) -> Option<&mut ZigbeeHost> {
        self.host.as_deref_mut()
    }

    /// Look up the 16-bit short address associated with a 64-bit IEEE address.
    pub fn short_for_ieee(&self, ieee: u64) -> Option<u16> {
        self.host.as_ref()?.ieee_to_short(ieee)
    }

    /// Register a Zigbee group and its member short addresses for onboard
    /// `StormShaper` ZCL On/Off, Level & Color groupcast coalescing.
    pub fn register_group(&mut self, group_id: u16, members: impl IntoIterator<Item = u16>) {
        register_group_in(
            &mut self.group_members,
            &self.non_ep1_group_members,
            self.non_ep1_overflowed,
            self.host.as_deref_mut(),
            group_id,
            members,
        );
        if let Some(host) = self.host.as_ref() {
            if let Some(list) = self.group_members.get(&group_id) {
                for &m in list {
                    if let Some(ieee) = host.short_to_ieee(m) {
                        self.group_member_ieee.insert(m, ieee);
                    }
                }
            }
        }
    }

    pub(crate) fn remove_from_all_groups(&mut self, member: u16) {
        self.group_member_ieee.remove(&member);
        remove_from_all_groups_in(
            &mut self.group_members,
            &mut self.non_ep1_group_members,
            self.host.as_deref_mut(),
            member,
        );
    }

    /// Feed raw serial bytes received from the ZNP host (e.g. Zigbee2MQTT / ZHA).
    ///
    /// Decodes complete MT frames without per-frame heap allocations, dispatches them
    /// through [`ZnpServer::handle_frame_ref_with_addr_lookup`], queues all immediate
    /// `SRSP`/`AREQ` responses into `znp_tx`, and executes every emitted [`ZnpActionRef`]
    /// against [`ZigbeeHost`] / Spinel `IID 1`.
    pub fn feed_znp_bytes(&mut self, bytes: &[u8], now_us: u64) {
        self.last_tick_us = self.last_tick_us.max(now_us);
        let mut decoder = core::mem::take(&mut self.decoder);
        decoder.feed_with(bytes, |frame| {
            let mut deferred: [Option<DeferredServerAction>; 2] = [None, None];
            let mut deferred_len = 0usize;
            // Live TCLK/join diagnostic ring query: SYS SREQ cmd1=0xFE -> SRSP cmd1=0xFE.
            if frame.cmd_type == MtCmdType::Sreq
                && frame.subsys == MtSubsys::Sys
                && frame.cmd1 == 0xFE
            {
                let mut diag_buf = [0u8; 200];
                let len = if let Some(host) = self.host.as_ref() {
                    host.encode_tclk_diag(&mut diag_buf)
                } else {
                    4
                };
                self.push_znp_frame_ref(MtFrameRef::srsp(MtSubsys::Sys, 0xFE, &diag_buf[..len]));
                return;
            }

            // Track ZDO_EXT_ADD_GROUP (subsys=Zdo, cmd1=0x4B: ep(1) + group_id(2))
            // and prune empty entries on ZDO_EXT_REMOVE_GROUP (cmd1=0x47).
            if frame.subsys == MtSubsys::Zdo && frame.payload.len() >= 3 {
                if frame.cmd1 == zdo_cmd::EXT_ADD_GROUP {
                    let group_id = u16::from_le_bytes([frame.payload[1], frame.payload[2]]);
                    if !self.non_ep1_overflowed
                        && (self.group_members.contains_key(&group_id)
                            || self.group_members.len() < MAX_GROUPS)
                    {
                        self.group_members.entry(group_id).or_default();
                    }
                } else if frame.cmd1 == zdo_cmd::EXT_REMOVE_GROUP {
                    let group_id = u16::from_le_bytes([frame.payload[1], frame.payload[2]]);
                    if self.group_members.get(&group_id).is_some_and(Vec::is_empty) {
                        self.group_members.remove(&group_id);
                    }
                }
            }

            // Capture Green Power device key from GP_SEC_RSP (subsys=Gp 0x15, cmd1=0x02).
            if frame.subsys == MtSubsys::Gp && frame.cmd1 == gp_cmd::SEC_RSP {
                self.handle_mt_gp_sec_rsp(frame.payload, now_us);
            }

            // Guard against FC nonce reuse before secured AF/ZDO TX: retry NV persist once if
            // initial FC was never persisted or unpersisted FC delta reached SNAPSHOT_FC_SAFETY_JUMP.
            let fc_persist_blocked = if (frame.subsys == MtSubsys::Af
                && matches!(
                    frame.cmd1,
                    af_cmd::DATA_REQUEST | af_cmd::DATA_REQUEST_EXT | af_cmd::DATA_REQUEST_SRC_RTG
                ))
                || frame.subsys == MtSubsys::Zdo
            {
                self.check_or_retry_fc_persist_blocked(now_us)
            } else {
                false
            };

            // Pre-compute registered profile_id for AF_DATA_REQUEST* so SendAfData can run
            // zero-alloc while `self.server` is borrowed by `handle_frame_ref_with`.
            let af_registered_profile_id = if frame.subsys == MtSubsys::Af {
                let src_ep = match frame.cmd1 {
                    af_cmd::DATA_REQUEST | af_cmd::DATA_REQUEST_SRC_RTG => {
                        frame.payload.get(3).copied()
                    }
                    af_cmd::DATA_REQUEST_EXT => frame.payload.get(12).copied(),
                    _ => None,
                };
                src_ep.and_then(|ep| self.server.endpoints().get(&ep).map(|e| e.app_prof_id))
            } else {
                None
            };

            // Live NWK frame-counter overlay for SYS_NV_READ on EX_NWK_SEC_MATERIAL_TABLE[0..4]
            // so coordinator backup exports always observe the current monotonic FC without
            // hot-writing EX_NWK_SEC_MATERIAL_TABLE on every 512-frame step.
            let nv_fc_overlay: Option<(u16, [u8; 4])> = if frame.subsys == MtSubsys::Sys
                && frame.cmd1 == sys_cmd::NV_READ
            {
                self.host.as_ref().and_then(|host| {
                    let req = SysNvReadReq::decode(frame.payload).ok()?;
                    if req.sys_id == NV_SYS_ID_ZSTACK
                        && req.item_id == EX_NWK_SEC_MATERIAL_TABLE
                        && req.sub_id == 0
                        && req.offset < 4
                    {
                        let mut sec_buf = [0u8; 12];
                        let stored_fc = if self
                            .server
                            .nv()
                            .get_into(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0, &mut sec_buf)
                            .is_some_and(|n| n >= 4)
                        {
                            u32::from_le_bytes([sec_buf[0], sec_buf[1], sec_buf[2], sec_buf[3]])
                        } else {
                            0
                        };
                        let effective = stored_fc.max(host.nwk_frame_counter());
                        Some((req.offset, effective.to_le_bytes()))
                    } else {
                        None
                    }
                })
            } else {
                None
            };

            // Authoritative deterministic live NV overlays when `self.host.is_some()` (extracted
            // into a cold non-inlined helper to keep the hot `feed_znp_bytes` stack frame small).
            if frame.subsys == MtSubsys::Sys && self.try_handle_live_nv_overlay(frame) {
                return;
            }

            let interpan_channel = self.server.interpan_channel();
            let interpan_active = interpan_channel.is_some();
            let af_ep_sync = if frame.subsys == MtSubsys::Af && !frame.payload.is_empty() {
                match frame.cmd1 {
                    af_cmd::REGISTER => Some((true, frame.payload[0])),
                    af_cmd::DELETE => Some((false, frame.payload[0])),
                    _ => None,
                }
            } else {
                None
            };

            let mut pending_af_confirm: Option<(u8, u8, u8)> = None;
            let mut async_af_confirm: Option<PendingAfConfirm> = None;
            let mut local_zdo_rsp: Option<(u8, Vec<u8>)> = None;
            let mut bumped_nwk_update_id: Option<u8> = None;
            let mut scheduled_channel_switch: Option<u8> = None;
            let mut sent_spinel = false;
            let mut gp_keys_mutated = false;
            let coord_ieee = self.coordinator_ieee;

            {
                let server = &mut self.server;
                let znp_tx = &mut self.znp_tx;
                let spinel_tx = &mut self.spinel_tx;
                let host = &mut self.host;
                let group_members = &mut self.group_members;
                let non_ep1_group_members = &mut self.non_ep1_group_members;
                let non_ep1_overflowed = &mut self.non_ep1_overflowed;
                let group_member_ieee = &mut self.group_member_ieee;
                let gp_keys = &mut self.gp_keys;
                let gp_replay = &mut self.gp_replay;
                let gp_commissioning_until_us = &mut self.gp_commissioning_until_us;
                let gp_commissioning_exit_on_pairing = &mut self.gp_commissioning_exit_on_pairing;
                let pending_install_codes = &mut self.pending_install_codes;
                let zdo_tsn = &mut self.zdo_tsn;
                let use_ot_meta = self.use_ot_stream_raw_meta;
                let last_tick_us = self.last_tick_us;

                if frame.subsys == MtSubsys::Zdo
                    && matches!(
                        frame.cmd1,
                        zdo_cmd::EXT_ROUTE_DISC | zdo_cmd::EXT_ROUTE_CHECK
                    )
                {
                    let status = if frame.payload.len() < 2 {
                        ZnpStatus::InvalidParam.as_u8()
                    } else if frame.cmd1 == zdo_cmd::EXT_ROUTE_DISC {
                        if fc_persist_blocked {
                            ZnpStatus::Failure.as_u8()
                        } else if let Some(h) = host.as_mut() {
                            h.enqueue_mtorr(true);
                            if !interpan_active {
                                flush_host_spinel_into(Some(h), spinel_tx, use_ot_meta, now_us);
                            }
                            sent_spinel = true;
                            ZnpStatus::Success.as_u8()
                        } else {
                            ZnpStatus::Failure.as_u8()
                        }
                    } else {
                        let dst_addr = u16::from_le_bytes([frame.payload[0], frame.payload[1]]);
                        let has_route = host.as_ref().is_some_and(|h| {
                            dst_addr == COORD_SHORT_ADDR
                                || h.neighbors().get(dst_addr).is_some()
                                || h.source_routes().get_relays(dst_addr).is_some()
                        });
                        if has_route {
                            ZnpStatus::Success.as_u8()
                        } else {
                            ZnpStatus::Failure.as_u8()
                        }
                    };
                    push_znp_frame_ref_into(
                        znp_tx,
                        MtFrameRef::srsp(MtSubsys::Zdo, frame.cmd1, &[status]),
                    );
                } else if frame.subsys == MtSubsys::Util {
                    let host_ref = host.as_deref();
                    server.handle_frame_ref_with_addr_lookup(
                        frame,
                        |rsp| push_znp_frame_ref_into(znp_tx, rsp),
                        |_| {},
                        |ieee| host_ref.and_then(|h| h.ieee_to_short(ieee)),
                    );
                } else {
                    server.handle_frame_ref_with(
                        frame,
                        |rsp| {
                            if let Some((offset, fc_bytes)) = nv_fc_overlay {
                                if rsp.subsys == MtSubsys::Sys
                                    && rsp.cmd1 == sys_cmd::NV_READ
                                    && rsp.payload.len() >= 2
                                    && rsp.payload[0] == ZnpStatus::Success.as_u8()
                                {
                                    push_znp_nv_read_with_fc_overlay(znp_tx, rsp, offset, fc_bytes);
                                    return;
                                }
                            }
                            push_znp_frame_ref_into(znp_tx, rsp);
                        },
                        |action| match action {
                            ZnpActionRef::FormNetwork {
                                channel_mask,
                                pan_id,
                                extended_pan_id,
                                network_key,
                            } => {
                                if deferred_len < deferred.len() {
                                    deferred[deferred_len] =
                                        Some(DeferredServerAction::FormNetwork {
                                            channel_mask,
                                            pan_id,
                                            extended_pan_id,
                                            network_key,
                                        });
                                    deferred_len += 1;
                                }
                            }
                            ZnpActionRef::StartNetworkSteering => {
                                if deferred_len < deferred.len() {
                                    deferred[deferred_len] =
                                        Some(DeferredServerAction::StartNetworkSteering);
                                    deferred_len += 1;
                                }
                            }
                            ZnpActionRef::PermitJoin {
                                addr_mode: _,
                                dst_addr,
                                duration,
                                tc_significance,
                            } => {
                                if deferred_len < deferred.len() {
                                    deferred[deferred_len] =
                                        Some(DeferredServerAction::PermitJoin {
                                            dst_addr,
                                            duration,
                                            tc_significance,
                                        });
                                    deferred_len += 1;
                                }
                            }
                            ZnpActionRef::SetTxPower { dbm } => {
                                if deferred_len < deferred.len() {
                                    deferred[deferred_len] =
                                        Some(DeferredServerAction::SetTxPower { dbm });
                                    deferred_len += 1;
                                }
                            }
                            ZnpActionRef::SoftReset {
                                reset_type: _,
                                clear_config,
                                clear_state,
                            } => {
                                if deferred_len < deferred.len() {
                                    deferred[deferred_len] =
                                        Some(DeferredServerAction::SoftReset {
                                            clear_config,
                                            clear_state,
                                        });
                                    deferred_len += 1;
                                }
                            }
                            ZnpActionRef::AddInstallCode {
                                format,
                                ieee_addr,
                                code,
                            } => {
                                let ieee = u64::from_le_bytes(ieee_addr);
                                if let Some(h) = host.as_mut() {
                                    match format {
                                        0x01 => {
                                            let _ = h.register_install_code(ieee, code);
                                        }
                                        0x02 => {
                                            if let Ok(key) = <[u8; 16]>::try_from(code) {
                                                h.register_install_code_key(ieee, key);
                                            }
                                        }
                                        _ => {}
                                    }
                                } else if let Some((existing_fmt, _, existing_code)) =
                                    pending_install_codes
                                        .iter_mut()
                                        .find(|(_, id, _)| *id == ieee)
                                {
                                    *existing_fmt = format;
                                    *existing_code = ZeroizedBytes(code.to_vec());
                                } else {
                                    if pending_install_codes.len() >= MAX_PENDING_INSTALL_CODES {
                                        pending_install_codes.remove(0);
                                    }
                                    pending_install_codes.push((
                                        format,
                                        ieee,
                                        ZeroizedBytes(code.to_vec()),
                                    ));
                                }
                            }
                            ZnpActionRef::SendAfData(req) => {
                                let (status, gp_mutated, deferred_ack) = handle_send_af_data(
                                    host.as_deref_mut(),
                                    group_members,
                                    non_ep1_group_members,
                                    non_ep1_overflowed,
                                    gp_keys,
                                    gp_replay,
                                    gp_commissioning_until_us,
                                    gp_commissioning_exit_on_pairing,
                                    spinel_tx,
                                    use_ot_meta,
                                    interpan_channel,
                                    fc_persist_blocked,
                                    last_tick_us,
                                    af_registered_profile_id,
                                    req,
                                    now_us,
                                );
                                if gp_mutated {
                                    gp_keys_mutated = true;
                                }
                                if status == 0 && req.cluster_id == 0x0004 {
                                    if let Some(h) = host.as_ref() {
                                        for members in group_members.values() {
                                            for &m in members {
                                                if let Some(ieee) = h.short_to_ieee(m) {
                                                    group_member_ieee.insert(m, ieee);
                                                }
                                            }
                                        }
                                        for members in non_ep1_group_members.values() {
                                            for &(m, _) in members {
                                                if let Some(ieee) = h.short_to_ieee(m) {
                                                    group_member_ieee.insert(m, ieee);
                                                }
                                            }
                                        }
                                    }
                                    group_member_ieee.retain(|&m, _| {
                                        group_members.values().any(|v| v.contains(&m))
                                            || non_ep1_group_members
                                                .values()
                                                .any(|v| v.iter().any(|&(s, _)| s == m))
                                    });
                                }
                                if let Some((dst_addr, aps_counter)) = deferred_ack {
                                    async_af_confirm = Some(PendingAfConfirm {
                                        dst_addr,
                                        aps_counter,
                                        src_endpoint: req.src_endpoint,
                                        trans_id: req.trans_id,
                                        enqueued_at_us: now_us,
                                    });
                                } else {
                                    pending_af_confirm =
                                        Some((status, req.src_endpoint, req.trans_id));
                                }
                                sent_spinel = true;
                            }
                            ZnpActionRef::SendZdo {
                                cluster_id,
                                payload,
                            } => {
                                match handle_send_zdo(
                                    host.as_deref_mut(),
                                    spinel_tx,
                                    use_ot_meta,
                                    interpan_active,
                                    fc_persist_blocked,
                                    coord_ieee,
                                    zdo_tsn,
                                    cluster_id,
                                    payload,
                                    now_us,
                                ) {
                                    SendZdoOutcome::LocalRsp(cmd1, rsp_payload) => {
                                        if cmd1 == zdo_cmd::MGMT_LEAVE_RSP {
                                            sent_spinel = true;
                                        }
                                        local_zdo_rsp = Some((cmd1, rsp_payload));
                                    }
                                    SendZdoOutcome::SentRf {
                                        bumped_nwk_update_id: bumped,
                                        scheduled_channel_switch: sched_ch,
                                    } => {
                                        if bumped.is_some() {
                                            bumped_nwk_update_id = bumped;
                                        }
                                        if sched_ch.is_some() {
                                            scheduled_channel_switch = sched_ch;
                                        }
                                        sent_spinel = true;
                                    }
                                    SendZdoOutcome::Handled {
                                        bumped_nwk_update_id: bumped,
                                        scheduled_channel_switch: sched_ch,
                                    } => {
                                        if bumped.is_some() {
                                            bumped_nwk_update_id = bumped;
                                        }
                                        if sched_ch.is_some() {
                                            scheduled_channel_switch = sched_ch;
                                        }
                                    }
                                    SendZdoOutcome::None => {}
                                }
                            }
                            ZnpActionRef::InterPanCtl {
                                cmd,
                                channel,
                                endpoint: _,
                            } => {
                                if deferred_len < deferred.len() {
                                    deferred[deferred_len] =
                                        Some(DeferredServerAction::InterPanCtl { cmd, channel });
                                    deferred_len += 1;
                                }
                            }
                            ZnpActionRef::SetJoinUsesInstallCodeKey(enabled) => {
                                if let Some(h) = host.as_mut() {
                                    h.set_join_uses_install_code_key(enabled);
                                }
                            }
                            ZnpActionRef::SetTcRequireKeyExchange(require) => {
                                if let Some(h) = host.as_mut() {
                                    h.set_tc_require_key_exchange(require);
                                    h.set_allow_rejoins_with_well_known_key(!require);
                                }
                            }
                        },
                    );
                }
            }

            if let Some((is_register, ep_id)) = af_ep_sync {
                if let Some(host) = self.host.as_mut() {
                    if is_register {
                        if let Some(ep) = self.server.endpoints().get(&ep_id) {
                            host.register_local_endpoint(LocalEndpointDesc {
                                endpoint: ep.endpoint,
                                profile_id: ep.app_prof_id,
                                device_id: ep.app_device_id,
                                device_version: ep.app_dev_ver,
                                in_clusters: ep.in_clusters.clone(),
                                out_clusters: ep.out_clusters.clone(),
                            });
                        }
                    } else {
                        host.unregister_local_endpoint(ep_id);
                    }
                }
            }

            if let Some(new_update_id) = bumped_nwk_update_id {
                let mut nib = [0u8; 110];
                if self
                    .server
                    .nv()
                    .get_into(NV_SYS_ID_OSAL, NV_NIB, NV_OSAL_SUB_ID, &mut nib)
                    == Some(110)
                    && nib[109] != new_update_id
                {
                    nib[109] = new_update_id;
                    let _ =
                        self.server
                            .nv_mut()
                            .try_set(NV_SYS_ID_OSAL, NV_NIB, NV_OSAL_SUB_ID, &nib);
                }
                self.snapshot_dirty = true;
            }

            if let Some(new_ch) = scheduled_channel_switch {
                const NWK_CHANNEL_SWITCH_DELAY_US: u64 = 9_000_000;
                self.pending_channel_switch =
                    Some((new_ch, now_us.saturating_add(NWK_CHANNEL_SWITCH_DELAY_US)));
            }

            if gp_keys_mutated {
                self.snapshot_dirty = true;
                if self.host.is_some() {
                    self.save_snapshot_now(now_us);
                }
            }

            // Drain any superseded/purged StormShaper confirms BEFORE registering the new
            // `async_af_confirm` so superseded prior entries resolve cleanly first.
            self.drain_canceled_aps_confirms_to_af_confirms();

            let mut flush_after_async_register = false;
            if let Some(entry) = async_af_confirm {
                self.resolve_pending_af_confirms(
                    entry.dst_addr,
                    entry.aps_counter,
                    ZnpStatus::ApsNoAck.as_u8(),
                );
                if self.pending_af_confirms.len() >= 64 {
                    let evicted = self.pending_af_confirms.remove(0);
                    self.push_af_data_confirm(
                        ZnpStatus::BufferFull.as_u8(),
                        evicted.src_endpoint,
                        evicted.trans_id,
                    );
                }
                self.pending_af_confirms.push(entry);
                flush_after_async_register = self.server.interpan_channel().is_none();
            }

            if flush_after_async_register {
                self.flush_host_spinel(now_us);
                self.drain_canceled_aps_confirms_to_af_confirms();
            }

            if let Some((status, endpoint, trans_id)) = pending_af_confirm {
                self.push_af_data_confirm(status, endpoint, trans_id);
            }

            if let Some((cmd1, rsp_payload)) = local_zdo_rsp {
                self.push_znp_frame_ref(MtFrameRef::areq(MtSubsys::Zdo, cmd1, &rsp_payload));
            }

            self.drain_aps_tx_failures_to_af_confirms();

            if sent_spinel {
                self.maybe_persist_host_fc(now_us);
            }

            for slot in deferred.iter_mut().take(deferred_len) {
                if let Some(act) = slot.take() {
                    self.execute_deferred_action(act, now_us);
                }
            }
        });
        self.decoder = decoder;
    }

    /// Cold non-inlined handler for live `SYS_NV_*` / `SYS_OSAL_NV_*` overlays when
    /// `self.host.is_some()`, keeping the hot `feed_znp_bytes` stack frame minimal.
    #[cold]
    #[inline(never)]
    fn try_handle_live_nv_overlay(&mut self, frame: MtFrameRef<'_>) -> bool {
        let Some(host) = self.host.as_mut() else {
            return false;
        };
        let znp_tx = &mut self.znp_tx;
        let emit_slice =
            |znp_tx: &mut FrameQueue, cmd1: u8, rec: &[u8], offset: u16, max_len: u8| {
                let off = usize::from(offset);
                if off <= rec.len() {
                    let avail = rec.len() - off;
                    let take = usize::from(max_len).min(avail);
                    let mut out = Zeroizing::new([0u8; 2 + UtilAssocFindDeviceRsp::WIRE_LEN]);
                    out[0] = ZnpStatus::Success.as_u8();
                    out[1] = take as u8;
                    out[2..2 + take].copy_from_slice(&rec[off..off + take]);
                    push_znp_frame_ref_into(
                        znp_tx,
                        MtFrameRef::srsp(MtSubsys::Sys, cmd1, &out[..2 + take]),
                    );
                } else {
                    let out = [ZnpStatus::InvalidParam.as_u8(), 0];
                    push_znp_frame_ref_into(znp_tx, MtFrameRef::srsp(MtSubsys::Sys, cmd1, &out));
                }
            };
        let emit_aps_link_key_table = |host: &mut ZigbeeHost,
                                       znp_tx: &mut FrameQueue,
                                       cmd1: u8,
                                       offset: u16,
                                       max_len: Option<u8>| {
            let cap = live_aps_link_key_cap(host);
            let max_take = max_len.map_or(248, |m| usize::from(m).min(248));
            let mut out = [0u8; 2 + 248];
            if let Some(take) = host.export_aps_link_key_table_slice(
                usize::from(offset),
                cap,
                &mut out[2..2 + max_take],
            ) {
                out[0] = ZnpStatus::Success.as_u8();
                out[1] = take as u8;
                push_znp_frame_ref_into(
                    znp_tx,
                    MtFrameRef::srsp(MtSubsys::Sys, cmd1, &out[..2 + take]),
                );
            } else {
                let err_out = [ZnpStatus::InvalidParam.as_u8(), 0];
                push_znp_frame_ref_into(znp_tx, MtFrameRef::srsp(MtSubsys::Sys, cmd1, &err_out));
            }
        };
        let emit_not_found = |znp_tx: &mut FrameQueue, cmd1: u8| {
            let out = [ZnpStatus::NvOperFailed.as_u8(), 0];
            push_znp_frame_ref_into(znp_tx, MtFrameRef::srsp(MtSubsys::Sys, cmd1, &out));
        };

        match frame.cmd1 {
            sys_cmd::NV_READ => {
                let Ok(req) = SysNvReadReq::decode(frame.payload) else {
                    return false;
                };
                if req.sys_id == NV_SYS_ID_ZSTACK && req.item_id == EX_ADDRMGR {
                    if let Some((short_addr, ext_addr, _)) =
                        host.export_device_entry_at(usize::from(req.sub_id))
                    {
                        let mut rec = [0u8; 11];
                        rec[0] = if short_addr != 0 && short_addr < 0xFFF8 {
                            0x01 // ADDRMGR_USER_ASSOC
                        } else {
                            0x02 // ADDRMGR_USER_SECURITY
                        };
                        rec[1..3].copy_from_slice(&short_addr.to_le_bytes());
                        rec[3..11].copy_from_slice(&ext_addr.to_le_bytes());
                        emit_slice(znp_tx, frame.cmd1, &rec, req.offset, req.len);
                    } else if req.sub_id < 64 {
                        emit_slice(znp_tx, frame.cmd1, &[0u8; 11], req.offset, req.len);
                    } else {
                        emit_not_found(znp_tx, frame.cmd1);
                    }
                    return true;
                }
                if req.sys_id == NV_SYS_ID_ZSTACK && req.item_id == EX_DEVICE_LIST {
                    if let Some((short_addr, addr_idx, rx_on_when_idle)) =
                        host.export_direct_end_device_entry(usize::from(req.sub_id))
                    {
                        let rx_lqi = host.neighbors().get(short_addr).map_or(255, |n| n.lqi);
                        let rec = UtilAssocFindDeviceRsp {
                            short_addr,
                            addr_idx,
                            node_relation: if rx_on_when_idle { 0x02 } else { 0x01 },
                            dev_status: 0,
                            assoc_cnt: 0,
                            age: 0,
                            tx_counter: 0,
                            tx_cost: 1,
                            rx_lqi,
                            in_key_seq_num: host.config().network_key_seq_num,
                            in_frm_cntr: 0,
                            tx_failure: 0,
                            end_dev_cfg: 0,
                            device_timeout: 0,
                            timeout_counter: 0,
                            keepalive_rcv: 0,
                        }
                        .to_payload();
                        emit_slice(znp_tx, frame.cmd1, &rec, req.offset, req.len);
                    } else {
                        emit_not_found(znp_tx, frame.cmd1);
                    }
                    return true;
                }
                if req.sys_id == NV_SYS_ID_ZSTACK && req.item_id == EX_TCLK_TABLE {
                    if req.sub_id < 64 {
                        emit_slice(znp_tx, frame.cmd1, &[0u8; 19], req.offset, req.len);
                    } else {
                        emit_not_found(znp_tx, frame.cmd1);
                    }
                    return true;
                }
                if req.sys_id == NV_SYS_ID_ZSTACK && req.item_id == EX_APS_KEY_DATA_TABLE {
                    let cap = live_aps_link_key_cap(host);
                    if usize::from(req.sub_id) < cap {
                        let mut rec = Zeroizing::new([0u8; 24]);
                        let aps_fc = host.aps_frame_counter();
                        if let Some(lk) = host.export_link_key_at(usize::from(req.sub_id)) {
                            rec[0..16].copy_from_slice(lk);
                            rec[16..20].copy_from_slice(&aps_fc.to_le_bytes());
                        }
                        emit_slice(znp_tx, frame.cmd1, &rec[..], req.offset, req.len);
                    } else {
                        emit_not_found(znp_tx, frame.cmd1);
                    }
                    return true;
                }
                if (req.sys_id == NV_SYS_ID_OSAL
                    && req.item_id == NV_APS_LINK_KEY_TABLE
                    && req.sub_id == NV_OSAL_SUB_ID)
                    || (req.sys_id == NV_SYS_ID_ZSTACK
                        && req.item_id == EX_LEGACY_ZNP
                        && req.sub_id == NV_APS_LINK_KEY_TABLE)
                {
                    emit_aps_link_key_table(host, znp_tx, frame.cmd1, req.offset, Some(req.len));
                    return true;
                }
                false
            }
            sys_cmd::OSAL_NV_READ => {
                let Ok(req) = SysOsalNvReadReq::decode(frame.payload) else {
                    return false;
                };
                if req.id == NV_APS_LINK_KEY_TABLE {
                    emit_aps_link_key_table(host, znp_tx, frame.cmd1, u16::from(req.offset), None);
                    true
                } else {
                    false
                }
            }
            sys_cmd::OSAL_NV_READ_EXT => {
                let Ok(req) = SysOsalNvReadExtReq::decode(frame.payload) else {
                    return false;
                };
                if req.id == NV_APS_LINK_KEY_TABLE {
                    emit_aps_link_key_table(host, znp_tx, frame.cmd1, req.offset, None);
                    true
                } else {
                    false
                }
            }
            sys_cmd::NV_LENGTH => {
                let Ok(req) = SysNvKeyReq::decode(frame.payload) else {
                    return false;
                };
                let len = if req.sys_id == NV_SYS_ID_ZSTACK && req.item_id == EX_ADDRMGR {
                    if req.sub_id < 64 || usize::from(req.sub_id) < host.export_device_count() {
                        Some(11u32)
                    } else {
                        Some(0u32)
                    }
                } else if req.sys_id == NV_SYS_ID_ZSTACK && req.item_id == EX_DEVICE_LIST {
                    Some(
                        if host
                            .export_direct_end_device_entry(usize::from(req.sub_id))
                            .is_some()
                        {
                            UtilAssocFindDeviceRsp::WIRE_LEN as u32
                        } else {
                            0
                        },
                    )
                } else if req.sys_id == NV_SYS_ID_ZSTACK && req.item_id == EX_TCLK_TABLE {
                    Some(if req.sub_id < 64 { 19 } else { 0 })
                } else if req.sys_id == NV_SYS_ID_ZSTACK && req.item_id == EX_APS_KEY_DATA_TABLE {
                    let cap = live_aps_link_key_cap(host);
                    Some(if usize::from(req.sub_id) < cap { 24 } else { 0 })
                } else if (req.sys_id == NV_SYS_ID_OSAL
                    && req.item_id == NV_APS_LINK_KEY_TABLE
                    && req.sub_id == NV_OSAL_SUB_ID)
                    || (req.sys_id == NV_SYS_ID_ZSTACK
                        && req.item_id == EX_LEGACY_ZNP
                        && req.sub_id == NV_APS_LINK_KEY_TABLE)
                {
                    Some((2 + live_aps_link_key_cap(host) * 5) as u32)
                } else {
                    None
                };
                if let Some(len) = len {
                    let len_bytes = len.to_le_bytes();
                    push_znp_frame_ref_into(
                        znp_tx,
                        MtFrameRef::srsp(MtSubsys::Sys, sys_cmd::NV_LENGTH, &len_bytes),
                    );
                    true
                } else {
                    false
                }
            }
            sys_cmd::OSAL_NV_LENGTH => {
                let Ok(req) = SysOsalNvLengthReq::decode(frame.payload) else {
                    return false;
                };
                if req.id == NV_APS_LINK_KEY_TABLE {
                    let len =
                        (2 + live_aps_link_key_cap(host) * 5).min(usize::from(u16::MAX)) as u16;
                    let len_bytes = len.to_le_bytes();
                    push_znp_frame_ref_into(
                        znp_tx,
                        MtFrameRef::srsp(MtSubsys::Sys, sys_cmd::OSAL_NV_LENGTH, &len_bytes),
                    );
                    true
                } else {
                    false
                }
            }
            _ => false,
        }
    }

    /// Feed one decoded Spinel `IID 1` frame received from the MultiPAN RCP (MG24).
    ///
    /// Auto-detects OpenThread `StreamRaw` RX metadata (`u16 LE len || psdu || meta`)
    /// vs bare PSDU, handles unsolicited MG24 `STATUS_RESET_*` (`112..=120`) by
    /// automatically re-emitting radio init frames, dispatches in a single decryption
    /// pass into [`ZigbeeHost::handle_mac_psdu_rx_raw`], flushes immediate Spinel
    /// replies into `spinel_tx`, and translates [`HostEvent`]s into ZNP `AREQ` indications.
    pub fn feed_spinel_frame(
        &mut self,
        frame: &[u8],
        now_us: u64,
    ) -> Result<Option<HostEvent>, HostError> {
        self.last_tick_us = self.last_tick_us.max(now_us);
        if self.host.is_none() {
            return Ok(None);
        }

        let sp = decode_spinel_frame(frame)?;
        if sp.header.iid != Iid::Zigbee {
            return Err(HostError::WrongIid(sp.header.iid));
        }

        // Unsolicited MG24 reset notification (SPINEL_STATUS_RESET_* = 112..=120):
        // automatically re-initialize IID 1 radio parameters so MG24 reboots
        // recover seamlessly without tearing down the Zigbee network.
        if sp.cmd == SpinelCmd::PropValueIs && sp.prop == Some(SpinelProp::LastStatus) {
            if let Ok((status, _)) = decode_uint21(sp.payload) {
                if (SPINEL_STATUS_RESET_MIN..=SPINEL_STATUS_RESET_MAX).contains(&status) {
                    self.emit_radio_recovery_frames();
                    return Ok(Some(HostEvent::SpinelControl {
                        cmd: sp.cmd,
                        prop: sp.prop,
                    }));
                }
            }
        }

        if sp.prop != Some(SpinelProp::StreamRaw) {
            return Ok(Some(HostEvent::SpinelControl {
                cmd: sp.cmd,
                prop: sp.prop,
            }));
        }

        // Auto-detect OpenThread StreamRaw RX framing (`u16 LE len || psdu || meta`)
        // vs bare PSDU without copying or re-encoding.
        let (psdu, rx_lqi_opt, rx_rssi): (&[u8], Option<u8>, i8) =
            if sp.cmd == SpinelCmd::PropValueIs {
                match decode_stream_raw_rx(sp.payload) {
                    Ok((p, meta)) if p.len() >= 3 && p.len() <= MAX_PSDU_LEN => {
                        if (meta.flags & (SPINEL_MD_FLAG_TX | SPINEL_MD_FLAG_BAD_FCS)) != 0
                            || meta.rx_error != 0
                        {
                            return Ok(None);
                        }
                        (p, Some(meta.lqi), meta.rssi)
                    }
                    _ => (sp.payload, None, 0),
                }
            } else {
                (sp.payload, None, 0)
            };

        let (event, aps_meta) = match self.host.as_mut() {
            Some(host) => host.handle_mac_psdu_rx_raw_zero_alloc(psdu, rx_lqi_opt, now_us)?,
            None => return Ok(None),
        };
        let rx_lqi = rx_lqi_opt.unwrap_or(DEFAULT_LINK_QUALITY);

        // Flush any immediate Spinel replies generated by `handle_mac_psdu_rx_raw`
        // (Beacon response, Association response, Rejoin response, APS ACK,
        // ZDO auto-replies, TCLK Transport-Key/Confirm-Key).
        if let Some((new_ch, due_us)) = self.pending_channel_switch {
            if now_us >= due_us {
                self.pending_channel_switch = None;
                if let Some(host) = self.host.as_mut() {
                    host.set_channel(new_ch);
                }
                self.server.set_channel(new_ch);
                self.snapshot_dirty = true;
                if self.host.is_some() {
                    self.save_snapshot_now(now_us);
                }
                if self.server.interpan_channel().is_none() {
                    self.push_spinel_set(SpinelProp::PhyChan, &[new_ch]);
                }
            }
        }

        if !self.check_or_retry_fc_persist_blocked(now_us) {
            if let Some(due_us) = self.boot_mtorr_due_us {
                if now_us >= due_us {
                    if let Some(host) = self.host.as_mut() {
                        if host.enqueue_mtorr(true) {
                            self.boot_mtorr_due_us = None;
                        }
                    } else {
                        self.boot_mtorr_due_us = None;
                    }
                }
            }
            self.flush_host_spinel(now_us);
        }

        // Translate `HostEvent` into ZNP AREQ indications + Trust Center actions.
        let aps_sec_event = aps_meta.as_ref().is_some_and(|m| m.security_use)
            || matches!(
                event,
                HostEvent::UpdateDevice { .. }
                    | HostEvent::TclkRequested { .. }
                    | HostEvent::TclkVerified { .. }
                    | HostEvent::TclkVerifyFailed { .. }
            );
        self.handle_host_event(&event, now_us, rx_lqi, rx_rssi, aps_meta);
        self.drain_canceled_aps_confirms_to_af_confirms();
        let (addr_table_dirty, rx_fc_dirty) = if let Some(host) = self.host.as_mut() {
            (host.take_addr_table_dirty(), host.take_rx_fc_dirty())
        } else {
            (false, false)
        };
        if addr_table_dirty {
            self.prune_stale_assoc_and_groups();
            self.snapshot_dirty = true;
        }
        if rx_fc_dirty {
            if aps_sec_event {
                self.snapshot_dirty = true;
            } else {
                self.rx_fc_snapshot_dirty = true;
            }
        }
        self.maybe_persist_host_fc(now_us);

        Ok(Some(event))
    }

    /// Advance periodic timers to `now_us`:
    /// - Detects Permit-Join expiry and emits `ZDO_PERMIT_JOIN_IND(0)`
    /// - Ticks `ZigbeeHost::tick(now_us)` (15 s Link Status, StormShaper
    ///   coalescing/pacing/retries, indirect TX persistence expiration)
    /// - Persists stepped frame counters (`NV_ITEM_HOST_FC`) when threshold reached
    /// - Periodically flushes dirty [`CoordinatorSnapshot`] state to NV storage.
    pub fn tick(&mut self, now_us: u64) {
        self.last_tick_us = self.last_tick_us.max(now_us);
        let expired_permit_join = if let Some(host) = self.host.as_ref() {
            self.permit_join_was_open && !host.is_permit_join_open(now_us)
        } else {
            false
        };

        if expired_permit_join {
            self.permit_join_was_open = false;
            self.push_zdo_permit_join_ind(0);
        }

        if let Some((new_ch, due_us)) = self.pending_channel_switch {
            if now_us >= due_us {
                self.pending_channel_switch = None;
                if let Some(host) = self.host.as_mut() {
                    host.set_channel(new_ch);
                }
                self.server.set_channel(new_ch);
                self.snapshot_dirty = true;
                if self.host.is_some() {
                    self.save_snapshot_now(now_us);
                }
                if self.server.interpan_channel().is_none() {
                    self.push_spinel_set(SpinelProp::PhyChan, &[new_ch]);
                }
            }
        }

        if !self.check_or_retry_fc_persist_blocked(now_us) {
            if let Some(due_us) = self.boot_mtorr_due_us {
                if now_us >= due_us {
                    if let Some(host) = self.host.as_mut() {
                        if host.enqueue_mtorr(true) {
                            self.boot_mtorr_due_us = None;
                        }
                    } else {
                        self.boot_mtorr_due_us = None;
                    }
                }
            }
            self.flush_host_spinel(now_us);
            let addr_table_dirty = self
                .host
                .as_deref_mut()
                .is_some_and(ZigbeeHost::take_addr_table_dirty);
            if addr_table_dirty {
                self.prune_stale_assoc_and_groups();
                self.snapshot_dirty = true;
            }
        }
        self.drain_canceled_aps_confirms_to_af_confirms();
        self.expire_pending_af_confirms(now_us);
        self.maybe_persist_host_fc(now_us);

        if self.host.is_some() {
            let elapsed = now_us.saturating_sub(self.last_snapshot_save_us);
            if (self.snapshot_dirty && elapsed >= SNAPSHOT_FLUSH_INTERVAL_US)
                || (self.rx_fc_snapshot_dirty && elapsed >= RX_FC_SNAPSHOT_FLUSH_INTERVAL_US)
            {
                self.save_snapshot_now(now_us);
            }
        }
    }

    /// Handle USB/serial host disconnect without tearing down the Zigbee network
    /// or Spinel `IID 1` radio state. Restores the network channel if the host
    /// disconnected mid-Inter-PAN scan.
    pub fn on_host_disconnect(&mut self) {
        self.decoder.reset();
        self.znp_tx.clear();
        self.pending_af_confirms.clear();
        if self.server.interpan_channel().is_some() {
            self.server.clear_interpan_channel();
            if let Some(ch) = self.host.as_ref().map(|h| h.config().channel) {
                self.push_spinel_set(SpinelProp::PhyChan, &[ch]);
            }
        }
    }

    /// Drain all queued outbound ZNP MT wire frames (ready to write to host serial/USB).
    pub fn drain_znp_tx(&mut self) -> Vec<Vec<u8>> {
        self.znp_tx.drain_to_vecs()
    }

    /// Drain all queued outbound ZNP MT wire frames through `f`, preserving queue capacity.
    pub fn drain_znp_tx_with(&mut self, f: impl FnMut(&[u8])) {
        self.znp_tx.drain_with(f);
    }

    /// Drain all queued outbound Spinel `IID 1` frames (ready to send to MG24 RCP).
    pub fn drain_spinel_tx(&mut self) -> Vec<Vec<u8>> {
        self.spinel_tx.drain_to_vecs()
    }

    /// Drain all queued outbound Spinel `IID 1` frames through `f`, preserving queue capacity.
    pub fn drain_spinel_tx_with(&mut self, f: impl FnMut(&[u8])) {
        self.spinel_tx.drain_with(f);
    }

    // -----------------------------------------------------------------------
    // Deferred ZnpAction execution
    // -----------------------------------------------------------------------

    fn execute_deferred_action(&mut self, action: DeferredServerAction, now_us: u64) {
        match action {
            DeferredServerAction::FormNetwork {
                channel_mask,
                pan_id,
                extended_pan_id,
                network_key,
            } => {
                self.handle_form_network(
                    channel_mask,
                    pan_id,
                    extended_pan_id,
                    network_key,
                    now_us,
                );
            }
            DeferredServerAction::StartNetworkSteering => {
                if self.check_or_retry_fc_persist_blocked(now_us) {
                    self.push_bdb_commissioning_notification(
                        ZnpStatus::Failure.as_u8(),
                        bdb_mode::NETWORK_STEERING,
                        0,
                    );
                    return;
                }
                const STEERING_DURATION_SECS: u8 = 180;
                if let Some(host) = self.host.as_mut() {
                    let _ = host.enqueue_permit_join_broadcast(STEERING_DURATION_SECS, now_us);
                    self.permit_join_was_open = true;
                }
                self.flush_host_spinel(now_us);
                self.push_zdo_permit_join_ind(STEERING_DURATION_SECS);
                self.push_bdb_commissioning_notification(
                    ZnpStatus::Success.as_u8(),
                    bdb_mode::NETWORK_STEERING,
                    0,
                );
            }
            DeferredServerAction::PermitJoin {
                dst_addr,
                duration,
                tc_significance,
            } => {
                if self.check_or_retry_fc_persist_blocked(now_us) {
                    self.push_zdo_mgmt_permit_join_rsp(
                        COORD_SHORT_ADDR,
                        ZnpStatus::Failure.as_u8(),
                    );
                    return;
                }
                // EDGE-CASE: Enforce Zigbee 3.0 (BDB 3.0.1 §8.2/§9.5) 254 s (`0xFE`) cap
                // defense-in-depth so `0xFF` is never transmitted OTA or treated as infinite.
                let duration = duration.min(254);
                if dst_addr >= 0xFFF8 {
                    if let Some(host) = self.host.as_mut() {
                        if tc_significance != 0 {
                            let _ = host.enqueue_permit_join_broadcast(duration, now_us);
                        } else {
                            host.permit_join(duration, now_us);
                            let tsn = self.zdo_tsn;
                            self.zdo_tsn = self.zdo_tsn.wrapping_add(1);
                            let aps_counter = host.alloc_aps_counter();
                            let aps = ApsHeader::zdo(
                                ApsDeliveryMode::Broadcast,
                                0x0036,
                                aps_counter,
                                false,
                            );
                            let mut aps_buf = [0u8; MAX_PSDU_LEN];
                            let hdr_len = aps.encode_into(&mut aps_buf);
                            let total = hdr_len + 3;
                            if total <= MAX_PSDU_LEN {
                                aps_buf[hdr_len] = tsn;
                                aps_buf[hdr_len + 1] = duration;
                                aps_buf[hdr_len + 2] = tc_significance;
                                let _ = host.enqueue_aps_broadcast(
                                    dst_addr,
                                    30,
                                    aps_buf[..total].to_vec(),
                                );
                            }
                        }
                        self.permit_join_was_open = duration > 0;
                    }
                    self.flush_host_spinel(now_us);
                    self.push_zdo_permit_join_ind(duration);
                    self.push_zdo_mgmt_permit_join_rsp(
                        COORD_SHORT_ADDR,
                        ZnpStatus::Success.as_u8(),
                    );
                } else if dst_addr == COORD_SHORT_ADDR {
                    if let Some(host) = self.host.as_mut() {
                        host.permit_join(duration, now_us);
                        self.permit_join_was_open = duration > 0;
                    }
                    self.push_zdo_permit_join_ind(duration);
                    self.push_zdo_mgmt_permit_join_rsp(
                        COORD_SHORT_ADDR,
                        ZnpStatus::Success.as_u8(),
                    );
                } else {
                    let tsn = self.zdo_tsn;
                    self.zdo_tsn = self.zdo_tsn.wrapping_add(1);
                    if let Some(host) = self.host.as_mut() {
                        let _ = host.enqueue_unicast(
                            dst_addr,
                            0,
                            0,
                            0x0036,
                            PROFILE_ZDO,
                            alloc::vec![tsn, duration, tc_significance],
                        );
                        if tc_significance != 0 {
                            host.permit_join(duration, now_us);
                            self.permit_join_was_open = duration > 0;
                        }
                    }
                    self.flush_host_spinel(now_us);
                    if tc_significance != 0 {
                        self.push_zdo_permit_join_ind(duration);
                    }
                }
            }
            DeferredServerAction::SetTxPower { dbm } => {
                self.tx_power_dbm = Some(dbm);
                self.push_spinel_set(SpinelProp::PhyTxPower, &[dbm as u8]);
            }
            DeferredServerAction::InterPanCtl { cmd, channel } => {
                self.handle_interpan_ctl(cmd, channel);
            }
            DeferredServerAction::SoftReset {
                clear_config,
                clear_state,
            } => {
                if clear_config || clear_state {
                    self.server.nv_mut().delete(
                        NV_SYS_ID_INTERNAL,
                        NV_ITEM_HOST_SNAPSHOT,
                        NV_SUB_HOST_SNAPSHOT,
                    );
                    self.snapshot_dirty = false;
                    self.rx_fc_snapshot_dirty = false;
                    self.gp_replay = None;
                    self.gp_keys.clear();
                    self.gp_commissioning_until_us = None;
                    self.gp_commissioning_exit_on_pairing = false;
                    self.gp_unverified_dedup.clear();
                    self.group_members.clear();
                    self.non_ep1_group_members.clear();
                    self.non_ep1_overflowed = false;
                    self.group_member_ieee.clear();
                } else if self.host.is_some() {
                    if let Some(host) = self.host.as_mut() {
                        if host.take_addr_table_dirty() {
                            self.snapshot_dirty = true;
                        }
                        if host.take_rx_fc_dirty() {
                            self.rx_fc_snapshot_dirty = true;
                        }
                    }
                    if self.snapshot_dirty || self.rx_fc_snapshot_dirty {
                        self.save_snapshot_now(now_us);
                    }
                }
                if self.host.is_some() {
                    let _ = self.persist_host_fc_now(true, now_us);
                }
                self.host = None;
                self.server.clear_assoc_devices();
                self.assoc_device_ieee.clear();
                self.boot_mtorr_due_us = None;
                self.pending_channel_switch = None;
                self.persisted_nwk_fc = 0;
                self.persisted_aps_fc = 0;
                self.last_saved_snapshot_hash = None;
                self.snapshot_fail_until_us = None;
                self.snapshot_write_blocked = false;
                self.fc_fail_until_us = None;
                self.fc_needs_reconcile = false;
                self.permit_join_was_open = false;
                self.pending_install_codes.clear();
                self.gp_replay = None;
                self.gp_keys.clear();
                self.gp_commissioning_until_us = None;
                self.gp_commissioning_exit_on_pairing = false;
                self.gp_unverified_dedup.clear();
                self.pending_af_confirms.clear();
                self.push_spinel_soft_reset_iid();
            }
        }
    }

    #[cold]
    #[inline(never)]
    fn handle_form_network(
        &mut self,
        channel_mask: u32,
        pan_id: u16,
        extended_pan_id: [u8; 8],
        network_key: Option<Zeroizing<[u8; 16]>>,
        now_us: u64,
    ) {
        self.server.clear_assoc_devices();
        self.assoc_device_ieee.clear();
        self.pending_channel_switch = None;
        self.pending_af_confirms.clear();
        let server_ch = self.server.channel();
        let channel = if (11..=26).contains(&server_ch) && (channel_mask & (1u32 << server_ch)) != 0
        {
            server_ch
        } else {
            first_channel_from_mask(channel_mask).unwrap_or(server_ch)
        };
        let ext_pan_u64 = u64::from_le_bytes(extended_pan_id);
        let coord_ieee = u64::from_le_bytes(self.server.ieee_addr());
        self.coordinator_ieee = coord_ieee;

        // Load any persisted CoordinatorSnapshot from internal NV storage (zeroizing raw key bytes).
        let (persisted_snap, snapshot_io_err) = match self.server.nv().try_len(
            NV_SYS_ID_INTERNAL,
            NV_ITEM_HOST_SNAPSHOT,
            NV_SUB_HOST_SNAPSHOT,
        ) {
            Err(()) => (None, true),
            Ok(None) => (None, false),
            Ok(Some(_)) => match self.server.nv().get(
                NV_SYS_ID_INTERNAL,
                NV_ITEM_HOST_SNAPSHOT,
                NV_SUB_HOST_SNAPSHOT,
            ) {
                Some(mut raw) => {
                    let decoded = decode_snapshot(&raw).ok();
                    raw.zeroize();
                    (decoded, false)
                }
                None => (None, true),
            },
        };

        // Load any persisted hot NWK/APS frame counters from NV_ITEM_HOST_FC,
        // Z-Stack EX_NWK_SEC_MATERIAL_TABLE[0], and legacy NV_NWKKEY[17..21].
        let (persisted_nwk_fc, fc_aps, fc_io_err) = self.read_persisted_fcs();
        self.fc_needs_reconcile = fc_io_err;
        self.snapshot_write_blocked = snapshot_io_err;

        // Load active network key sequence number from NV_NWK_ACTIVE_KEY_INFO[0]
        // (falling back to NV_NWKKEY[0]) and nwkUpdateId from NV_NIB[109].
        let network_key_seq_num = {
            let mut key_info = Zeroizing::new([0u8; 17]);
            if self
                .server
                .nv()
                .get_into(
                    NV_SYS_ID_OSAL,
                    NV_NWK_ACTIVE_KEY_INFO,
                    NV_OSAL_SUB_ID,
                    &mut key_info[..],
                )
                .is_some_and(|n| n >= 1)
            {
                key_info[0]
            } else {
                let mut nwkkey = Zeroizing::new([0u8; 21]);
                if self
                    .server
                    .nv()
                    .get_into(NV_SYS_ID_OSAL, NV_NWKKEY, NV_OSAL_SUB_ID, &mut nwkkey[..])
                    .is_some_and(|n| n >= 1)
                {
                    nwkkey[0]
                } else {
                    0
                }
            }
        };
        let nwk_update_id = {
            let mut nib_buf = [0u8; 110];
            if self
                .server
                .nv()
                .get_into(NV_SYS_ID_OSAL, NV_NIB, NV_OSAL_SUB_ID, &mut nib_buf)
                == Some(110)
            {
                nib_buf[109]
            } else {
                0
            }
        };

        let key: Zeroizing<[u8; 16]> =
            network_key.filter(|k| **k != [0u8; 16]).unwrap_or_else(|| {
                if let Some(ref snap) = persisted_snap {
                    if snap.ext_addr == coord_ieee
                        && snap.pan_id == pan_id
                        && (ext_pan_u64 == 0 || snap.extended_pan_id == ext_pan_u64)
                        && snap.network_key != [0u8; 16]
                    {
                        return Zeroizing::new(snap.network_key);
                    }
                }
                Zeroizing::new(self.derive_default_network_key())
            });

        let safe_persisted_nwk_fc = if persisted_nwk_fc > 0 {
            persisted_nwk_fc.saturating_add(SNAPSHOT_FC_SAFETY_JUMP)
        } else {
            0
        };
        let safe_persisted_aps_fc = if fc_aps > 0 {
            fc_aps.saturating_add(SNAPSHOT_FC_SAFETY_JUMP)
        } else {
            0
        };

        let mut cfg = ZigbeeHostConfig::new(pan_id, coord_ieee, *key, channel);
        if ext_pan_u64 != 0 {
            cfg.extended_pan_id = ext_pan_u64;
        }
        cfg.network_key_seq_num = network_key_seq_num;
        cfg.nwk_update_id = nwk_update_id;
        cfg.tclk_rng_seed = self.tclk_seed;
        // Zigbee PRO (05-3474-22 §4.3.1.1): NWK-layer secured frames SHALL set
        // ExtendedNonce = 1 (only APS security permits ExtendedNonce = 0).
        cfg.compact_unicast_nonce = false;
        cfg.initial_nwk_frame_counter = self.init_nwk_fc.max(safe_persisted_nwk_fc).max(1);
        cfg.initial_aps_frame_counter = self.init_aps_fc.max(safe_persisted_aps_fc).max(1);
        cfg.tc_require_key_exchange = self.server.tc_require_key_exchange();
        cfg.allow_rejoins_with_well_known_key = !self.server.tc_require_key_exchange();
        cfg.mtorr_period_us = Some(120_000_000);
        cfg.passive_ack_retries = 2;

        let mut host = ZigbeeHost::new_boxed(cfg);
        // Disable StormShaper's cached On/Off state-dedup TTL in NCP mode so explicit Z2M
        // `On`/`Off` commands are never silently suppressed by stale cached state.
        host.set_state_ttl_us(0);
        host.set_next_mtorr_due_us(now_us.saturating_add(120_000_000));
        host.set_periodic_link_status(true);
        host.set_link_status_jitter_us(LINK_STATUS_JITTER_US);
        host.set_join_uses_install_code_key(self.server.join_uses_install_code_key());

        // Restore persisted devices, link keys, and frame counters (ZigbeeHost::restore_snapshot
        // applies the +1024 FC safety jump) when resuming the same network.
        let had_persisted_snap = persisted_snap.is_some();
        let mut restored = false;
        let mut channel_changed = false;
        if let Some(mut snap) = persisted_snap {
            if snap.ext_addr == coord_ieee
                && snap.pan_id == pan_id
                && (ext_pan_u64 == 0 || snap.extended_pan_id == ext_pan_u64)
                && bool::from(snap.network_key.ct_eq(&*key))
            {
                channel_changed = snap.channel != channel;
                snap.channel = channel;
                snap.nwk_update_id = snap.nwk_update_id.max(nwk_update_id);
                snap.network_key_seq_num = snap.network_key_seq_num.max(network_key_seq_num);
                snap.outgoing_nwk_fc = snap
                    .outgoing_nwk_fc
                    .max(persisted_nwk_fc)
                    .max(self.init_nwk_fc);
                snap.outgoing_aps_fc = snap.outgoing_aps_fc.max(fc_aps).max(self.init_aps_fc);
                host.restore_snapshot(&snap);
                let _ = host.take_addr_table_dirty();
                let _ = host.take_rx_fc_dirty();
                for dev in &snap.devices {
                    if dev.short_addr != COORD_SHORT_ADDR && dev.short_addr < 0xFFF8 {
                        let before_first = self.server.assoc_devices().first().copied();
                        self.server
                            .register_device_addr(dev.ieee_addr.to_le_bytes(), dev.short_addr);
                        self.assoc_device_ieee.insert(dev.short_addr, dev.ieee_addr);
                        if let Some(evicted) = before_first {
                            if evicted != dev.short_addr
                                && !self.server.assoc_devices().contains(&evicted)
                            {
                                self.assoc_device_ieee.remove(&evicted);
                            }
                        }
                        let rel = if !dev.is_end_device {
                            0x05
                        } else if dev.rx_on_when_idle {
                            0x02
                        } else {
                            0x01
                        };
                        self.server.set_assoc_node_relation(dev.short_addr, rel);
                    }
                }
                self.gp_keys.clear();
                self.gp_replay = None;
                self.gp_commissioning_until_us = None;
                self.gp_commissioning_exit_on_pairing = false;
                self.gp_unverified_dedup.clear();
                for entry in snap.gp_keys.iter().take(MAX_GP_KEYS) {
                    let key_id = match entry.app_id {
                        0x00 if entry.device_id != 0 && entry.device_id <= u64::from(u32::MAX) => {
                            Some(GpKeyId::SrcId(entry.device_id as u32))
                        }
                        0x02 if entry.device_id != 0 => Some(GpKeyId::Ieee {
                            ieee: entry.device_id,
                            endpoint: entry.endpoint,
                        }),
                        _ => None,
                    };
                    if let Some(key_id) = key_id {
                        if entry.key != [0u8; 16] {
                            let restored_key_type = if (entry.sec_key_type & 0x07) != 0 {
                                entry.sec_key_type & 0x07
                            } else if bool::from(entry.key.ct_eq(&key[..])) {
                                1
                            } else {
                                4
                            };
                            if let Some(existing) = self.gp_keys.iter_mut().find(|e| e.id == key_id)
                            {
                                *existing.key = entry.key;
                                existing.sec_key_type = restored_key_type;
                            } else {
                                self.gp_keys.push(GpKeyEntry {
                                    id: key_id,
                                    key: Zeroizing::new(entry.key),
                                    sec_key_type: restored_key_type,
                                });
                            }
                            if let Some(last_fc) = entry.last_fc {
                                let (gp_app_id, dev_id, ep) = key_id.to_app_device_and_ep();
                                let is_individual = matches!(restored_key_type & 0x07, 4 | 7)
                                    || (restored_key_type == 0
                                        && !bool::from(entry.key.ct_eq(&key[..])));
                                self.gp_replay
                                    .get_or_insert_with(|| Box::new(GpReplayTable::new()))
                                    .seed_last_fc_ep_with_key_type(
                                        gp_app_id,
                                        dev_id,
                                        ep,
                                        last_fc,
                                        is_individual,
                                    );
                            }
                        }
                    }
                }
                for entry in &snap.gp_replay {
                    let gp_app_id = match entry.app_id {
                        0x00 if entry.device_id != 0 && entry.device_id <= u64::from(u32::MAX) => {
                            Some(GpAppId::SrcId)
                        }
                        0x02 if entry.device_id != 0 => Some(GpAppId::Ieee),
                        _ => None,
                    };
                    if let Some(gp_app_id) = gp_app_id {
                        let is_individual = self.gp_keys.iter().any(|k| {
                            let key_is_individual = matches!(k.sec_key_type & 0x07, 4 | 7)
                                || (k.sec_key_type == 0 && !bool::from(k.key.ct_eq(&key[..])));
                            key_is_individual
                                && match (&k.id, gp_app_id) {
                                    (GpKeyId::SrcId(src_id), GpAppId::SrcId) => {
                                        u64::from(*src_id) == entry.device_id
                                    }
                                    (GpKeyId::Ieee { ieee, endpoint }, GpAppId::Ieee) => {
                                        *ieee == entry.device_id
                                            && (*endpoint == entry.endpoint
                                                || *endpoint == 0x00
                                                || *endpoint == 0xFF
                                                || entry.endpoint == 0x00
                                                || entry.endpoint == 0xFF)
                                    }
                                    _ => false,
                                }
                        });
                        self.gp_replay
                            .get_or_insert_with(|| Box::new(GpReplayTable::new()))
                            .seed_last_fc_ep_with_key_type(
                                gp_app_id,
                                entry.device_id,
                                entry.endpoint,
                                entry.last_fc,
                                is_individual,
                            );
                    }
                }
                restored = true;
            }
        }

        // If no internal CoordinatorSnapshot matched (e.g. fresh Z-Stack 3.x backup restore
        // from zigbee-herdsman / zigpy-znp), import paired devices from EX_ADDRMGR
        // (and any per-device APS link keys from EX_TCLK_TABLE / EX_APS_KEY_DATA_TABLE).
        if !restored {
            if had_persisted_snap || self.host.is_some() {
                self.gp_replay = None;
                self.gp_keys.clear();
                self.gp_commissioning_until_us = None;
                self.gp_commissioning_exit_on_pairing = false;
                self.gp_unverified_dedup.clear();
            }
            for sub_id in 0u16..256 {
                let mut buf = [0u8; 11];
                if self
                    .server
                    .nv()
                    .get_into(NV_SYS_ID_ZSTACK, EX_ADDRMGR, sub_id, &mut buf)
                    .is_some_and(|n| n >= 11)
                {
                    let user = buf[0];
                    let short_addr = u16::from_le_bytes([buf[1], buf[2]]);
                    let ext_addr = u64::from_le_bytes([
                        buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9], buf[10],
                    ]);
                    if user != 0
                        && ext_addr != 0
                        && ext_addr != u64::MAX
                        && short_addr != COORD_SHORT_ADDR
                        && short_addr < 0xFFF8
                    {
                        host.import_backup_device(short_addr, ext_addr, None);
                        let before_first = self.server.assoc_devices().first().copied();
                        self.server
                            .register_device_addr(ext_addr.to_le_bytes(), short_addr);
                        self.assoc_device_ieee.insert(short_addr, ext_addr);
                        if let Some(evicted) = before_first {
                            if evicted != short_addr
                                && !self.server.assoc_devices().contains(&evicted)
                            {
                                self.assoc_device_ieee.remove(&evicted);
                            }
                        }
                    }
                }
            }
            // Path A (Z-Stack 3.x seed-derived TCLK): scan EX_TCLK_TABLE[0..256] once to
            // collect `backup_max_aps_fc` (txFrmCntr at [8..12]) and, when `NV_TCLK_SEED`
            // is present, derive per-device TCLKs for verified entries (keyAttr == 0x02).
            let mut backup_max_aps_fc: u32 = 0;
            let mut tclk_seed = Zeroizing::new([0u8; 16]);
            let has_tclk_seed = self
                .server
                .nv()
                .get_into(
                    NV_SYS_ID_OSAL,
                    NV_TCLK_SEED,
                    NV_OSAL_SUB_ID,
                    &mut tclk_seed[..],
                )
                .is_some_and(|n| n >= 16)
                && *tclk_seed != [0u8; 16];
            for sub_id in 0u16..256 {
                let mut tclk_buf = [0u8; 19];
                if let Some(n) = self.server.nv().get_into(
                    NV_SYS_ID_ZSTACK,
                    EX_TCLK_TABLE,
                    sub_id,
                    &mut tclk_buf,
                ) {
                    if n < 12 {
                        continue;
                    }
                    let ext_addr = u64::from_le_bytes([
                        tclk_buf[0],
                        tclk_buf[1],
                        tclk_buf[2],
                        tclk_buf[3],
                        tclk_buf[4],
                        tclk_buf[5],
                        tclk_buf[6],
                        tclk_buf[7],
                    ]);
                    if ext_addr == 0 || ext_addr == u64::MAX {
                        continue;
                    }
                    let tx_fc =
                        u32::from_le_bytes([tclk_buf[8], tclk_buf[9], tclk_buf[10], tclk_buf[11]]);
                    backup_max_aps_fc = backup_max_aps_fc.max(tx_fc);
                    // 0x02 = ZDSecMgr TCLK verified key (seed-derived).
                    if has_tclk_seed && n >= 19 && tclk_buf[16] == 0x02 {
                        let seed_shift = usize::from(tclk_buf[18]) % 16;
                        let short_addr = host.ieee_to_short(ext_addr).unwrap_or(0xFFFE);
                        let ext_le = ext_addr.to_le_bytes();
                        let mut derived = Zeroizing::new([0u8; 16]);
                        for j in 0..16 {
                            derived[j] = tclk_seed[(j + seed_shift) % 16] ^ ext_le[j % 8];
                        }
                        if *derived != [0u8; 16] {
                            host.import_backup_device(short_addr, ext_addr, Some(*derived));
                        }
                    }
                }
            }

            // Path B (explicit APS link key): walk `NV_APS_LINK_KEY_TABLE` 5-byte entries
            // `[ami: u16 LE, keyNvId: u16 LE, authOpt: u8]` starting at offset 2, tracking
            // `EX_APS_KEY_DATA_TABLE[keyNvId][16..20]` (`txFrmCntr`) and resolving
            // `EX_ADDRMGR[ami]` -> `extAddr` + `EX_APS_KEY_DATA_TABLE[keyNvId][0..16]`.
            if let Some(table) = self.server.nv().get_osal(NV_APS_LINK_KEY_TABLE) {
                if table.len() >= 2 {
                    let entry_count = usize::from(u16::from_le_bytes([table[0], table[1]]));
                    for chunk in table[2..].as_chunks::<5>().0.iter().take(entry_count) {
                        let ami = u16::from_le_bytes([chunk[0], chunk[1]]);
                        let key_nv_id = u16::from_le_bytes([chunk[2], chunk[3]]);
                        if ami == 0xFFFE || ami == 0xFFFF || key_nv_id == 0xFFFF {
                            continue;
                        }
                        let mut key_data = Zeroizing::new([0u8; 24]);
                        let Some(key_len) = self.server.nv().get_into(
                            NV_SYS_ID_ZSTACK,
                            EX_APS_KEY_DATA_TABLE,
                            key_nv_id,
                            &mut key_data[..],
                        ) else {
                            continue;
                        };
                        if key_len >= 20 {
                            let tx_fc = u32::from_le_bytes([
                                key_data[16],
                                key_data[17],
                                key_data[18],
                                key_data[19],
                            ]);
                            backup_max_aps_fc = backup_max_aps_fc.max(tx_fc);
                        }
                        if key_len < 16 {
                            continue;
                        }
                        let mut addr_buf = [0u8; 11];
                        if !self
                            .server
                            .nv()
                            .get_into(NV_SYS_ID_ZSTACK, EX_ADDRMGR, ami, &mut addr_buf)
                            .is_some_and(|n| n >= 11)
                        {
                            continue;
                        }
                        let user = addr_buf[0];
                        let addr_short = u16::from_le_bytes([addr_buf[1], addr_buf[2]]);
                        let ext_addr = u64::from_le_bytes([
                            addr_buf[3],
                            addr_buf[4],
                            addr_buf[5],
                            addr_buf[6],
                            addr_buf[7],
                            addr_buf[8],
                            addr_buf[9],
                            addr_buf[10],
                        ]);
                        if user == 0 || ext_addr == 0 || ext_addr == u64::MAX {
                            continue;
                        }
                        let short_addr = host.ieee_to_short(ext_addr).unwrap_or(addr_short);
                        if short_addr == COORD_SHORT_ADDR {
                            continue;
                        }
                        let mut key = Zeroizing::new([0u8; 16]);
                        key.copy_from_slice(&key_data[0..16]);
                        if *key != [0u8; 16] {
                            host.import_backup_device(short_addr, ext_addr, Some(*key));
                            if short_addr < 0xFFF8 {
                                let before_first = self.server.assoc_devices().first().copied();
                                self.server
                                    .register_device_addr(ext_addr.to_le_bytes(), short_addr);
                                self.assoc_device_ieee.insert(short_addr, ext_addr);
                                if let Some(evicted) = before_first {
                                    if evicted != short_addr
                                        && !self.server.assoc_devices().contains(&evicted)
                                    {
                                        self.assoc_device_ieee.remove(&evicted);
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if backup_max_aps_fc > 0 {
                host.raise_aps_frame_counter(
                    backup_max_aps_fc.saturating_add(SNAPSHOT_FC_SAFETY_JUMP),
                );
            }
            // Restore direct end-device child / sleepy state from EX_DEVICE_LIST
            // (`associated_devices_t`: shortAddr u16 LE [0..2], addrIdx u16 LE [2..4],
            // nodeRelation u8 [4] where CHILD_RFD = 1, CHILD_RFD_RX_IDLE = 2).
            for sub_id in 0u16..256 {
                let mut dev_buf = [0u8; UtilAssocFindDeviceRsp::WIRE_LEN];
                if self
                    .server
                    .nv()
                    .get_into(NV_SYS_ID_ZSTACK, EX_DEVICE_LIST, sub_id, &mut dev_buf)
                    .is_some_and(|n| n >= 5)
                {
                    let short_addr = u16::from_le_bytes([dev_buf[0], dev_buf[1]]);
                    let node_relation = dev_buf[4];
                    if node_relation <= 0x05 {
                        self.server
                            .set_assoc_node_relation(short_addr, node_relation);
                    }
                    if short_addr != COORD_SHORT_ADDR && short_addr < 0xFFF8 {
                        if node_relation == 0x01 {
                            host.mark_backup_end_device(short_addr, false);
                        } else if node_relation == 0x02 {
                            host.mark_backup_end_device(short_addr, true);
                        }
                    }
                }
            }
        }

        // Sync any AF endpoints already registered in ZnpServer into ZigbeeHost so OTA
        // Active_EP_req / Simple_Desc_req / Match_Desc_req reflect Z2M's real endpoints.
        for ep in self.server.endpoints().values() {
            host.register_local_endpoint(LocalEndpointDesc {
                endpoint: ep.endpoint,
                profile_id: ep.app_prof_id,
                device_id: ep.app_device_id,
                device_version: ep.app_dev_ver,
                in_clusters: ep.in_clusters.clone(),
                out_clusters: ep.out_clusters.clone(),
            });
        }

        // Apply any install codes registered prior to network formation.
        let pending = core::mem::take(&mut self.pending_install_codes);
        for (format, ieee, code) in pending {
            match format {
                0x01 => {
                    let _ = host.register_install_code(ieee, &code.0);
                }
                0x02 => {
                    if let Ok(key) = <[u8; 16]>::try_from(code.0.as_slice()) {
                        host.register_install_code_key(ieee, key);
                    }
                }
                _ => {}
            }
        }

        // Apply any previously registered StormShaper groups (excluding tainted non-EP1 groups),
        // pruning members whose short address is unbound or reassigned to a different IEEE.
        let group_member_ieee_prev = core::mem::take(&mut self.group_member_ieee);
        let member_valid = |m: u16| -> Option<u64> {
            let cur_ieee = host.short_to_ieee(m)?;
            if group_member_ieee_prev
                .get(&m)
                .is_some_and(|&prev| prev != cur_ieee)
            {
                return None;
            }
            Some(cur_ieee)
        };
        self.group_members.retain(|_, members| {
            members.retain(|&m| {
                if let Some(ieee) = member_valid(m) {
                    self.group_member_ieee.insert(m, ieee);
                    true
                } else {
                    false
                }
            });
            !members.is_empty()
        });
        self.non_ep1_group_members.retain(|_, members| {
            members.retain(|&(m, _)| {
                if let Some(ieee) = member_valid(m) {
                    self.group_member_ieee.insert(m, ieee);
                    true
                } else {
                    false
                }
            });
            !members.is_empty()
        });
        if host.export_device_count() == 0 {
            self.non_ep1_overflowed = false;
        }
        for (&group_id, members) in &self.group_members {
            if !members.is_empty() && !self.non_ep1_group_members.contains_key(&group_id) {
                host.register_group(group_id, members.clone());
            }
        }

        // Emit Spinel IID 1 radio setup:
        // PhyChan, Mac154PanId, Mac154Saddr, Mac154Laddr, MaxChildren,
        // PhyEnabled, MacRawStreamEnabled.
        let init_frames = host.init_spinel_frames();
        for f in init_frames {
            self.push_spinel_tx(&f);
        }
        if let Some(dbm) = self.tx_power_dbm {
            self.push_spinel_set(SpinelProp::PhyTxPower, &[dbm as u8]);
        }
        self.push_spinel_set(SpinelProp::PhyEnabled, &[1]);
        self.push_spinel_set(SpinelProp::MacRawStreamEnabled, &[1]);

        self.host = Some(host);
        self.prune_stale_assoc_and_groups();
        self.boot_mtorr_due_us = Some(now_us.saturating_add(BOOT_MTORR_DELAY_US));
        self.permit_join_was_open = false;
        if (!restored || channel_changed) && !snapshot_io_err {
            self.save_snapshot_now(now_us);
        }

        // Ensure NV_NWK_ACTIVE_KEY_INFO holds the active key when neither NV_PRECFGKEY
        // nor NV_NWK_ACTIVE_KEY_INFO[1..17] has a non-zero key, so ZNP backup exports
        // (NV_NWK_ACTIVE_KEY_INFO / NV_NWKKEY) and subsequent boots always observe
        // the real active key rather than `[0u8; 16]`.
        let precfg_len = self
            .server
            .nv()
            .try_len(NV_SYS_ID_OSAL, NV_PRECFGKEY, NV_OSAL_SUB_ID);
        let active_len = self.server.nv().try_len(
            NV_SYS_ID_OSAL,
            NV_NWK_ACTIVE_KEY_INFO,
            NV_OSAL_SUB_ID,
        );
        let (has_precfg_key, precfg_io_err) = match precfg_len {
            Err(()) => (false, true),
            Ok(None) => (false, false),
            Ok(Some(_)) => {
                let mut buf = Zeroizing::new([0u8; 16]);
                match self.server.nv().get_into(
                    NV_SYS_ID_OSAL,
                    NV_PRECFGKEY,
                    NV_OSAL_SUB_ID,
                    &mut buf[..],
                ) {
                    Some(16) => (*buf != [0u8; 16], false),
                    Some(_) => (false, false),
                    None => (false, true),
                }
            }
        };
        let (has_active_key, active_io_err) = match active_len {
            Err(()) => (false, true),
            Ok(None) => (false, false),
            Ok(Some(_)) => {
                let mut buf = Zeroizing::new([0u8; 17]);
                match self.server.nv().get_into(
                    NV_SYS_ID_OSAL,
                    NV_NWK_ACTIVE_KEY_INFO,
                    NV_OSAL_SUB_ID,
                    &mut buf[..],
                ) {
                    Some(n) if n >= 17 => (buf[1..17] != [0u8; 16], false),
                    Some(_) => (false, false),
                    None => (false, true),
                }
            }
        };
        if !precfg_io_err && !active_io_err && !has_precfg_key && !has_active_key {
            let mut active_key_info = Zeroizing::new([0u8; 17]);
            active_key_info[0] = self
                .host
                .as_ref()
                .map_or(network_key_seq_num, |h| h.config().network_key_seq_num);
            active_key_info[1..17].copy_from_slice(&*key);
            self.server
                .nv_mut()
                .set_osal(NV_NWK_ACTIVE_KEY_INFO, &active_key_info[..]);
        }

        // Notify ZnpServer -> emits ZDO_STATE_CHANGE_IND(0x09) +
        // APP_CNF_BDB_COMMISSIONING_NOTIFICATION(SUCCESS) and initializes
        // EX_NWK_SEC_MATERIAL_TABLE on first boot.
        let effective_ext_pan_id = self.host.as_ref().map_or(extended_pan_id, |h| {
            h.config().extended_pan_id.to_le_bytes()
        });
        let formed_inds = self
            .server
            .set_network_formed(pan_id, effective_ext_pan_id, channel);
        for ind in formed_inds {
            self.push_znp_frame(&ind);
        }

        // Commit the restored (+1024) or initial frame counters immediately and mirror
        // into EX_NWK_SEC_MATERIAL_TABLE[0..4] after `set_network_formed`.
        if !fc_io_err {
            self.persist_host_fc_now(true, now_us);
        }
    }

    // -----------------------------------------------------------------------
    // HostEvent -> ZNP AREQ translation
    // -----------------------------------------------------------------------

    fn handle_host_event(
        &mut self,
        event: &HostEvent,
        now_us: u64,
        link_quality: u8,
        rx_rssi: i8,
        aps_meta: Option<RxApsMeta>,
    ) {
        match event {
            HostEvent::AssociationResponded {
                device_ieee,
                assigned_short,
                status,
            } => {
                if *status == MAC_ASSOC_STATUS_SUCCESS {
                    // Defense-in-depth: never send Transport-Key encrypted with the default
                    // ZigBeeAlliance09 key when bdbJoinUsesInstallCodeKey is active.
                    let refused_missing_ic = self.host.as_ref().is_some_and(|host| {
                        host.join_uses_install_code_key()
                            && bool::from(
                                host.device_link_key(*device_ieee)
                                    .ct_eq(&ZIGBEE_ALLIANCE_09_KEY),
                            )
                    });
                    if !refused_missing_ic && !self.check_or_retry_fc_persist_blocked(now_us) {
                        // Send APS-encrypted Transport-Key using a synchronized APS frame counter
                        // allocated directly from ZigbeeHost so CCM* nonces never collide, and
                        // queue it behind Association Response in indirect_tx_queue.
                        if let Some(aps_fc) = self.alloc_host_aps_fc() {
                            if let Some(host) = self.host.as_mut() {
                                let tc_key =
                                    Zeroizing::new(host.initial_join_link_key(*device_ieee));
                                if let Ok(tk) = host.build_transport_key_spinel(
                                    *assigned_short,
                                    *device_ieee,
                                    aps_fc,
                                    &tc_key,
                                ) {
                                    host.enqueue_assoc_transport_key_for_ieee(
                                        *device_ieee,
                                        *assigned_short,
                                        tk,
                                        now_us,
                                    );
                                }
                            }
                        }
                    }
                    self.push_zdo_tc_dev_ind(
                        *assigned_short,
                        device_ieee.to_le_bytes(),
                        COORD_SHORT_ADDR,
                    );
                    if let Some(host) = self.host.as_mut() {
                        let _ = host.take_addr_table_dirty();
                    }
                    self.save_snapshot_ota(now_us);
                }
            }
            HostEvent::RejoinResponded {
                device_ieee,
                assigned_short,
                status,
                secured,
            } => {
                if *status == MAC_ASSOC_STATUS_SUCCESS && *secured {
                    self.push_zdo_tc_dev_ind(
                        *assigned_short,
                        device_ieee.to_le_bytes(),
                        COORD_SHORT_ADDR,
                    );
                    if self
                        .host
                        .as_deref_mut()
                        .is_some_and(ZigbeeHost::take_addr_table_dirty)
                    {
                        self.prune_stale_assoc_and_groups();
                        self.save_snapshot_ota(now_us);
                    }
                } else if *status == MAC_ASSOC_STATUS_SUCCESS
                    && self
                        .host
                        .as_ref()
                        .is_some_and(|h| h.short_to_ieee(*assigned_short) == Some(*device_ieee))
                {
                    self.register_device_addr_synced(device_ieee.to_le_bytes(), *assigned_short);
                }
            }
            HostEvent::UpdateDevice { parent_short, cmd } => {
                if cmd.status != UpdateDeviceStatus::DeviceLeft {
                    if self
                        .host
                        .as_ref()
                        .is_some_and(|h| h.short_to_ieee(cmd.device_short) == Some(cmd.device_ieee))
                    {
                        self.push_zdo_tc_dev_ind(
                            cmd.device_short,
                            cmd.device_ieee.to_le_bytes(),
                            *parent_short,
                        );
                    }
                    if self
                        .host
                        .as_deref_mut()
                        .is_some_and(ZigbeeHost::take_addr_table_dirty)
                    {
                        self.prune_stale_assoc_and_groups();
                        self.save_snapshot_ota(now_us);
                    }
                } else {
                    self.remove_device_on_leave(cmd.device_short, cmd.device_ieee);
                }
            }
            HostEvent::ApsAck {
                src_addr,
                aps_counter,
                matched_in_flight,
            } => {
                if *matched_in_flight {
                    self.resolve_pending_af_confirms(
                        *src_addr,
                        *aps_counter,
                        ZnpStatus::Success.as_u8(),
                    );
                }
            }
            HostEvent::DeviceAnnounced(annce) => {
                if self
                    .host
                    .as_ref()
                    .is_some_and(|h| h.short_to_ieee(annce.nwk_addr) == Some(annce.ieee_addr))
                {
                    self.emit_zdo_device_announced(annce, now_us);
                }
            }
            HostEvent::ZdoRequestReplied {
                src_addr,
                cluster_id,
                tsn,
            } => {
                self.emit_zdo_request_cb_incoming(*src_addr, *cluster_id, *tsn, aps_meta.as_ref());
            }
            HostEvent::DeviceLeft {
                short_addr,
                ieee,
                rejoin,
            } => {
                self.emit_zdo_leave_ind(*short_addr, *ieee, *rejoin, now_us);
            }
            HostEvent::TclkVerified { device_ieee } => {
                if self
                    .host
                    .as_deref_mut()
                    .is_some_and(ZigbeeHost::take_addr_table_dirty)
                {
                    self.prune_stale_assoc_and_groups();
                    if let Some(new_short) =
                        self.host.as_ref().and_then(|h| h.ieee_to_short(*device_ieee))
                    {
                        if !self.server.assoc_devices().contains(&new_short) {
                            let parent_short = self
                                .host
                                .as_ref()
                                .and_then(|h| {
                                    h.source_routes()
                                        .get_relays(new_short)
                                        .and_then(|r| r.first().copied())
                                })
                                .unwrap_or(COORD_SHORT_ADDR);
                            self.push_zdo_tc_dev_ind(
                                new_short,
                                device_ieee.to_le_bytes(),
                                parent_short,
                            );
                        }
                    }
                    self.save_snapshot_ota(now_us);
                }
            }
            HostEvent::NwkCommand { src_addr, cmd_id } => {
                if *cmd_id == NWK_CMD_ROUTE_RECORD {
                    self.emit_zdo_src_rtg_ind(*src_addr);
                }
            }
            HostEvent::ZclFrame {
                src_addr,
                src_ep,
                cluster_id,
                payload,
            } => {
                let mut zcl_stack = [0u8; MAX_PSDU_LEN];
                let payload_slice: &[u8] = if payload.is_empty() {
                    if let Some(scratch) = self.host.as_deref().map(ZigbeeHost::last_rx_zcl_payload)
                    {
                        let n = scratch.len().min(zcl_stack.len());
                        zcl_stack[..n].copy_from_slice(&scratch[..n]);
                        &zcl_stack[..n]
                    } else {
                        payload.as_slice()
                    }
                } else {
                    payload.as_slice()
                };
                if *src_ep == 0 {
                    self.emit_zdo_incoming_rsp(
                        *src_addr,
                        *cluster_id,
                        payload_slice,
                        aps_meta.as_ref(),
                    );
                } else {
                    self.emit_af_incoming(
                        *src_addr,
                        *src_ep,
                        *cluster_id,
                        payload_slice,
                        link_quality,
                        now_us,
                        aps_meta.as_ref(),
                    );
                }
            }
            HostEvent::InterPanFrame {
                src_pan_id,
                src_ieee,
                src_short,
                cluster_id,
                profile_id: _,
                group_id,
                was_broadcast,
                payload,
            } => {
                self.emit_af_interpan_incoming(
                    *src_pan_id,
                    *src_ieee,
                    *src_short,
                    *cluster_id,
                    *group_id,
                    *was_broadcast,
                    payload,
                    link_quality,
                    now_us,
                );
            }
            HostEvent::GreenPowerFrame {
                seq_num,
                src_addr_mode,
                src_addr,
                gp_mpdu,
                ..
            } => {
                self.handle_green_power_rx_event(
                    *seq_num,
                    *src_addr_mode,
                    *src_addr,
                    gp_mpdu,
                    link_quality,
                    rx_rssi,
                    now_us,
                );
            }
            HostEvent::Disassociated { short_addr, .. } => {
                if let Some(short) = *short_addr {
                    self.server.remove_assoc_short_addr(short);
                    self.assoc_device_ieee.remove(&short);
                    self.remove_from_all_groups(short);
                }
            }
            HostEvent::SpinelControl { .. } | HostEvent::IgnoredMacFrame(_) => {}
            _ => {}
        }
    }

    // -----------------------------------------------------------------------
    // Internal Spinel, Persistence & ZNP helpers
    // -----------------------------------------------------------------------

    pub(crate) fn save_snapshot_ota(&mut self, now_us: u64) {
        if self.last_saved_snapshot_hash.is_some()
            && now_us.saturating_sub(self.last_snapshot_save_us) < OTA_SNAPSHOT_COOLDOWN_US
        {
            self.snapshot_dirty = true;
            return;
        }
        self.save_snapshot_now(now_us);
    }

    pub(crate) fn save_snapshot_now(&mut self, now_us: u64) {
        if self.snapshot_write_blocked {
            return;
        }
        if self
            .snapshot_fail_until_us
            .is_some_and(|until| now_us < until)
        {
            self.snapshot_dirty = true;
            return;
        }
        if let Some(host) = self.host.as_ref() {
            let mut snap = host.export_snapshot();
            snap.gp_keys = self
                .gp_keys
                .iter()
                .take(MAX_GP_KEYS)
                .map(|entry| {
                    let (app_id, device_id, endpoint, gp_app_id) = match entry.id {
                        GpKeyId::SrcId(src_id) => (0x00, u64::from(src_id), 0u8, GpAppId::SrcId),
                        GpKeyId::Ieee { ieee, endpoint } => (0x02, ieee, endpoint, GpAppId::Ieee),
                    };
                    let last_fc = self
                        .gp_replay
                        .as_ref()
                        .and_then(|r| r.get_last_fc_ep(gp_app_id, device_id, endpoint));
                    GpKeySnapshotEntry {
                        app_id,
                        device_id,
                        endpoint,
                        key: *entry.key,
                        last_fc,
                        sec_key_type: entry.sec_key_type & 0x07,
                    }
                })
                .collect();
            snap.gp_replay = self
                .gp_replay
                .as_ref()
                .map(|replay| {
                    replay
                        .iter_entries_with_ep()
                        .map(
                            |(gp_app_id, device_id, endpoint, last_fc)| GpReplaySnapshotEntry {
                                app_id: match gp_app_id {
                                    GpAppId::SrcId => 0x00,
                                    GpAppId::Ieee => 0x02,
                                },
                                device_id,
                                endpoint,
                                last_fc,
                            },
                        )
                        .collect()
                })
                .unwrap_or_default();
            let mut encoded = encode_snapshot(&snap);
            let snap_hash = fxhash64(&encoded);
            if self.last_saved_snapshot_hash == Some(snap_hash) {
                encoded.zeroize();
                self.snapshot_dirty = false;
                self.rx_fc_snapshot_dirty = false;
                self.last_snapshot_save_us = now_us;
                return;
            }
            let persisted = self.server.nv_mut().try_set(
                NV_SYS_ID_INTERNAL,
                NV_ITEM_HOST_SNAPSHOT,
                NV_SUB_HOST_SNAPSHOT,
                &encoded,
            );
            encoded.zeroize();
            if persisted {
                self.last_saved_snapshot_hash = Some(snap_hash);
                self.snapshot_fail_until_us = None;
                self.snapshot_dirty = false;
                self.rx_fc_snapshot_dirty = false;
                self.last_snapshot_save_us = now_us;
            } else {
                self.snapshot_dirty = true;
                self.snapshot_fail_until_us = Some(now_us.saturating_add(NV_FAIL_BACKOFF_US));
            }
        }
    }

    fn read_persisted_fcs(&self) -> (u32, u32, bool) {
        let nv = self.server.nv();
        let (fc_nwk, fc_aps, host_fc_err) = match nv.try_len(
            NV_SYS_ID_INTERNAL,
            NV_ITEM_HOST_FC,
            NV_SUB_HOST_FC,
        ) {
            Err(()) => (0, 0, true),
            Ok(None) => (0, 0, false),
            Ok(Some(8)) => {
                let mut fc_buf = [0u8; 8];
                if nv.get_into(
                    NV_SYS_ID_INTERNAL,
                    NV_ITEM_HOST_FC,
                    NV_SUB_HOST_FC,
                    &mut fc_buf,
                ) == Some(8)
                {
                    (
                        u32::from_le_bytes([fc_buf[0], fc_buf[1], fc_buf[2], fc_buf[3]]),
                        u32::from_le_bytes([fc_buf[4], fc_buf[5], fc_buf[6], fc_buf[7]]),
                        false,
                    )
                } else {
                    (0, 0, true)
                }
            }
            Ok(Some(_)) => (0, 0, false),
        };
        let (sec_mat_fc, sec_mat_err) =
            match nv.try_len(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0) {
                Err(()) => (0, true),
                Ok(None) => (0, false),
                Ok(Some(len)) if len >= 4 => {
                    let mut sec_buf = [0u8; 12];
                    if nv
                        .get_into(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0, &mut sec_buf)
                        .is_some_and(|n| n >= 4)
                    {
                        (
                            u32::from_le_bytes([sec_buf[0], sec_buf[1], sec_buf[2], sec_buf[3]]),
                            false,
                        )
                    } else {
                        (0, true)
                    }
                }
                Ok(Some(_)) => (0, false),
            };
        let (nwk_key_fc, nwk_key_err) =
            match nv.try_len(NV_SYS_ID_OSAL, NV_NWKKEY, NV_OSAL_SUB_ID) {
                Err(()) => (0, true),
                Ok(None) => (0, false),
                Ok(Some(len)) if len >= 21 => {
                    let mut nwkkey = Zeroizing::new([0u8; 21]);
                    if nv
                        .get_into(NV_SYS_ID_OSAL, NV_NWKKEY, NV_OSAL_SUB_ID, &mut nwkkey[..])
                        .is_some_and(|n| n >= 21)
                    {
                        (
                            u32::from_le_bytes([nwkkey[17], nwkkey[18], nwkkey[19], nwkkey[20]]),
                            false,
                        )
                    } else {
                        (0, true)
                    }
                }
                Ok(Some(_)) => (0, false),
            };
        (
            fc_nwk.max(sec_mat_fc.max(nwk_key_fc)),
            fc_aps,
            host_fc_err || sec_mat_err || nwk_key_err,
        )
    }

    fn persist_host_fc_now(&mut self, mirror_sec_material: bool, now_us: u64) -> bool {
        if self.fc_fail_until_us.is_some_and(|until| now_us < until) {
            return false;
        }
        if self.fc_needs_reconcile {
            let (stored_nwk_fc, stored_aps_fc, io_err) = self.read_persisted_fcs();
            if io_err {
                self.fc_fail_until_us = Some(now_us.saturating_add(NV_FAIL_BACKOFF_US));
                return false;
            }
            if let Some(host) = self.host.as_mut() {
                if stored_nwk_fc > 0 {
                    host.raise_nwk_frame_counter(
                        stored_nwk_fc.saturating_add(SNAPSHOT_FC_SAFETY_JUMP),
                    );
                }
                if stored_aps_fc > 0 {
                    host.raise_aps_frame_counter(
                        stored_aps_fc.saturating_add(SNAPSHOT_FC_SAFETY_JUMP),
                    );
                }
            }
            self.fc_needs_reconcile = false;
        }
        let Some(host) = self.host.as_ref() else {
            return true;
        };
        let nwk_fc = host.nwk_frame_counter();
        let aps_fc = host.aps_frame_counter();
        let mut buf = [0u8; 8];
        buf[0..4].copy_from_slice(&nwk_fc.to_le_bytes());
        buf[4..8].copy_from_slice(&aps_fc.to_le_bytes());
        if !self
            .server
            .nv_mut()
            .try_set(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_FC, NV_SUB_HOST_FC, &buf)
        {
            self.fc_fail_until_us = Some(now_us.saturating_add(NV_FAIL_BACKOFF_US));
            return false;
        }
        self.fc_fail_until_us = None;
        if mirror_sec_material {
            // Mirror the live NWK frame counter into EX_NWK_SEC_MATERIAL_TABLE[0..4]
            // on FormNetwork / SoftReset; live SYS_NV_READ queries also overlay the
            // latest in-RAM FC so hot 512-frame steps only touch NV_ITEM_HOST_FC.
            let mut sec_buf = [0u8; 12];
            if self.server.nv().get_into(
                NV_SYS_ID_ZSTACK,
                EX_NWK_SEC_MATERIAL_TABLE,
                0,
                &mut sec_buf,
            ) == Some(12)
            {
                let prev = u32::from_le_bytes([sec_buf[0], sec_buf[1], sec_buf[2], sec_buf[3]]);
                if nwk_fc > prev {
                    sec_buf[0..4].copy_from_slice(&nwk_fc.to_le_bytes());
                    let _ = self.server.nv_mut().try_set(
                        NV_SYS_ID_ZSTACK,
                        EX_NWK_SEC_MATERIAL_TABLE,
                        0,
                        &sec_buf,
                    );
                }
            }
        }
        self.persisted_nwk_fc = nwk_fc;
        self.persisted_aps_fc = aps_fc;
        true
    }

    fn fc_exceeds_safety_jump(&self) -> bool {
        match self.host.as_ref() {
            Some(host) => {
                self.fc_needs_reconcile
                    || self.persisted_nwk_fc == 0
                    || self.persisted_aps_fc == 0
                    || host
                        .nwk_frame_counter()
                        .saturating_sub(self.persisted_nwk_fc)
                        >= FC_PERSIST_HARD_LIMIT
                    || host
                        .aps_frame_counter()
                        .saturating_sub(self.persisted_aps_fc)
                        >= FC_PERSIST_HARD_LIMIT
            }
            None => false,
        }
    }

    fn check_or_retry_fc_persist_blocked(&mut self, now_us: u64) -> bool {
        if self.fc_exceeds_safety_jump() {
            let _ = self.persist_host_fc_now(true, now_us);
            self.fc_exceeds_safety_jump()
        } else {
            false
        }
    }

    fn maybe_persist_host_fc(&mut self, now_us: u64) {
        let needs_persist = match self.host.as_ref() {
            Some(host) => {
                host.nwk_frame_counter()
                    .saturating_sub(self.persisted_nwk_fc)
                    >= FC_PERSIST_STEP
                    || host
                        .aps_frame_counter()
                        .saturating_sub(self.persisted_aps_fc)
                        >= FC_PERSIST_STEP
            }
            None => false,
        };
        if needs_persist {
            let _ = self.persist_host_fc_now(false, now_us);
        }
    }

    fn emit_radio_recovery_frames(&mut self) {
        let init_frames = match self.host.as_mut() {
            Some(host) => host.init_spinel_frames(),
            None => return,
        };
        self.server.clear_interpan_channel();
        for f in init_frames {
            self.push_spinel_tx(&f);
        }
        if let Some(dbm) = self.tx_power_dbm {
            self.push_spinel_set(SpinelProp::PhyTxPower, &[dbm as u8]);
        }
        self.push_spinel_set(SpinelProp::PhyEnabled, &[1]);
        self.push_spinel_set(SpinelProp::MacRawStreamEnabled, &[1]);
    }

    fn push_spinel_tx(&mut self, frame: &[u8]) {
        push_spinel_tx_into(&mut self.spinel_tx, self.use_ot_stream_raw_meta, frame);
    }

    fn flush_host_spinel(&mut self, now_us: u64) {
        if self.server.interpan_channel().is_some() {
            return;
        }
        flush_host_spinel_into(
            self.host.as_deref_mut(),
            &mut self.spinel_tx,
            self.use_ot_stream_raw_meta,
            now_us,
        );
        self.drain_aps_tx_failures_to_af_confirms();
    }

    fn resolve_pending_af_confirms(&mut self, dst_addr: u16, aps_counter: u8, status: u8) {
        let mut i = 0;
        while i < self.pending_af_confirms.len() {
            let entry = self.pending_af_confirms[i];
            if entry.dst_addr == dst_addr && entry.aps_counter == aps_counter {
                self.pending_af_confirms.swap_remove(i);
                self.push_af_data_confirm(status, entry.src_endpoint, entry.trans_id);
            } else {
                i += 1;
            }
        }
    }

    fn drain_canceled_aps_confirms_to_af_confirms(&mut self) {
        let canceled = match self.host.as_mut() {
            Some(host) => host.take_canceled_aps_confirms(),
            None => return,
        };
        for (dst_addr, aps_counter, is_superseded) in canceled {
            let status = if is_superseded {
                ZnpStatus::Success.as_u8()
            } else {
                ZnpStatus::Failure.as_u8()
            };
            self.resolve_pending_af_confirms(dst_addr, aps_counter, status);
        }
    }

    fn expire_pending_af_confirms(&mut self, now_us: u64) {
        let mut i = 0;
        while i < self.pending_af_confirms.len() {
            let entry = self.pending_af_confirms[i];
            if now_us.saturating_sub(entry.enqueued_at_us) >= PENDING_AF_CONFIRM_TIMEOUT_US {
                self.pending_af_confirms.swap_remove(i);
                self.push_af_data_confirm(
                    ZnpStatus::ApsNoAck.as_u8(),
                    entry.src_endpoint,
                    entry.trans_id,
                );
            } else {
                i += 1;
            }
        }
    }

    fn drain_aps_tx_failures_to_af_confirms(&mut self) {
        self.drain_canceled_aps_confirms_to_af_confirms();
        let failures = match self.host.as_mut() {
            Some(host) => host.drain_aps_tx_failures(),
            None => return,
        };
        for (dst_addr, aps_counter) in failures {
            self.resolve_pending_af_confirms(dst_addr, aps_counter, ZnpStatus::ApsNoAck.as_u8());
        }
    }

    pub(crate) fn push_znp_frame(&mut self, frame: &MtFrame) {
        self.push_znp_frame_ref(frame.as_ref());
    }

    pub(crate) fn push_znp_frame_ref(&mut self, frame: MtFrameRef<'_>) {
        push_znp_frame_ref_into(&mut self.znp_tx, frame);
    }

    pub(crate) fn push_znp_frame_with(
        &mut self,
        cmd_type: MtCmdType,
        subsys: MtSubsys,
        cmd1: u8,
        max_payload_len: usize,
        encode: impl FnOnce(&mut [u8]) -> Option<usize>,
    ) {
        let max_p = max_payload_len.min(MAX_PAYLOAD_LEN);
        let cmd0 = MtFrameRef::new(cmd_type, subsys, cmd1, &[]).cmd0();
        self.znp_tx.push_with(max_p + 5, |buf| {
            let payload_len = encode(&mut buf[4..4 + max_p])?;
            if payload_len > max_p {
                return None;
            }
            buf[0] = zigbee_znp::frame::SOF;
            buf[1] = payload_len as u8;
            buf[2] = cmd0;
            buf[3] = cmd1;
            let mut fcs = buf[1] ^ buf[2] ^ buf[3];
            for &b in &buf[4..4 + payload_len] {
                fcs ^= b;
            }
            buf[4 + payload_len] = fcs;
            Some(5 + payload_len)
        });
    }

    fn push_bdb_commissioning_notification(
        &mut self,
        status: u8,
        commissioning_mode: u8,
        remaining_commissioning_modes: u8,
    ) {
        let payload = [status, commissioning_mode, remaining_commissioning_modes];
        self.push_znp_frame_ref(MtFrameRef::areq(
            MtSubsys::AppCnf,
            app_cnf_cmd::BDB_COMMISSIONING_NOTIFICATION,
            &payload,
        ));
    }

    pub(crate) fn remove_device_on_leave(&mut self, short_addr: u16, ieee: u64) {
        let matching_shorts: Vec<u16> = self
            .group_member_ieee
            .iter()
            .filter_map(|(&s, &e)| (e == ieee).then_some(s))
            .collect();
        for old_short in matching_shorts {
            self.remove_from_all_groups(old_short);
            if self
                .host
                .as_ref()
                .is_none_or(|h| h.short_to_ieee(old_short).is_none_or(|e| e == ieee))
            {
                self.server.remove_assoc_short_addr(old_short);
                self.assoc_device_ieee.remove(&old_short);
            }
        }
        let host_allows = self
            .host
            .as_ref()
            .is_none_or(|h| h.short_to_ieee(short_addr).is_none_or(|e| e == ieee));
        let group_allows = self
            .group_member_ieee
            .get(&short_addr)
            .is_none_or(|&e| e == ieee);
        if host_allows && group_allows {
            self.remove_from_all_groups(short_addr);
            self.server.remove_assoc_short_addr(short_addr);
            self.assoc_device_ieee.remove(&short_addr);
        }
    }

    pub(crate) fn prune_stale_assoc_and_groups(&mut self) {
        let invalidated = self.collect_and_prune_stale_assoc(None);
        for stale in invalidated {
            self.remove_from_all_groups(stale);
        }
    }

    fn collect_and_prune_stale_assoc(&mut self, keep_short: Option<u16>) -> Vec<u16> {
        let mut invalidated: Vec<u16> = Vec::new();
        if let Some(host) = self.host.as_ref() {
            while let Some(stale) = self
                .server
                .assoc_devices()
                .iter()
                .copied()
                .find(|&existing| {
                    keep_short != Some(existing)
                        && (host.short_to_ieee(existing).is_none()
                            || self
                                .assoc_device_ieee
                                .get(&existing)
                                .is_some_and(|&prev| host.short_to_ieee(existing) != Some(prev)))
                })
            {
                self.server.remove_assoc_short_addr(stale);
                self.assoc_device_ieee.remove(&stale);
                if !invalidated.contains(&stale) {
                    invalidated.push(stale);
                }
            }
            self.assoc_device_ieee
                .retain(|s, _| self.server.assoc_devices().contains(s));
            for members in self.group_members.values() {
                for &m in members {
                    let is_stale = host.short_to_ieee(m).is_none()
                        || self
                            .group_member_ieee
                            .get(&m)
                            .is_some_and(|&prev| host.short_to_ieee(m) != Some(prev));
                    if keep_short != Some(m) && is_stale && !invalidated.contains(&m) {
                        invalidated.push(m);
                    }
                }
            }
            for members in self.non_ep1_group_members.values() {
                for &(m, _) in members {
                    let is_stale = host.short_to_ieee(m).is_none()
                        || self
                            .group_member_ieee
                            .get(&m)
                            .is_some_and(|&prev| host.short_to_ieee(m) != Some(prev));
                    if keep_short != Some(m) && is_stale && !invalidated.contains(&m) {
                        invalidated.push(m);
                    }
                }
            }
        }
        invalidated
    }

    pub(crate) fn register_device_addr_synced(&mut self, ext_addr: [u8; 8], short_addr: u16) {
        if short_addr == COORD_SHORT_ADDR || short_addr >= 0xFFF8 {
            return;
        }
        let ieee = u64::from_le_bytes(ext_addr);
        let mut invalidated = self.collect_and_prune_stale_assoc(Some(short_addr));
        if let Some((&old_short, _)) = self
            .group_member_ieee
            .iter()
            .find(|&(&s, &e)| e == ieee && s != short_addr)
        {
            if !invalidated.contains(&old_short) {
                invalidated.push(old_short);
            }
        }
        if let Some(&prev_ieee) = self.group_member_ieee.get(&short_addr) {
            if prev_ieee != ieee && !invalidated.contains(&short_addr) {
                invalidated.push(short_addr);
            }
        }
        if self
            .assoc_device_ieee
            .get(&short_addr)
            .is_some_and(|&prev| prev != ieee)
        {
            self.server.remove_assoc_short_addr(short_addr);
            self.assoc_device_ieee.remove(&short_addr);
        }
        let before_first = self.server.assoc_devices().first().copied();
        self.server.register_device_addr(ext_addr, short_addr);
        self.assoc_device_ieee.insert(short_addr, ieee);
        if let Some(evicted) = before_first {
            if evicted != short_addr && !self.server.assoc_devices().contains(&evicted) {
                self.assoc_device_ieee.remove(&evicted);
                if self
                    .host
                    .as_ref()
                    .is_none_or(|h| h.short_to_ieee(evicted).is_none())
                    && !invalidated.contains(&evicted)
                {
                    invalidated.push(evicted);
                }
            }
        }
        for stale in invalidated {
            self.remove_from_all_groups(stale);
        }
    }

    fn alloc_spinel_tid(&mut self) -> u8 {
        let tid = self.spinel_tid;
        self.spinel_tid = if tid >= 15 { 1 } else { tid + 1 };
        tid
    }

    /// Allocate the next APS security frame counter directly from [`ZigbeeHost`]
    /// so CCM* nonces never collide across host and NCP TX paths.
    fn alloc_host_aps_fc(&mut self) -> Option<u32> {
        self.host.as_mut()?.next_aps_frame_counter().ok()
    }

    pub(crate) fn push_spinel_set(&mut self, prop: SpinelProp, payload: &[u8]) {
        let tid = self.alloc_spinel_tid();
        let frame = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, tid),
            cmd: SpinelCmd::PropValueSet,
            prop: Some(prop),
            payload,
        };
        self.spinel_tx.push_with(payload.len() + 16, |out| {
            encode_spinel_frame(&frame, out).ok()
        });
    }

    fn push_spinel_soft_reset_iid(&mut self) {
        let tid = self.alloc_spinel_tid();
        let frame = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, tid),
            cmd: SpinelCmd::SoftResetIid,
            prop: None,
            payload: &[],
        };
        self.spinel_tx
            .push_with(16, |out| encode_spinel_frame(&frame, out).ok());
    }

    fn derive_default_network_key(&self) -> [u8; 16] {
        if let Some(ref seed) = self.tclk_seed {
            let key = derive_domain_key(b"ZIGBEE_NWK_KEY_V1", seed, self.coordinator_ieee);
            if key != [0u8; 16] {
                return key;
            }
        }
        FALLBACK_NETWORK_KEY
    }
}

// ---------------------------------------------------------------------------
// Free helpers (split-borrow friendly & stack-isolated)
// ---------------------------------------------------------------------------

pub(crate) fn push_znp_frame_ref_into(znp_tx: &mut FrameQueue, frame: MtFrameRef<'_>) {
    if frame.payload.len() > MAX_PAYLOAD_LEN {
        return;
    }
    znp_tx.push_with(frame.encoded_len(), |buf| frame.encode_into(buf).ok());
}

#[inline(never)]
fn push_znp_nv_read_with_fc_overlay(
    znp_tx: &mut FrameQueue,
    rsp: MtFrameRef<'_>,
    offset: u16,
    fc_bytes: [u8; 4],
) {
    let total = rsp.payload.len().min(MAX_PAYLOAD_LEN);
    let data_len = usize::from(rsp.payload[1]).min(total.saturating_sub(2));
    let mut patched = [0u8; MAX_PAYLOAD_LEN];
    patched[..total].copy_from_slice(&rsp.payload[..total]);
    let off = usize::from(offset);
    for (i, &b) in fc_bytes.iter().enumerate() {
        if i >= off && i - off < data_len && 2 + (i - off) < total {
            patched[2 + (i - off)] = b;
        }
    }
    push_znp_frame_ref_into(
        znp_tx,
        MtFrameRef::new(rsp.cmd_type, rsp.subsys, rsp.cmd1, &patched[..total]),
    );
}

fn push_spinel_tx_into(spinel_tx: &mut FrameQueue, use_ot_stream_raw_meta: bool, frame: &[u8]) {
    push_spinel_tx_with_channel_into(spinel_tx, use_ot_stream_raw_meta, 0, frame);
}

pub(crate) fn push_spinel_tx_with_channel_into(
    spinel_tx: &mut FrameQueue,
    use_ot_stream_raw_meta: bool,
    channel: u8,
    frame: &[u8],
) {
    if use_ot_stream_raw_meta {
        if let Ok(sp) = decode_spinel_frame(frame) {
            if sp.cmd == SpinelCmd::PropValueSet && sp.prop == Some(SpinelProp::StreamRaw) {
                let psdu = sp.payload;
                if psdu.len() <= MAX_PSDU_LEN {
                    const _: () = assert!(
                        SpinelCmd::PropValueSet.to_u32() < 0x80
                            && SpinelProp::StreamRaw.to_u32() < 0x80
                    );
                    let ack_req = psdu.first().is_some_and(|b| (b & (1 << 5)) != 0);
                    // Trimmed OpenThread StreamRaw TX metadata written directly into spinel_tx:
                    // - ack_req == true,  channel == 0: [hdr, cmd, prop, psdu_len_le(2), psdu]
                    // - ack_req == true,  channel != 0: [hdr, cmd, prop, psdu_len_le(2), psdu, channel]
                    // - ack_req == false:               [hdr, cmd, prop, psdu_len_le(2), psdu, channel, 4, 0]
                    let tail_len = if !ack_req {
                        3
                    } else if channel != 0 {
                        1
                    } else {
                        0
                    };
                    let total_len = 5 + psdu.len() + tail_len;
                    spinel_tx.push_with(total_len, |out| {
                        out[0] = SpinelHeader::new(Iid::Zigbee, 0).to_byte();
                        out[1] = SpinelCmd::PropValueSet as u8;
                        out[2] = SpinelProp::StreamRaw.to_u32() as u8;
                        out[3..5].copy_from_slice(&(psdu.len() as u16).to_le_bytes());
                        out[5..5 + psdu.len()].copy_from_slice(psdu);
                        match tail_len {
                            3 => out[5 + psdu.len()..total_len].copy_from_slice(&[channel, 4, 0]),
                            1 => out[5 + psdu.len()] = channel,
                            _ => {}
                        }
                        Some(total_len)
                    });
                    return;
                }
            }
        }
    }
    spinel_tx.push_slice(frame);
}

pub(crate) fn flush_host_spinel_into(
    host: Option<&mut ZigbeeHost>,
    spinel_tx: &mut FrameQueue,
    use_ot_stream_raw_meta: bool,
    now_us: u64,
) {
    let Some(host) = host else {
        return;
    };
    host.tick_with(now_us, |frame| {
        push_spinel_tx_into(spinel_tx, use_ot_stream_raw_meta, frame);
    });
}

fn sync_group_to_host(
    group_members: &BTreeMap<u16, Vec<u16>>,
    non_ep1_group_members: &BTreeMap<u16, Vec<(u16, u8)>>,
    host: Option<&mut ZigbeeHost>,
    group_id: u16,
) {
    let Some(host) = host else {
        return;
    };
    if non_ep1_group_members
        .get(&group_id)
        .is_some_and(|v| v.iter().any(|&(m, _)| host.short_to_ieee(m).is_some()))
    {
        host.register_group(group_id, core::iter::empty());
    } else {
        let members = group_members
            .get(&group_id)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let valid: Vec<u16> = members
            .iter()
            .copied()
            .filter(|&m| host.short_to_ieee(m).is_some())
            .collect();
        host.register_group(group_id, valid);
    }
}

pub(crate) fn register_group_in(
    group_members: &mut BTreeMap<u16, Vec<u16>>,
    non_ep1_group_members: &BTreeMap<u16, Vec<(u16, u8)>>,
    non_ep1_overflowed: bool,
    host: Option<&mut ZigbeeHost>,
    group_id: u16,
    members: impl IntoIterator<Item = u16>,
) {
    if !group_members.contains_key(&group_id)
        && (non_ep1_overflowed || group_members.len() >= MAX_GROUPS)
    {
        return;
    }
    let entry = group_members.entry(group_id).or_default();
    for m in members {
        if m != COORD_SHORT_ADDR
            && m < 0xFFF8
            && !entry.contains(&m)
            && !host.as_deref().is_some_and(|h| h.short_to_ieee(m).is_none())
        {
            entry.push(m);
        }
    }
    sync_group_to_host(group_members, non_ep1_group_members, host, group_id);
}

pub(crate) fn register_group_member_ep_in(
    group_members: &mut BTreeMap<u16, Vec<u16>>,
    non_ep1_group_members: &mut BTreeMap<u16, Vec<(u16, u8)>>,
    non_ep1_overflowed: &mut bool,
    host: Option<&mut ZigbeeHost>,
    group_id: u16,
    member: u16,
    dst_ep: u8,
) {
    if member == COORD_SHORT_ADDR || member >= 0xFFF8 {
        return;
    }
    if host
        .as_deref()
        .is_some_and(|h| h.short_to_ieee(member).is_none())
    {
        return;
    }
    if dst_ep == 1 {
        register_group_in(
            group_members,
            non_ep1_group_members,
            *non_ep1_overflowed,
            host,
            group_id,
            [member],
        );
        return;
    }
    if !non_ep1_group_members.contains_key(&group_id) && non_ep1_group_members.len() >= MAX_GROUPS {
        *non_ep1_overflowed = true;
        group_members.remove(&group_id);
        if let Some(h) = host {
            h.register_group(group_id, core::iter::empty());
        }
        return;
    }
    let entry = non_ep1_group_members.entry(group_id).or_default();
    if !entry.contains(&(member, dst_ep)) {
        entry.push((member, dst_ep));
    }
    sync_group_to_host(group_members, non_ep1_group_members, host, group_id);
}

pub(crate) fn remove_from_group_ep_in(
    group_members: &mut BTreeMap<u16, Vec<u16>>,
    non_ep1_group_members: &mut BTreeMap<u16, Vec<(u16, u8)>>,
    host: Option<&mut ZigbeeHost>,
    group_id: u16,
    member: u16,
    dst_ep: u8,
) {
    let mut changed = false;
    if dst_ep == 1 {
        if let Some(entry) = group_members.get_mut(&group_id) {
            let before = entry.len();
            entry.retain(|&m| m != member);
            if entry.len() != before {
                changed = true;
                if entry.is_empty() {
                    group_members.remove(&group_id);
                }
            }
        }
    } else if let Some(entry) = non_ep1_group_members.get_mut(&group_id) {
        let before = entry.len();
        entry.retain(|&(m, ep)| !(m == member && ep == dst_ep));
        if entry.len() != before {
            changed = true;
            if entry.is_empty() {
                non_ep1_group_members.remove(&group_id);
            }
        }
    }
    if changed {
        sync_group_to_host(group_members, non_ep1_group_members, host, group_id);
    }
}

pub(crate) fn remove_from_all_groups_ep_in(
    group_members: &mut BTreeMap<u16, Vec<u16>>,
    non_ep1_group_members: &mut BTreeMap<u16, Vec<(u16, u8)>>,
    mut host: Option<&mut ZigbeeHost>,
    member: u16,
    dst_ep: u8,
) {
    let mut affected = Vec::new();
    if dst_ep == 1 {
        for (&group_id, entry) in group_members.iter_mut() {
            let before = entry.len();
            entry.retain(|&m| m != member);
            if entry.len() != before {
                affected.push(group_id);
            }
        }
        group_members.retain(|_, v| !v.is_empty());
    } else {
        for (&group_id, entry) in non_ep1_group_members.iter_mut() {
            let before = entry.len();
            entry.retain(|&(m, ep)| !(m == member && ep == dst_ep));
            if entry.len() != before {
                affected.push(group_id);
            }
        }
        non_ep1_group_members.retain(|_, v| !v.is_empty());
    }
    for group_id in affected {
        sync_group_to_host(
            group_members,
            non_ep1_group_members,
            host.as_deref_mut(),
            group_id,
        );
    }
}

pub(crate) fn remove_from_all_groups_in(
    group_members: &mut BTreeMap<u16, Vec<u16>>,
    non_ep1_group_members: &mut BTreeMap<u16, Vec<(u16, u8)>>,
    mut host: Option<&mut ZigbeeHost>,
    member: u16,
) {
    let mut affected = Vec::new();
    for (&group_id, entry) in group_members.iter_mut() {
        let before = entry.len();
        entry.retain(|&m| m != member);
        if entry.len() != before {
            affected.push(group_id);
        }
    }
    group_members.retain(|_, v| !v.is_empty());
    for (&group_id, entry) in non_ep1_group_members.iter_mut() {
        let before = entry.len();
        entry.retain(|&(m, _)| m != member);
        if entry.len() != before && !affected.contains(&group_id) {
            affected.push(group_id);
        }
    }
    non_ep1_group_members.retain(|_, v| !v.is_empty());
    for group_id in affected {
        sync_group_to_host(
            group_members,
            non_ep1_group_members,
            host.as_deref_mut(),
            group_id,
        );
    }
}

/// Capacity of the live `NV_APS_LINK_KEY_TABLE` / `EX_APS_KEY_DATA_TABLE` overlay:
/// at least 64 slots (Z-Stack default), growing dynamically when >64 Zigbee 3.0 devices
/// have custom Trust Center Link Keys so backup exports never drop keys.
fn live_aps_link_key_cap(host: &ZigbeeHost) -> usize {
    64usize
        .max(host.verified_link_key_count())
        .min(usize::from(u16::MAX))
}

/// Extract the lowest IEEE 802.15.4 channel (11..=26) set in `mask`.
pub(crate) fn first_channel_from_mask(mask: u32) -> Option<u8> {
    (11u8..=26u8).find(|&ch| (mask & (1u32 << ch)) != 0)
}

/// Parse a ZCL client-to-server cluster-specific On/Off command (`0x00` = Off, `0x01` = On)
/// eligible for `StormShaper` coalescing (`disable_default_response == 1`).
pub(crate) fn parse_zcl_on_off_state(data: &[u8]) -> Option<bool> {
    if data.len() < 3 {
        return None;
    }
    let fcf = data[0];
    // Cluster-specific (bits 0..2 == 1), no manufacturer code (bit 2 == 0),
    // client-to-server (bit 3 == 0), disable_default_response == 1 (bit 4 == 1).
    if (fcf & 0x1F) != 0x11 {
        return None;
    }
    match data[2] {
        0x00 => Some(false),
        0x01 => Some(true),
        _ => None,
    }
}

/// Parse a ZCL client-to-server cluster-specific Level Control (`0x0008`) or Color Control
/// (`0x0300`) command eligible for full-group `StormShaper` coalescing
/// (`disable_default_response == 1`).
pub(crate) fn parse_coalesced_light_zcl(cluster_id: u16, data: &[u8]) -> Option<CoalescedZclCmd> {
    if data.len() < 3 || (data[0] & 0x1F) != 0x11 {
        return None;
    }
    let cmd_id = data[2];
    let valid_len = match (cluster_id, cmd_id) {
        (CLUSTER_LEVEL_CONTROL, ZCL_CMD_LEVEL_MOVE_TO_LEVEL) => matches!(data.len(), 6 | 8),
        (CLUSTER_LEVEL_CONTROL, ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF) => data.len() == 6,
        (CLUSTER_COLOR_CONTROL, ZCL_CMD_COLOR_MOVE_TO_HUE_AND_SATURATION) => {
            matches!(data.len(), 7 | 9)
        }
        (CLUSTER_COLOR_CONTROL, ZCL_CMD_COLOR_MOVE_TO_COLOR) => matches!(data.len(), 9 | 11),
        (CLUSTER_COLOR_CONTROL, ZCL_CMD_COLOR_MOVE_TO_COLOR_TEMPERATURE) => {
            matches!(data.len(), 7 | 9)
        }
        _ => false,
    };
    if !valid_len {
        return None;
    }
    let body = &data[3..];
    let mut payload = [0u8; 8];
    payload[..body.len()].copy_from_slice(body);
    Some(CoalescedZclCmd {
        cluster_id,
        cmd_id,
        payload,
        payload_len: body.len() as u8,
    })
}

/// Parse a ZCL client-to-server Groups::AddGroup (`0x00`) command and return its `group_id`.
pub(crate) fn parse_zcl_add_group_id(data: &[u8]) -> Option<u16> {
    if data.len() < 5 {
        return None;
    }
    let fcf = data[0];
    if (fcf & 0x0F) != 0x01 {
        return None;
    }
    if data[2] != 0x00 {
        return None;
    }
    Some(u16::from_le_bytes([data[3], data[4]]))
}

/// Parse a ZCL client-to-server Groups::RemoveGroup (`0x03`) command and return its `group_id`.
pub(crate) fn parse_zcl_remove_group_id(data: &[u8]) -> Option<u16> {
    if data.len() < 5 {
        return None;
    }
    let fcf = data[0];
    if (fcf & 0x0F) != 0x01 {
        return None;
    }
    if data[2] != 0x03 {
        return None;
    }
    Some(u16::from_le_bytes([data[3], data[4]]))
}

/// Return `true` if `data` is a ZCL client-to-server Groups::RemoveAllGroups (`0x04`) command.
pub(crate) fn is_zcl_remove_all_groups(data: &[u8]) -> bool {
    data.len() >= 3 && (data[0] & 0x0F) == 0x01 && data[2] == 0x04
}

/// Fast `#![no_std]` 64-bit FxHash for skipping identical NVS snapshot writes.
fn fxhash64(bytes: &[u8]) -> u64 {
    const K: u64 = 0x517c_c1b7_2722_0a95;
    let mut hash: u64 = 0;
    let mut chunks = bytes.chunks_exact(8);
    for chunk in &mut chunks {
        let word = u64::from_le_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        hash = (hash.rotate_left(5) ^ word).wrapping_mul(K);
    }
    for &b in chunks.remainder() {
        hash = (hash.rotate_left(5) ^ u64::from(b)).wrapping_mul(K);
    }
    hash
}
