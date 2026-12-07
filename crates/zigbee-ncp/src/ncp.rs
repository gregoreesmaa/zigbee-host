//! Core `ZigbeeNcp<N: NvStore>` state machine wiring `ZnpServer` ↔ `ZigbeeHost`.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use ieee802154_core::frame::MAX_PSDU_LEN;
use ieee802154_core::spinel::{
    decode_spinel_frame, decode_stream_raw_rx, decode_uint21, encode_spinel_frame, Iid, SpinelCmd,
    SpinelFrame, SpinelHeader, SpinelProp,
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};
use zigbee_host::green_power::GpReplayTable;
use zigbee_host::security::ZIGBEE_ALLIANCE_09_KEY;
use zigbee_host::{
    decode_snapshot, decrypt_gp_frame_into, derive_domain_key, encode_snapshot, parse_gp_frame,
    ApsDeliveryMode, ApsFrameType, ApsHeader, CoalescedZclCmd, GpAppId, GpDirection, GpFrameType,
    GpKeySnapshotEntry, GpReplaySnapshotEntry, GpSecurityLevel, HostError, HostEvent,
    LocalEndpointDesc, RxApsMeta, UpdateDeviceStatus, ZigbeeHost, ZigbeeHostConfig,
    CLUSTER_COLOR_CONTROL, CLUSTER_GREEN_POWER, CLUSTER_GROUPS, CLUSTER_LEVEL_CONTROL,
    CLUSTER_ON_OFF, CLUSTER_TOUCHLINK, ENDPOINT_GREEN_POWER, LINK_STATUS_JITTER_US,
    MAC_ASSOC_STATUS_SUCCESS, NWK_CMD_ROUTE_RECORD, PROFILE_GP, PROFILE_HA, PROFILE_ZDO,
    PROFILE_ZLL, SNAPSHOT_FC_SAFETY_JUMP, ZCL_CMD_COLOR_MOVE_TO_COLOR,
    ZCL_CMD_COLOR_MOVE_TO_COLOR_TEMPERATURE, ZCL_CMD_COLOR_MOVE_TO_HUE_AND_SATURATION,
    ZCL_CMD_LEVEL_MOVE_TO_LEVEL, ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
};
use zigbee_znp::nv::{
    EX_ADDRMGR, EX_APS_KEY_DATA_TABLE, EX_DEVICE_LIST, EX_LEGACY_ZNP, EX_NWK_SEC_MATERIAL_TABLE,
    EX_TCLK_TABLE, NV_APS_LINK_KEY_TABLE, NV_NIB, NV_NWKKEY, NV_NWK_ACTIVE_KEY_INFO,
    NV_OSAL_SUB_ID, NV_PRECFGKEY, NV_SYS_ID_OSAL, NV_SYS_ID_ZSTACK, NV_TCLK_SEED,
};
use zigbee_znp::{
    af_cmd, app_cnf_cmd, bdb_mode, gp_cmd, sys_cmd, zdo_cmd, AfIncomingMsgExtRef, AfIncomingMsgRef,
    AfSendRequestRef, InterPanCtlCmd, MtCmdType, MtFrame, MtFrameDecoder, MtFrameRef, MtSubsys,
    NvStore, SysNvKeyReq, SysNvReadReq, SysOsalNvLengthReq, SysOsalNvReadExtReq, SysOsalNvReadReq,
    ZdoLeaveInd, ZdoMsgCbIncomingRef, ZnpActionRef, ZnpServer, ZnpStatus, MAX_PAYLOAD_LEN,
};

/// Default fallback 128-bit Zigbee network key when the host forms a network
/// without first writing `NV_PRECFGKEY` and no `tclk_seed` was supplied.
const FALLBACK_NETWORK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];

/// Coordinator short address (`0x0000`).
const COORD_SHORT_ADDR: u16 = 0x0000;
/// IEEE 802.15.4 MAC broadcast short address (`0xFFFF`).
const MAC_BROADCAST_ADDR: u16 = 0xFFFF;
/// Zigbee NWK broadcast to all rx-on-when-idle devices (`0xFFFD`).
const NWK_BROADCAST_RX_ON_IDLE: u16 = 0xFFFD;
/// Zigbee NWK broadcast to all routers & coordinator (`0xFFFC`).
const NWK_BROADCAST_ROUTERS: u16 = 0xFFFC;
/// Zigbee ZDO Device_annce cluster ID (`0x0013`).
const ZDO_DEVICE_ANNCE_CLUSTER: u16 = 0x0013;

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
/// Maximum number of Zigbee groups tracked in `group_members`.
const MAX_GROUPS: usize = 64;
/// Maximum number of provisioned Green Power device keys cached in RAM.
const MAX_GP_KEYS: usize = 32;

/// Flat byte-arena queue storing variable-length frames with zero per-frame heap allocations
/// in steady state.
struct FrameQueue {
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

/// Copy-only server actions deferred until `ZnpServer::handle_frame_ref_with_addr_lookup`
/// releases its mutable borrow of `self.server`, preserving SRSP-before-AREQ wire order.
#[derive(Clone, Copy)]
enum DeferredServerAction {
    FormNetwork {
        channel_mask: u32,
        pan_id: u16,
        extended_pan_id: [u8; 8],
        network_key: Option<[u8; 16]>,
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

/// Green Power device key identifier (`ApplicationID` `0x00` = SrcId, `0x02` = IEEE).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GpKeyId {
    SrcId(u32),
    Ieee(u64),
}

impl GpKeyId {
    fn to_app_and_device_id(self) -> (GpAppId, u64) {
        match self {
            Self::SrcId(id) => (GpAppId::SrcId, u64::from(id)),
            Self::Ieee(ieee) => (GpAppId::Ieee, ieee),
        }
    }
}

/// Authoritative live NV `SYS_NV_READ` / `SYS_OSAL_NV_READ*` overlay result when `self.host.is_some()`.
enum LiveNvReadOverlay {
    AddrMgr {
        offset: u16,
        max_len: u8,
        rec: [u8; 11],
    },
    TclkEntry {
        offset: u16,
        max_len: u8,
    },
    ApsKeyData {
        offset: u16,
        max_len: u8,
        rec: Zeroizing<[u8; 24]>,
    },
    ApsLinkKeyTable {
        offset: u16,
        max_len: Option<u8>,
        table: Vec<u8>,
    },
    NotFound,
}

/// Authoritative live NV length overlay (`SYS_NV_LENGTH` -> `u32`, `SYS_OSAL_NV_LENGTH` -> `u16`).
#[derive(Clone, Copy)]
enum LiveNvLenOverlay {
    U32(u32),
    U16(u16),
}

/// Complete onboard Zigbee 3.0 Network Co-Processor bridging Z-Stack 3.x.0 ZNP
/// serial MT frames to OpenThread Multi-IID Spinel (`IID 1`) radio frames.
pub struct ZigbeeNcp<N: NvStore> {
    server: ZnpServer<N>,
    decoder: MtFrameDecoder,
    host: Option<Box<ZigbeeHost>>,
    coordinator_ieee: u64,
    tclk_seed: Option<[u8; 32]>,
    znp_tx: FrameQueue,
    spinel_tx: FrameQueue,
    permit_join_was_open: bool,
    pending_install_codes: Vec<(u8, u64, ZeroizedBytes)>,
    use_ot_stream_raw_meta: bool,
    tx_power_dbm: Option<i8>,
    snapshot_dirty: bool,
    rx_fc_snapshot_dirty: bool,
    last_snapshot_save_us: u64,
    last_tick_us: u64,
    boot_mtorr_due_us: Option<u64>,
    persisted_nwk_fc: u32,
    persisted_aps_fc: u32,
    group_members: BTreeMap<u16, Vec<u16>>,
    spinel_tid: u8,
    zdo_tsn: u8,
    init_nwk_fc: u32,
    init_aps_fc: u32,
    gp_replay: Option<Box<GpReplayTable>>,
    gp_keys: Vec<(GpKeyId, Zeroizing<[u8; 16]>)>,
}

impl<N: NvStore> Drop for ZigbeeNcp<N> {
    fn drop(&mut self) {
        if let Some(ref mut seed) = self.tclk_seed {
            seed.zeroize();
        }
    }
}

impl<N: NvStore> ZigbeeNcp<N> {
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
            last_tick_us: 0,
            boot_mtorr_due_us: None,
            persisted_nwk_fc: 0,
            persisted_aps_fc: 0,
            group_members: BTreeMap::new(),
            spinel_tid: 1,
            zdo_tsn: 1,
            init_nwk_fc: 1,
            init_aps_fc: 1,
            gp_replay: None,
            gp_keys: Vec::new(),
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
            let _ = self.persist_host_fc_now(true);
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
            self.host.as_deref_mut(),
            group_id,
            members,
        );
    }

    fn remove_from_all_groups(&mut self, member: u16) {
        remove_from_all_groups_in(&mut self.group_members, self.host.as_deref_mut(), member);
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

            // Track ZDO_EXT_ADD_GROUP (subsys=Zdo, cmd1=0x4B: ep(1) + group_id(2)).
            if frame.subsys == MtSubsys::Zdo
                && frame.cmd1 == zdo_cmd::EXT_ADD_GROUP
                && frame.payload.len() >= 3
            {
                let group_id = u16::from_le_bytes([frame.payload[1], frame.payload[2]]);
                if self.group_members.contains_key(&group_id)
                    || self.group_members.len() < MAX_GROUPS
                {
                    self.group_members.entry(group_id).or_default();
                }
            }

            // Capture Green Power device key from GP_SEC_RSP (subsys=Gp 0x15, cmd1=0x02):
            // [status(1), handle(1), app_id(1), src_id(4), ieee(8), ep(1), sec_lvl(1), key_type(1), key(16), ...]
            if frame.subsys == MtSubsys::Gp
                && frame.cmd1 == gp_cmd::SEC_RSP
                && frame.payload.len() >= 34
                && frame.payload[0] == 0x00
            {
                let key_id = match frame.payload[2] {
                    0x00 => {
                        let src_id = u32::from_le_bytes([
                            frame.payload[3],
                            frame.payload[4],
                            frame.payload[5],
                            frame.payload[6],
                        ]);
                        (src_id != 0).then_some(GpKeyId::SrcId(src_id))
                    }
                    0x02 => {
                        let ieee = u64::from_le_bytes([
                            frame.payload[7],
                            frame.payload[8],
                            frame.payload[9],
                            frame.payload[10],
                            frame.payload[11],
                            frame.payload[12],
                            frame.payload[13],
                            frame.payload[14],
                        ]);
                        (ieee != 0).then_some(GpKeyId::Ieee(ieee))
                    }
                    _ => None,
                };
                if let Some(key_id) = key_id {
                    let mut key = Zeroizing::new([0u8; 16]);
                    key.copy_from_slice(&frame.payload[18..34]);
                    if *key != [0u8; 16] {
                        let mut mutated = false;
                        if let Some((_, existing)) =
                            self.gp_keys.iter_mut().find(|(id, _)| *id == key_id)
                        {
                            if !bool::from(existing.ct_eq(&*key)) {
                                *existing = key;
                                if let Some(replay) = self.gp_replay.as_deref_mut() {
                                    let (app_id, dev_id) = key_id.to_app_and_device_id();
                                    replay.remove(app_id, dev_id);
                                }
                                mutated = true;
                            }
                        } else {
                            if self.gp_keys.len() >= MAX_GP_KEYS {
                                self.gp_keys.remove(0);
                            }
                            self.gp_keys.push((key_id, key));
                            mutated = true;
                        }
                        if mutated {
                            self.snapshot_dirty = true;
                            if self.host.is_some() {
                                self.save_snapshot_now(now_us);
                            }
                        }
                    }
                }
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
                self.check_or_retry_fc_persist_blocked()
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

            // Authoritative deterministic live NV overlays when `self.host.is_some()`:
            // - `EX_ADDRMGR` (11 B: user, short, ieee)
            // - `EX_TCLK_TABLE` (19 B zeroed so stale raw seed-derived TCLKs never conflict with live link keys)
            // - `NV_APS_LINK_KEY_TABLE` (2 + cap * 5 B: header + cap × (ami, key_nv_id, auth_opt))
            // - `EX_APS_KEY_DATA_TABLE` (24 B: link_key(16), tx_fc(4), rx_fc(4))
            let nv_live_read_overlay: Option<LiveNvReadOverlay> = if frame.subsys == MtSubsys::Sys {
                self.host.as_ref().and_then(|host| match frame.cmd1 {
                    sys_cmd::NV_READ => {
                        let req = SysNvReadReq::decode(frame.payload).ok()?;
                        if req.sys_id == NV_SYS_ID_ZSTACK && req.item_id == EX_ADDRMGR {
                            if let Some((short_addr, ext_addr, _)) =
                                host.export_device_entries().nth(usize::from(req.sub_id))
                            {
                                let mut rec = [0u8; 11];
                                rec[0] = if short_addr != 0 && short_addr < 0xFFF8 {
                                    0x01 // ADDRMGR_USER_ASSOC
                                } else {
                                    0x02 // ADDRMGR_USER_SECURITY
                                };
                                rec[1..3].copy_from_slice(&short_addr.to_le_bytes());
                                rec[3..11].copy_from_slice(&ext_addr.to_le_bytes());
                                return Some(LiveNvReadOverlay::AddrMgr {
                                    offset: req.offset,
                                    max_len: req.len,
                                    rec,
                                });
                            } else if req.sub_id < 64 {
                                return Some(LiveNvReadOverlay::AddrMgr {
                                    offset: req.offset,
                                    max_len: req.len,
                                    rec: [0u8; 11],
                                });
                            } else {
                                return Some(LiveNvReadOverlay::NotFound);
                            }
                        }
                        if req.sys_id == NV_SYS_ID_ZSTACK && req.item_id == EX_TCLK_TABLE {
                            if req.sub_id < 64 {
                                return Some(LiveNvReadOverlay::TclkEntry {
                                    offset: req.offset,
                                    max_len: req.len,
                                });
                            } else {
                                return Some(LiveNvReadOverlay::NotFound);
                            }
                        }
                        if req.sys_id == NV_SYS_ID_ZSTACK && req.item_id == EX_APS_KEY_DATA_TABLE {
                            let cap = live_aps_link_key_cap(host);
                            if usize::from(req.sub_id) < cap {
                                let mut rec = Zeroizing::new([0u8; 24]);
                                if let Some(lk) = host
                                    .export_device_entries()
                                    .filter_map(|(_, _, lk)| lk)
                                    .nth(usize::from(req.sub_id))
                                {
                                    rec[0..16].copy_from_slice(lk);
                                    rec[16..20]
                                        .copy_from_slice(&host.aps_frame_counter().to_le_bytes());
                                }
                                return Some(LiveNvReadOverlay::ApsKeyData {
                                    offset: req.offset,
                                    max_len: req.len,
                                    rec,
                                });
                            } else {
                                return Some(LiveNvReadOverlay::NotFound);
                            }
                        }
                        if (req.sys_id == NV_SYS_ID_OSAL
                            && req.item_id == NV_APS_LINK_KEY_TABLE
                            && req.sub_id == NV_OSAL_SUB_ID)
                            || (req.sys_id == NV_SYS_ID_ZSTACK
                                && req.item_id == EX_LEGACY_ZNP
                                && req.sub_id == NV_APS_LINK_KEY_TABLE)
                        {
                            return Some(LiveNvReadOverlay::ApsLinkKeyTable {
                                offset: req.offset,
                                max_len: Some(req.len),
                                table: build_live_aps_link_key_table(host),
                            });
                        }
                        None
                    }
                    sys_cmd::OSAL_NV_READ => {
                        let req = SysOsalNvReadReq::decode(frame.payload).ok()?;
                        if req.id == NV_APS_LINK_KEY_TABLE {
                            Some(LiveNvReadOverlay::ApsLinkKeyTable {
                                offset: u16::from(req.offset),
                                max_len: None,
                                table: build_live_aps_link_key_table(host),
                            })
                        } else {
                            None
                        }
                    }
                    sys_cmd::OSAL_NV_READ_EXT => {
                        let req = SysOsalNvReadExtReq::decode(frame.payload).ok()?;
                        if req.id == NV_APS_LINK_KEY_TABLE {
                            Some(LiveNvReadOverlay::ApsLinkKeyTable {
                                offset: req.offset,
                                max_len: None,
                                table: build_live_aps_link_key_table(host),
                            })
                        } else {
                            None
                        }
                    }
                    _ => None,
                })
            } else {
                None
            };

            let nv_live_len_overlay: Option<LiveNvLenOverlay> = if frame.subsys == MtSubsys::Sys {
                self.host.as_ref().and_then(|host| match frame.cmd1 {
                    sys_cmd::NV_LENGTH => {
                        let req = SysNvKeyReq::decode(frame.payload).ok()?;
                        if req.sys_id == NV_SYS_ID_ZSTACK && req.item_id == EX_ADDRMGR {
                            let len = if req.sub_id < 64
                                || host
                                    .export_device_entries()
                                    .nth(usize::from(req.sub_id))
                                    .is_some()
                            {
                                11
                            } else {
                                0
                            };
                            Some(LiveNvLenOverlay::U32(len))
                        } else if req.sys_id == NV_SYS_ID_ZSTACK && req.item_id == EX_TCLK_TABLE {
                            Some(LiveNvLenOverlay::U32(if req.sub_id < 64 { 19 } else { 0 }))
                        } else if req.sys_id == NV_SYS_ID_ZSTACK
                            && req.item_id == EX_APS_KEY_DATA_TABLE
                        {
                            let cap = live_aps_link_key_cap(host);
                            Some(LiveNvLenOverlay::U32(if usize::from(req.sub_id) < cap {
                                24
                            } else {
                                0
                            }))
                        } else if (req.sys_id == NV_SYS_ID_OSAL
                            && req.item_id == NV_APS_LINK_KEY_TABLE
                            && req.sub_id == NV_OSAL_SUB_ID)
                            || (req.sys_id == NV_SYS_ID_ZSTACK
                                && req.item_id == EX_LEGACY_ZNP
                                && req.sub_id == NV_APS_LINK_KEY_TABLE)
                        {
                            let len = (2 + live_aps_link_key_cap(host) * 5) as u32;
                            Some(LiveNvLenOverlay::U32(len))
                        } else {
                            None
                        }
                    }
                    sys_cmd::OSAL_NV_LENGTH => {
                        let req = SysOsalNvLengthReq::decode(frame.payload).ok()?;
                        if req.id == NV_APS_LINK_KEY_TABLE {
                            let len = (2 + live_aps_link_key_cap(host) * 5)
                                .min(usize::from(u16::MAX))
                                as u16;
                            Some(LiveNvLenOverlay::U16(len))
                        } else {
                            None
                        }
                    }
                    _ => None,
                })
            } else {
                None
            };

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

            let mut deferred = [None; 2];
            let mut deferred_len = 0usize;
            let mut pending_af_confirm: Option<(u8, u8, u8)> = None;
            let mut sent_spinel = false;
            let mut gp_keys_mutated = false;

            {
                let server = &mut self.server;
                let znp_tx = &mut self.znp_tx;
                let spinel_tx = &mut self.spinel_tx;
                let host = &mut self.host;
                let group_members = &mut self.group_members;
                let gp_keys = &mut self.gp_keys;
                let gp_replay = &mut self.gp_replay;
                let pending_install_codes = &mut self.pending_install_codes;
                let zdo_tsn = &mut self.zdo_tsn;
                let use_ot_meta = self.use_ot_stream_raw_meta;
                let last_tick_us = self.last_tick_us;

                if let Some(ref overlay) = nv_live_read_overlay {
                    match overlay {
                        LiveNvReadOverlay::AddrMgr {
                            offset,
                            max_len,
                            rec,
                        } => {
                            let off = usize::from(*offset);
                            if off <= rec.len() {
                                let avail = rec.len() - off;
                                let take = usize::from(*max_len).min(avail);
                                let mut out = [0u8; 2 + 11];
                                out[0] = ZnpStatus::Success.as_u8();
                                out[1] = take as u8;
                                out[2..2 + take].copy_from_slice(&rec[off..off + take]);
                                push_znp_frame_ref_into(
                                    znp_tx,
                                    MtFrameRef::srsp(MtSubsys::Sys, frame.cmd1, &out[..2 + take]),
                                );
                            } else {
                                let out = [ZnpStatus::InvalidParam.as_u8(), 0];
                                push_znp_frame_ref_into(
                                    znp_tx,
                                    MtFrameRef::srsp(MtSubsys::Sys, frame.cmd1, &out),
                                );
                            }
                        }
                        LiveNvReadOverlay::TclkEntry { offset, max_len } => {
                            const TCLK_REC_LEN: usize = 19;
                            let off = usize::from(*offset);
                            if off <= TCLK_REC_LEN {
                                let avail = TCLK_REC_LEN - off;
                                let take = usize::from(*max_len).min(avail);
                                let mut out = [0u8; 2 + TCLK_REC_LEN];
                                out[0] = ZnpStatus::Success.as_u8();
                                out[1] = take as u8;
                                push_znp_frame_ref_into(
                                    znp_tx,
                                    MtFrameRef::srsp(MtSubsys::Sys, frame.cmd1, &out[..2 + take]),
                                );
                            } else {
                                let out = [ZnpStatus::InvalidParam.as_u8(), 0];
                                push_znp_frame_ref_into(
                                    znp_tx,
                                    MtFrameRef::srsp(MtSubsys::Sys, frame.cmd1, &out),
                                );
                            }
                        }
                        LiveNvReadOverlay::ApsKeyData {
                            offset,
                            max_len,
                            rec,
                        } => {
                            let off = usize::from(*offset);
                            if off <= rec.len() {
                                let avail = rec.len() - off;
                                let take = usize::from(*max_len).min(avail);
                                let mut out = Zeroizing::new([0u8; 2 + 24]);
                                out[0] = ZnpStatus::Success.as_u8();
                                out[1] = take as u8;
                                out[2..2 + take].copy_from_slice(&rec[off..off + take]);
                                push_znp_frame_ref_into(
                                    znp_tx,
                                    MtFrameRef::srsp(MtSubsys::Sys, frame.cmd1, &out[..2 + take]),
                                );
                            } else {
                                let out = [ZnpStatus::InvalidParam.as_u8(), 0];
                                push_znp_frame_ref_into(
                                    znp_tx,
                                    MtFrameRef::srsp(MtSubsys::Sys, frame.cmd1, &out),
                                );
                            }
                        }
                        LiveNvReadOverlay::ApsLinkKeyTable {
                            offset,
                            max_len,
                            table,
                        } => {
                            let off = usize::from(*offset);
                            if off <= table.len() {
                                let avail = table.len() - off;
                                let take = max_len
                                    .map_or(avail, |m| usize::from(m).min(avail))
                                    .min(248);
                                let mut out = [0u8; 2 + 248];
                                out[0] = ZnpStatus::Success.as_u8();
                                out[1] = take as u8;
                                out[2..2 + take].copy_from_slice(&table[off..off + take]);
                                push_znp_frame_ref_into(
                                    znp_tx,
                                    MtFrameRef::srsp(MtSubsys::Sys, frame.cmd1, &out[..2 + take]),
                                );
                            } else {
                                let out = [ZnpStatus::InvalidParam.as_u8(), 0];
                                push_znp_frame_ref_into(
                                    znp_tx,
                                    MtFrameRef::srsp(MtSubsys::Sys, frame.cmd1, &out),
                                );
                            }
                        }
                        LiveNvReadOverlay::NotFound => {
                            let out = [ZnpStatus::NvOperFailed.as_u8(), 0];
                            push_znp_frame_ref_into(
                                znp_tx,
                                MtFrameRef::srsp(MtSubsys::Sys, frame.cmd1, &out),
                            );
                        }
                    }
                } else if let Some(len_overlay) = nv_live_len_overlay {
                    match len_overlay {
                        LiveNvLenOverlay::U32(len) => {
                            let len_bytes = len.to_le_bytes();
                            push_znp_frame_ref_into(
                                znp_tx,
                                MtFrameRef::srsp(MtSubsys::Sys, sys_cmd::NV_LENGTH, &len_bytes),
                            );
                        }
                        LiveNvLenOverlay::U16(len) => {
                            let len_bytes = len.to_le_bytes();
                            push_znp_frame_ref_into(
                                znp_tx,
                                MtFrameRef::srsp(
                                    MtSubsys::Sys,
                                    sys_cmd::OSAL_NV_LENGTH,
                                    &len_bytes,
                                ),
                            );
                        }
                    }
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
                                let (status, gp_mutated) = handle_send_af_data(
                                    host.as_deref_mut(),
                                    group_members,
                                    gp_keys,
                                    gp_replay,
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
                                pending_af_confirm = Some((status, req.src_endpoint, req.trans_id));
                                sent_spinel = true;
                            }
                            ZnpActionRef::SendZdo {
                                cluster_id,
                                payload,
                            } => {
                                handle_send_zdo(
                                    host.as_deref_mut(),
                                    spinel_tx,
                                    use_ot_meta,
                                    interpan_active,
                                    fc_persist_blocked,
                                    zdo_tsn,
                                    cluster_id,
                                    payload,
                                    now_us,
                                );
                                sent_spinel = true;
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

            if gp_keys_mutated {
                self.snapshot_dirty = true;
                if self.host.is_some() {
                    self.save_snapshot_now(now_us);
                }
            }

            if let Some((status, endpoint, trans_id)) = pending_af_confirm {
                self.push_af_data_confirm(status, endpoint, trans_id);
            }

            for act in deferred.into_iter().take(deferred_len).flatten() {
                self.execute_deferred_action(act, now_us);
            }

            if sent_spinel {
                self.maybe_persist_host_fc();
            }
        });
        self.decoder = decoder;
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
                        (p, Some(meta.lqi), meta.rssi)
                    }
                    _ => (sp.payload, None, 0),
                }
            } else {
                (sp.payload, None, 0)
            };

        let (event, aps_meta) = match self.host.as_mut() {
            Some(host) => host.handle_mac_psdu_rx_raw(psdu, rx_lqi_opt, now_us)?,
            None => return Ok(None),
        };
        let rx_lqi = rx_lqi_opt.unwrap_or(DEFAULT_LINK_QUALITY);

        // Flush any immediate Spinel replies generated by `handle_mac_psdu_rx_raw`
        // (Beacon response, Association response, Rejoin response, APS ACK,
        // ZDO auto-replies, TCLK Transport-Key/Confirm-Key).
        if !self.check_or_retry_fc_persist_blocked() {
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
        self.handle_host_event(&event, now_us, rx_lqi, rx_rssi, aps_meta);
        if let Some(host) = self.host.as_mut() {
            if host.take_addr_table_dirty() {
                self.snapshot_dirty = true;
            }
            if host.take_rx_fc_dirty() {
                self.rx_fc_snapshot_dirty = true;
            }
        }
        self.maybe_persist_host_fc();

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

        if !self.check_or_retry_fc_persist_blocked() {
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
        self.maybe_persist_host_fc();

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
                if self.check_or_retry_fc_persist_blocked() {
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
                if self.check_or_retry_fc_persist_blocked() {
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
                match InterPanCtlCmd::from_u8(cmd) {
                    Some(InterPanCtlCmd::Set) => {
                        if self.host.is_some() {
                            if let Some(ch) = channel {
                                self.push_spinel_set(SpinelProp::PhyChan, &[ch]);
                            }
                        }
                    }
                    Some(InterPanCtlCmd::Clr) => {
                        if let Some(ch) = self.host.as_ref().map(|h| h.config().channel) {
                            self.push_spinel_set(SpinelProp::PhyChan, &[ch]);
                        }
                    }
                    Some(InterPanCtlCmd::Reg | InterPanCtlCmd::Chk) | None => {}
                }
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
                    if clear_state {
                        self.group_members.clear();
                    }
                } else if self.host.is_some() && (self.snapshot_dirty || self.rx_fc_snapshot_dirty)
                {
                    self.save_snapshot_now(now_us);
                }
                if self.host.is_some() {
                    let _ = self.persist_host_fc_now(true);
                }
                self.host = None;
                self.boot_mtorr_due_us = None;
                self.persisted_nwk_fc = 0;
                self.persisted_aps_fc = 0;
                self.permit_join_was_open = false;
                self.pending_install_codes.clear();
                self.gp_replay = None;
                self.gp_keys.clear();
                self.push_spinel_soft_reset_iid();
            }
        }
    }

    #[inline(never)]
    fn handle_form_network(
        &mut self,
        channel_mask: u32,
        pan_id: u16,
        extended_pan_id: [u8; 8],
        network_key: Option<[u8; 16]>,
        now_us: u64,
    ) {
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
        let persisted_snap = self
            .server
            .nv()
            .get(
                NV_SYS_ID_INTERNAL,
                NV_ITEM_HOST_SNAPSHOT,
                NV_SUB_HOST_SNAPSHOT,
            )
            .and_then(|mut raw| {
                let decoded = decode_snapshot(&raw).ok();
                raw.zeroize();
                decoded
            });

        // Load any persisted hot NWK/APS frame counters from NV_ITEM_HOST_FC.
        let (fc_nwk, fc_aps) = {
            let mut fc_buf = [0u8; 8];
            if self.server.nv().get_into(
                NV_SYS_ID_INTERNAL,
                NV_ITEM_HOST_FC,
                NV_SUB_HOST_FC,
                &mut fc_buf,
            ) == Some(8)
            {
                (
                    u32::from_le_bytes([fc_buf[0], fc_buf[1], fc_buf[2], fc_buf[3]]),
                    u32::from_le_bytes([fc_buf[4], fc_buf[5], fc_buf[6], fc_buf[7]]),
                )
            } else {
                (0, 0)
            }
        };

        // Also inspect Z-Stack EX_NWK_SEC_MATERIAL_TABLE (sys_id=1, item=7, sub=0)
        // bytes [0..4] (u32 LE frame_counter) written by Zigbee2MQTT / zigpy-znp
        // during coordinator backup restoration onto a fresh NCP, falling back to
        // legacy NV_NWKKEY[17..21] when EX_NWK_SEC_MATERIAL_TABLE[0] is absent.
        let sec_mat_fc = {
            let mut sec_buf = [0u8; 12];
            if self
                .server
                .nv()
                .get_into(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0, &mut sec_buf)
                .is_some_and(|n| n >= 4)
            {
                u32::from_le_bytes([sec_buf[0], sec_buf[1], sec_buf[2], sec_buf[3]])
            } else {
                let mut nwkkey = Zeroizing::new([0u8; 21]);
                if self
                    .server
                    .nv()
                    .get_into(NV_SYS_ID_OSAL, NV_NWKKEY, NV_OSAL_SUB_ID, &mut nwkkey[..])
                    .is_some_and(|n| n >= 21)
                {
                    u32::from_le_bytes([nwkkey[17], nwkkey[18], nwkkey[19], nwkkey[20]])
                } else {
                    0
                }
            }
        };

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

        let key = network_key.filter(|k| *k != [0u8; 16]).unwrap_or_else(|| {
            if let Some(ref snap) = persisted_snap {
                if snap.ext_addr == coord_ieee
                    && snap.pan_id == pan_id
                    && (ext_pan_u64 == 0 || snap.extended_pan_id == ext_pan_u64)
                    && snap.network_key != [0u8; 16]
                {
                    return snap.network_key;
                }
            }
            self.derive_default_network_key()
        });

        let persisted_nwk_fc = fc_nwk.max(sec_mat_fc);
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

        let mut cfg = ZigbeeHostConfig::new(pan_id, coord_ieee, key, channel);
        cfg.extended_pan_id = ext_pan_u64;
        cfg.network_key_seq_num = network_key_seq_num;
        cfg.nwk_update_id = nwk_update_id;
        cfg.tclk_rng_seed = self.tclk_seed;
        // Zigbee PRO (05-3474-22 §4.3.1.1): NWK-layer secured frames SHALL set
        // ExtendedNonce = 1 (only APS security permits ExtendedNonce = 0).
        cfg.compact_unicast_nonce = false;
        cfg.initial_nwk_frame_counter = self.init_nwk_fc.max(safe_persisted_nwk_fc).max(1);
        cfg.initial_aps_frame_counter = self.init_aps_fc.max(safe_persisted_aps_fc).max(1);

        let mut host = Box::new(ZigbeeHost::new(cfg));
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
                && bool::from(snap.network_key.ct_eq(&key))
            {
                channel_changed = snap.channel != channel;
                snap.channel = channel;
                snap.nwk_update_id = snap.nwk_update_id.max(nwk_update_id);
                snap.network_key_seq_num = snap.network_key_seq_num.max(network_key_seq_num);
                snap.outgoing_nwk_fc = snap
                    .outgoing_nwk_fc
                    .max(fc_nwk)
                    .max(sec_mat_fc)
                    .max(self.init_nwk_fc);
                snap.outgoing_aps_fc = snap.outgoing_aps_fc.max(fc_aps).max(self.init_aps_fc);
                host.restore_snapshot(&snap);
                let _ = host.take_addr_table_dirty();
                let _ = host.take_rx_fc_dirty();
                for dev in &snap.devices {
                    if dev.short_addr != COORD_SHORT_ADDR && dev.short_addr < 0xFFF8 {
                        self.server
                            .register_device_addr(dev.ieee_addr.to_le_bytes(), dev.short_addr);
                    }
                }
                self.gp_keys.clear();
                self.gp_replay = None;
                for entry in snap.gp_keys.iter().take(MAX_GP_KEYS) {
                    let key_id = match entry.app_id {
                        0x00 if entry.device_id != 0 && entry.device_id <= u64::from(u32::MAX) => {
                            Some(GpKeyId::SrcId(entry.device_id as u32))
                        }
                        0x02 if entry.device_id != 0 => Some(GpKeyId::Ieee(entry.device_id)),
                        _ => None,
                    };
                    if let Some(key_id) = key_id {
                        if entry.key != [0u8; 16] {
                            if let Some((_, existing)) =
                                self.gp_keys.iter_mut().find(|(id, _)| *id == key_id)
                            {
                                **existing = entry.key;
                            } else {
                                self.gp_keys.push((key_id, Zeroizing::new(entry.key)));
                            }
                            if let Some(last_fc) = entry.last_fc {
                                let gp_app_id = match key_id {
                                    GpKeyId::SrcId(_) => GpAppId::SrcId,
                                    GpKeyId::Ieee(_) => GpAppId::Ieee,
                                };
                                self.gp_replay
                                    .get_or_insert_with(|| Box::new(GpReplayTable::new()))
                                    .seed_last_fc(gp_app_id, entry.device_id, last_fc);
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
                        self.gp_replay
                            .get_or_insert_with(|| Box::new(GpReplayTable::new()))
                            .seed_last_fc(gp_app_id, entry.device_id, entry.last_fc);
                    }
                }
                restored = true;
            }
        }

        // If no internal CoordinatorSnapshot matched (e.g. fresh Z-Stack 3.x backup restore
        // from zigbee-herdsman / zigpy-znp), import paired devices from EX_ADDRMGR
        // (and any per-device APS link keys from EX_TCLK_TABLE / EX_APS_KEY_DATA_TABLE).
        if !restored {
            if had_persisted_snap {
                self.gp_replay = None;
                self.gp_keys.clear();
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
                        self.server
                            .register_device_addr(ext_addr.to_le_bytes(), short_addr);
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
                                self.server
                                    .register_device_addr(ext_addr.to_le_bytes(), short_addr);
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
                let mut dev_buf = [0u8; 5];
                if self
                    .server
                    .nv()
                    .get_into(NV_SYS_ID_ZSTACK, EX_DEVICE_LIST, sub_id, &mut dev_buf)
                    .is_some_and(|n| n >= 5)
                {
                    let short_addr = u16::from_le_bytes([dev_buf[0], dev_buf[1]]);
                    let node_relation = dev_buf[4];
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

        // Apply any previously registered StormShaper groups.
        for (&group_id, members) in &self.group_members {
            if !members.is_empty() {
                host.register_group(group_id, members.iter().copied());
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
        self.boot_mtorr_due_us = Some(now_us.saturating_add(BOOT_MTORR_DELAY_US));
        self.permit_join_was_open = false;
        if !restored || channel_changed {
            self.save_snapshot_now(now_us);
        }

        // Ensure NV_NWK_ACTIVE_KEY_INFO holds the active key when neither NV_PRECFGKEY
        // nor NV_NWK_ACTIVE_KEY_INFO[1..17] has a non-zero key, so ZNP backup exports
        // (NV_NWK_ACTIVE_KEY_INFO / NV_NWKKEY) and subsequent boots always observe
        // the real active key rather than `[0u8; 16]`.
        let has_precfg_key = {
            let mut buf = Zeroizing::new([0u8; 16]);
            self.server
                .nv()
                .get_into(NV_SYS_ID_OSAL, NV_PRECFGKEY, NV_OSAL_SUB_ID, &mut buf[..])
                == Some(16)
                && *buf != [0u8; 16]
        };
        let has_active_key = {
            let mut buf = Zeroizing::new([0u8; 17]);
            self.server
                .nv()
                .get_into(
                    NV_SYS_ID_OSAL,
                    NV_NWK_ACTIVE_KEY_INFO,
                    NV_OSAL_SUB_ID,
                    &mut buf[..],
                )
                .is_some_and(|n| n >= 17)
                && buf[1..17] != [0u8; 16]
        };
        if !has_precfg_key && !has_active_key {
            let mut active_key_info = Zeroizing::new([0u8; 17]);
            active_key_info[0] = self
                .host
                .as_ref()
                .map_or(network_key_seq_num, |h| h.config().network_key_seq_num);
            active_key_info[1..17].copy_from_slice(&key);
            self.server
                .nv_mut()
                .set_osal(NV_NWK_ACTIVE_KEY_INFO, &active_key_info[..]);
        }

        // Notify ZnpServer -> emits ZDO_STATE_CHANGE_IND(0x09) +
        // APP_CNF_BDB_COMMISSIONING_NOTIFICATION(SUCCESS) and initializes
        // EX_NWK_SEC_MATERIAL_TABLE on first boot.
        let formed_inds = self
            .server
            .set_network_formed(pan_id, extended_pan_id, channel);
        for ind in formed_inds {
            self.push_znp_frame(&ind);
        }

        // Commit the restored (+1024) or initial frame counters immediately and mirror
        // into EX_NWK_SEC_MATERIAL_TABLE[0..4] after `set_network_formed`.
        self.persist_host_fc_now(true);
    }

    // -----------------------------------------------------------------------
    // HostEvent -> ZNP AREQ translation
    // -----------------------------------------------------------------------

    #[allow(clippy::too_many_arguments)]
    fn emit_af_incoming(
        &mut self,
        src_addr: u16,
        src_ep: u8,
        cluster_id: u16,
        data: &[u8],
        link_quality: u8,
        now_us: u64,
        aps_meta: Option<&RxApsMeta>,
    ) {
        let (dst_endpoint, group_id, was_broadcast) = match aps_meta {
            Some(m) => (m.dst_endpoint, m.group_id, u8::from(m.was_broadcast)),
            None => (1, 0x0000, 0),
        };
        let tsn = data.get(1).copied().unwrap_or(0);
        let msg = AfIncomingMsgRef {
            group_id,
            cluster_id,
            src_addr,
            src_endpoint: src_ep,
            dst_endpoint,
            was_broadcast,
            link_quality,
            security_use: 1,
            timestamp: (now_us / 1_000) as u32,
            trans_seq_num: tsn,
            data,
            mac_src_addr: Some(src_addr),
            msg_result_radius: Some(30),
        };
        self.push_znp_frame_with(
            MtCmdType::Areq,
            MtSubsys::Af,
            af_cmd::INCOMING_MSG,
            MAX_PAYLOAD_LEN,
            |buf| msg.encode_payload_into(buf).ok(),
        );
    }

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
                    if !refused_missing_ic && !self.check_or_retry_fc_persist_blocked() {
                        // Send APS-encrypted Transport-Key using a synchronized APS frame counter
                        // allocated directly from ZigbeeHost so CCM* nonces never collide, and
                        // queue it behind Association Response in indirect_tx_queue.
                        if let Some(aps_fc) = self.alloc_host_aps_fc() {
                            if let Some(host) = self.host.as_mut() {
                                let tc_key = Zeroizing::new(host.device_link_key(*device_ieee));
                                if let Ok(tk) = host.build_transport_key_spinel(
                                    *assigned_short,
                                    *device_ieee,
                                    aps_fc,
                                    &tc_key,
                                ) {
                                    host.enqueue_indirect_or_immediate_for_ieee(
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
                    self.save_snapshot_now(now_us);
                }
            }
            HostEvent::RejoinResponded {
                device_ieee,
                assigned_short,
                status,
            } => {
                if *status == MAC_ASSOC_STATUS_SUCCESS {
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
                        self.save_snapshot_now(now_us);
                    }
                }
            }
            HostEvent::UpdateDevice { parent_short, cmd } => {
                if cmd.status != UpdateDeviceStatus::DeviceLeft {
                    self.push_zdo_tc_dev_ind(
                        cmd.device_short,
                        cmd.device_ieee.to_le_bytes(),
                        *parent_short,
                    );
                    if self
                        .host
                        .as_deref_mut()
                        .is_some_and(ZigbeeHost::take_addr_table_dirty)
                    {
                        self.save_snapshot_now(now_us);
                    }
                }
            }
            HostEvent::DeviceAnnounced(annce) => {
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
            HostEvent::DeviceLeft {
                short_addr,
                ieee,
                rejoin,
            } => {
                if !*rejoin {
                    self.remove_from_all_groups(*short_addr);
                }
                let ind = self.server.build_zdo_leave_ind(&ZdoLeaveInd {
                    src_addr: *short_addr,
                    ext_addr: ieee.to_le_bytes(),
                    request: 0,
                    remove: 0,
                    rejoin: u8::from(*rejoin),
                });
                self.push_znp_frame(&ind);
                if let Some(host) = self.host.as_mut() {
                    let _ = host.take_addr_table_dirty();
                }
                self.save_snapshot_now(now_us);
            }
            HostEvent::TclkVerified { .. } => {
                self.save_snapshot_now(now_us);
            }
            HostEvent::NwkCommand { src_addr, cmd_id } => {
                if *cmd_id == NWK_CMD_ROUTE_RECORD {
                    if let Some(sub) = self
                        .host
                        .as_ref()
                        .and_then(|h| h.source_routes().build_subframe(*src_addr))
                    {
                        let count = sub.relays.len().min((MAX_PAYLOAD_LEN - 3) / 2);
                        let src = *src_addr;
                        let relays = sub.relays;
                        self.push_znp_frame_with(
                            MtCmdType::Areq,
                            MtSubsys::Zdo,
                            zdo_cmd::SRC_RTG_IND,
                            3 + count * 2,
                            |buf| {
                                buf[0..2].copy_from_slice(&src.to_le_bytes());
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
            }
            HostEvent::ZclFrame {
                src_addr,
                src_ep,
                cluster_id,
                payload,
            } => {
                if *src_ep == 0 {
                    // 1. Emit typed MT ZDO response AREQ (0x4580..=0x45B8) for remote
                    //    0x80xx ZDO responses. `zigbee-herdsman`'s `zStackAdapter.sendZdo()`
                    //    waits on these typed AREQs rather than `ZDO_MSG_CB_INCOMING`.
                    if payload.len() >= 2 {
                        if let Some(cmd1) = zdo_rsp_cluster_to_mt_cmd1(*cluster_id) {
                            let zdo_body = &payload[1..];
                            let src = *src_addr;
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
                                self.push_znp_frame_with(
                                    MtCmdType::Areq,
                                    MtSubsys::Zdo,
                                    cmd1,
                                    total,
                                    |buf| {
                                        if total > buf.len() {
                                            return None;
                                        }
                                        buf[0..2].copy_from_slice(&src.to_le_bytes());
                                        buf[2..total].copy_from_slice(zdo_body);
                                        Some(total)
                                    },
                                );
                            }
                        }
                    }

                    // 2. Also emit ZDO_MSG_CB_INCOMING (0x45FF) when the host registered
                    //    a callback for this cluster (matching TI Z-Stack behavior).
                    if self.server.has_zdo_callback(*cluster_id) {
                        let (seq_num, data): (u8, &[u8]) =
                            if let Some((&seq, rest)) = payload.split_first() {
                                (seq, rest)
                            } else {
                                (0, &[])
                            };
                        let was_broadcast =
                            aps_meta.as_ref().map_or(0, |m| u8::from(m.was_broadcast));
                        let cb = ZdoMsgCbIncomingRef {
                            src_addr: *src_addr,
                            was_broadcast,
                            cluster_id: *cluster_id,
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
                } else {
                    self.emit_af_incoming(
                        *src_addr,
                        *src_ep,
                        *cluster_id,
                        payload,
                        link_quality,
                        now_us,
                        aps_meta.as_ref(),
                    );
                }
            }
            HostEvent::AttributeReports {
                src_addr,
                src_ep,
                cluster_id,
                ..
            }
            | HostEvent::ReadAttributesResponse {
                src_addr,
                src_ep,
                cluster_id,
                ..
            } => {
                if let Some(m) = aps_meta.as_ref() {
                    if !m.raw_zcl.is_empty() {
                        self.emit_af_incoming(
                            *src_addr,
                            *src_ep,
                            *cluster_id,
                            &m.raw_zcl,
                            link_quality,
                            now_us,
                            Some(m),
                        );
                    }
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
                let (src_addr_mode, src_addr) = if let Some(ieee) = src_ieee {
                    (0x03, ieee.to_le_bytes())
                } else if let Some(short) = src_short {
                    let mut buf = [0u8; 8];
                    buf[..2].copy_from_slice(&short.to_le_bytes());
                    (0x02, buf)
                } else {
                    (0x00, [0u8; 8])
                };
                let tsn = payload.get(1).copied().unwrap_or(0);
                let msg = AfIncomingMsgExtRef {
                    group_id: group_id.unwrap_or(0),
                    cluster_id: *cluster_id,
                    src_addr_mode,
                    src_addr,
                    src_endpoint: 0xFE,
                    src_pan_id: *src_pan_id,
                    dst_endpoint: self.server.interpan_endpoint().unwrap_or(12),
                    was_broadcast: u8::from(*was_broadcast),
                    link_quality,
                    security_use: 0,
                    timestamp: (now_us / 1_000) as u32,
                    trans_seq_num: tsn,
                    data: payload,
                };
                self.push_znp_frame_with(
                    MtCmdType::Areq,
                    MtSubsys::Af,
                    af_cmd::INCOMING_MSG_EXT,
                    MAX_PAYLOAD_LEN,
                    |buf| msg.encode_payload_into(buf).ok(),
                );
            }
            HostEvent::GreenPowerFrame {
                seq_num,
                src_addr_mode,
                src_addr,
                gp_mpdu,
                ..
            } => {
                let mac_src_ieee = if *src_addr_mode == 0x03 {
                    Some(u64::from_le_bytes(*src_addr))
                } else {
                    None
                };
                let Ok(gp) = parse_gp_frame(gp_mpdu, mac_src_ieee) else {
                    return;
                };
                if gp.direction != GpDirection::FromZgpd {
                    return;
                }

                let mut plain_buf = Zeroizing::new([0u8; 128]);
                let (effective_cmd_id, effective_payload, sec_processing_failed, append_mic): (
                    u8,
                    &[u8],
                    bool,
                    Option<[u8; 4]>,
                ) = match gp.security_level {
                    GpSecurityLevel::NoSecurity => (gp.command_id, gp.command_payload, false, None),
                    GpSecurityLevel::Full4ByteFc4ByteMic
                    | GpSecurityLevel::Encrypted4ByteFc4ByteMic => {
                        let key_id = match gp.app_id {
                            GpAppId::SrcId => gp.src_id.map(GpKeyId::SrcId),
                            GpAppId::Ieee => gp.src_ieee.map(GpKeyId::Ieee),
                        };
                        let explicit_key = key_id.and_then(|kid| {
                            self.gp_keys
                                .iter()
                                .find(|(id, _)| *id == kid)
                                .map(|(_, k)| Zeroizing::new(**k))
                        });
                        let fallback_nwk_key = if explicit_key.is_none() && !gp.security_key {
                            // ZGP 14-0563 §A.1.4.1.3: SecurityKey == 0 uses the shared
                            // Zigbee NWK key when no explicit per-GPD key is provisioned.
                            self.host
                                .as_ref()
                                .map(|h| Zeroizing::new(h.config().network_key))
                        } else {
                            None
                        };
                        if let Some(key) = explicit_key {
                            let Ok(plain_len) =
                                decrypt_gp_frame_into(gp_mpdu, &gp, &key, &mut plain_buf[..])
                            else {
                                // CCM* MIC verification failed against explicit key -> drop
                                // frame without advancing replay state.
                                return;
                            };
                            if plain_len == 0 {
                                return;
                            }
                            let gp_replay = self
                                .gp_replay
                                .get_or_insert_with(|| Box::new(GpReplayTable::new()));
                            if gp_replay.check_frame(&gp).is_err() {
                                return;
                            }
                            self.rx_fc_snapshot_dirty = true;
                            (plain_buf[0], &plain_buf[1..plain_len], false, None)
                        } else if let Some(plain_len) = fallback_nwk_key.and_then(|key| {
                            decrypt_gp_frame_into(gp_mpdu, &gp, &key, &mut plain_buf[..])
                                .ok()
                                .filter(|&len| len > 0)
                        }) {
                            let gp_replay = self
                                .gp_replay
                                .get_or_insert_with(|| Box::new(GpReplayTable::new()));
                            if gp_replay.check_frame(&gp).is_err() {
                                return;
                            }
                            self.rx_fc_snapshot_dirty = true;
                            (plain_buf[0], &plain_buf[1..plain_len], false, None)
                        } else {
                            // No matching provisioned or shared NWK key: NEVER strip MIC or emit
                            // GP Notification (0x00). Forward as GP Commissioning Notification
                            // (0x04) with SecurityProcessingFailed = 1 (bit 9) + 4-byte
                            // SecurityMIC so Z2M's GP sink can decrypt and verify it.
                            (
                                gp.command_id,
                                gp.command_payload,
                                true,
                                Some(gp.mic.unwrap_or([0u8; 4])),
                            )
                        }
                    }
                };

                let is_commissioning = sec_processing_failed
                    || gp.auto_commissioning
                    || gp.frame_type == GpFrameType::Maintenance
                    || matches!(effective_cmd_id, 0xE0 | 0xE2 | 0xE3 | 0xE4);
                let zcl_cmd = if is_commissioning { 0x04u8 } else { 0x00u8 };
                let sec_level = (gp.security_level as u16) & 0x03;
                let sec_key_type: u16 = match gp.security_level {
                    GpSecurityLevel::NoSecurity => 0,
                    GpSecurityLevel::Full4ByteFc4ByteMic
                    | GpSecurityLevel::Encrypted4ByteFc4ByteMic => {
                        if gp.security_key {
                            4
                        } else {
                            1
                        }
                    }
                };
                // ZGP 14-0563 §A.3.3.4.1 (GP Notification 0x00, Table 23) &
                // §A.3.3.4.3 (GP Commissioning Notification 0x04, Table 25).
                let options: u16 = if is_commissioning {
                    ((gp.app_id as u16) & 0x07)
                        | (u16::from(gp.rx_after_tx) << 3)
                        | (sec_level << 4)
                        | (sec_key_type << 6)
                        | (u16::from(sec_processing_failed) << 9) // SecurityProcessingFailed
                        | (1u16 << 11) // ProxyInfoPresent
                } else {
                    ((gp.app_id as u16) & 0x07)
                        | (sec_level << 6)
                        | (sec_key_type << 8)
                        | (u16::from(gp.rx_after_tx) << 11)
                        | (1u16 << 14) // ProxyInfoPresent
                };
                let gpp_distance = if rx_rssi == 0 {
                    0xFF
                } else {
                    let rssi_6bit = (((i16::from(rx_rssi)).clamp(-110, 16) + 110) / 2) as u8 & 0x3F;
                    let lqi_2bit = (link_quality >> 6) & 0x03;
                    (lqi_2bit << 6) | rssi_6bit
                };
                let sec_fc = gp.sec_frame_counter.unwrap_or(u32::from(*seq_num));

                let mut zcl_buf = [0u8; 128];
                zcl_buf[0] = 0x01; // ZCL cluster-specific, client-to-server
                zcl_buf[1] = *seq_num;
                zcl_buf[2] = zcl_cmd;
                zcl_buf[3..5].copy_from_slice(&options.to_le_bytes());
                let mut pos = 5;
                match gp.app_id {
                    GpAppId::SrcId => {
                        zcl_buf[pos..pos + 4]
                            .copy_from_slice(&gp.src_id.unwrap_or(0).to_le_bytes());
                        pos += 4;
                    }
                    GpAppId::Ieee => {
                        zcl_buf[pos..pos + 8]
                            .copy_from_slice(&gp.src_ieee.unwrap_or(0).to_le_bytes());
                        pos += 8;
                        zcl_buf[pos] = gp.endpoint.unwrap_or(0);
                        pos += 1;
                    }
                }
                zcl_buf[pos..pos + 4].copy_from_slice(&sec_fc.to_le_bytes());
                pos += 4;
                zcl_buf[pos] = effective_cmd_id;
                pos += 1;
                let payload_len = effective_payload.len();
                let mic_extra = if append_mic.is_some() { 4 } else { 0 };
                if pos + 1 + payload_len + 3 + mic_extra > zcl_buf.len() {
                    return;
                }
                zcl_buf[pos] = payload_len as u8;
                pos += 1;
                zcl_buf[pos..pos + payload_len].copy_from_slice(effective_payload);
                pos += payload_len;
                zcl_buf[pos..pos + 2].copy_from_slice(&COORD_SHORT_ADDR.to_le_bytes());
                pos += 2;
                zcl_buf[pos] = gpp_distance;
                pos += 1;
                if let Some(mic) = append_mic {
                    zcl_buf[pos..pos + 4].copy_from_slice(&mic);
                    pos += 4;
                }

                let gp_meta = RxApsMeta {
                    dst_endpoint: ENDPOINT_GREEN_POWER,
                    group_id: 0x0000,
                    was_broadcast: false,
                    raw_zcl: Vec::new(),
                };
                self.emit_af_incoming(
                    COORD_SHORT_ADDR,
                    ENDPOINT_GREEN_POWER,
                    CLUSTER_GREEN_POWER,
                    &zcl_buf[..pos],
                    link_quality,
                    now_us,
                    Some(&gp_meta),
                );
            }
            HostEvent::SpinelControl { .. } | HostEvent::IgnoredMacFrame(_) => {}
            _ => {}
        }
    }

    // -----------------------------------------------------------------------
    // Internal Spinel, Persistence & ZNP helpers
    // -----------------------------------------------------------------------

    fn save_snapshot_now(&mut self, now_us: u64) {
        if let Some(host) = self.host.as_ref() {
            let mut snap = host.export_snapshot();
            snap.gp_keys = self
                .gp_keys
                .iter()
                .take(MAX_GP_KEYS)
                .map(|(id, key)| {
                    let (app_id, device_id, gp_app_id) = match *id {
                        GpKeyId::SrcId(src_id) => (0x00, u64::from(src_id), GpAppId::SrcId),
                        GpKeyId::Ieee(ieee) => (0x02, ieee, GpAppId::Ieee),
                    };
                    let last_fc = self
                        .gp_replay
                        .as_ref()
                        .and_then(|r| r.get_last_fc(gp_app_id, device_id));
                    GpKeySnapshotEntry {
                        app_id,
                        device_id,
                        key: **key,
                        last_fc,
                    }
                })
                .collect();
            snap.gp_replay = self
                .gp_replay
                .as_ref()
                .map(|replay| {
                    replay
                        .iter_entries()
                        .map(|(gp_app_id, device_id, last_fc)| GpReplaySnapshotEntry {
                            app_id: match gp_app_id {
                                GpAppId::SrcId => 0x00,
                                GpAppId::Ieee => 0x02,
                            },
                            device_id,
                            last_fc,
                        })
                        .collect()
                })
                .unwrap_or_default();
            let mut encoded = encode_snapshot(&snap);
            let persisted = self.server.nv_mut().try_set(
                NV_SYS_ID_INTERNAL,
                NV_ITEM_HOST_SNAPSHOT,
                NV_SUB_HOST_SNAPSHOT,
                &encoded,
            );
            encoded.zeroize();
            if persisted {
                self.snapshot_dirty = false;
                self.rx_fc_snapshot_dirty = false;
                self.last_snapshot_save_us = now_us;
            }
        }
    }

    fn persist_host_fc_now(&mut self, mirror_sec_material: bool) -> bool {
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
            return false;
        }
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
                self.persisted_nwk_fc == 0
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

    fn check_or_retry_fc_persist_blocked(&mut self) -> bool {
        if self.fc_exceeds_safety_jump() {
            let _ = self.persist_host_fc_now(true);
            self.fc_exceeds_safety_jump()
        } else {
            false
        }
    }

    fn maybe_persist_host_fc(&mut self) {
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
            let _ = self.persist_host_fc_now(false);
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
    }

    fn push_znp_frame(&mut self, frame: &MtFrame) {
        self.push_znp_frame_ref(frame.as_ref());
    }

    fn push_znp_frame_ref(&mut self, frame: MtFrameRef<'_>) {
        push_znp_frame_ref_into(&mut self.znp_tx, frame);
    }

    fn push_znp_frame_with(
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

    fn push_af_data_confirm(&mut self, status: u8, endpoint: u8, trans_id: u8) {
        let payload = [status, endpoint, trans_id];
        self.push_znp_frame_ref(MtFrameRef::areq(
            MtSubsys::Af,
            af_cmd::DATA_CONFIRM,
            &payload,
        ));
    }

    fn push_zdo_permit_join_ind(&mut self, duration: u8) {
        let payload = [duration];
        self.push_znp_frame_ref(MtFrameRef::areq(
            MtSubsys::Zdo,
            zdo_cmd::PERMIT_JOIN_IND,
            &payload,
        ));
    }

    fn push_zdo_mgmt_permit_join_rsp(&mut self, src_addr: u16, status: u8) {
        let s = src_addr.to_le_bytes();
        let payload = [s[0], s[1], status];
        self.push_znp_frame_ref(MtFrameRef::areq(
            MtSubsys::Zdo,
            zdo_cmd::MGMT_PERMIT_JOIN_RSP,
            &payload,
        ));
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

    fn register_device_addr_synced(&mut self, ext_addr: [u8; 8], short_addr: u16) {
        if let Some(host) = self.host.as_ref() {
            while let Some(stale) = self
                .server
                .assoc_devices()
                .iter()
                .copied()
                .find(|&existing| existing != short_addr && host.short_to_ieee(existing).is_none())
            {
                self.server.remove_assoc_short_addr(stale);
            }
        }
        self.server.register_device_addr(ext_addr, short_addr);
    }

    fn push_zdo_tc_dev_ind(&mut self, src_nwk_addr: u16, ext_addr: [u8; 8], parent_addr: u16) {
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

    fn push_zdo_end_device_annce_ind(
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

    fn push_spinel_set(&mut self, prop: SpinelProp, payload: &[u8]) {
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

fn push_znp_frame_ref_into(znp_tx: &mut FrameQueue, frame: MtFrameRef<'_>) {
    let clamped = if frame.payload.len() > MAX_PAYLOAD_LEN {
        MtFrameRef::new(
            frame.cmd_type,
            frame.subsys,
            frame.cmd1,
            &frame.payload[..MAX_PAYLOAD_LEN],
        )
    } else {
        frame
    };
    znp_tx.push_with(clamped.encoded_len(), |buf| clamped.encode_into(buf).ok());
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

fn push_spinel_tx_with_channel_into(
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

fn flush_host_spinel_into(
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

fn register_group_in(
    group_members: &mut BTreeMap<u16, Vec<u16>>,
    host: Option<&mut ZigbeeHost>,
    group_id: u16,
    members: impl IntoIterator<Item = u16>,
) {
    if !group_members.contains_key(&group_id) && group_members.len() >= MAX_GROUPS {
        return;
    }
    let entry = group_members.entry(group_id).or_default();
    for m in members {
        if m != COORD_SHORT_ADDR && m < 0xFFF8 && !entry.contains(&m) {
            entry.push(m);
        }
    }
    if let Some(host) = host {
        host.register_group(group_id, entry.iter().copied());
    }
}

fn remove_from_group_in(
    group_members: &mut BTreeMap<u16, Vec<u16>>,
    host: Option<&mut ZigbeeHost>,
    group_id: u16,
    member: u16,
) {
    if let Some(entry) = group_members.get_mut(&group_id) {
        let before = entry.len();
        entry.retain(|&m| m != member);
        if entry.len() != before {
            let remaining = entry.clone();
            if entry.is_empty() {
                group_members.remove(&group_id);
            }
            if let Some(host) = host {
                host.register_group(group_id, remaining);
            }
        }
    }
}

fn remove_from_all_groups_in(
    group_members: &mut BTreeMap<u16, Vec<u16>>,
    host: Option<&mut ZigbeeHost>,
    member: u16,
) {
    let mut affected = Vec::new();
    for (&group_id, entry) in group_members.iter_mut() {
        let before = entry.len();
        entry.retain(|&m| m != member);
        if entry.len() != before {
            affected.push((group_id, entry.clone()));
        }
    }
    group_members.retain(|_, v| !v.is_empty());
    if let Some(host) = host {
        for (group_id, remaining) in affected {
            host.register_group(group_id, remaining);
        }
    }
}

fn is_in_registered_group(group_members: &BTreeMap<u16, Vec<u16>>, short_addr: u16) -> bool {
    group_members
        .values()
        .any(|members| members.contains(&short_addr))
}

#[inline(never)]
#[allow(clippy::too_many_arguments)]
fn handle_send_af_data(
    host: Option<&mut ZigbeeHost>,
    group_members: &mut BTreeMap<u16, Vec<u16>>,
    gp_keys: &mut Vec<(GpKeyId, Zeroizing<[u8; 16]>)>,
    gp_replay: &mut Option<Box<GpReplayTable>>,
    spinel_tx: &mut FrameQueue,
    use_ot_stream_raw_meta: bool,
    interpan_channel: Option<u8>,
    fc_persist_blocked: bool,
    last_tick_us: u64,
    registered_profile_id: Option<u16>,
    req: AfSendRequestRef<'_>,
    now_us: u64,
) -> (u8, bool) {
    let interpan_active = interpan_channel.is_some();
    let Some(host) = host else {
        return (ZnpStatus::Failure.as_u8(), false);
    };

    // Inter-PAN / Touchlink TX (13-0402 §10.2.1): matches TI Z-Stack's
    // `StubAPS_InterPan(panId, endPoint)` rule so normal intra-PAN ZLL traffic
    // from an endpoint registered via `AF_INTER_PAN_CTL(Reg)` is never hijacked.
    let is_interpan =
        req.dst_endpoint == 0xFE || (req.dst_pan_id != 0 && req.dst_pan_id != host.config().pan_id);
    if is_interpan {
        let dst_pan_id = if req.dst_pan_id == 0 {
            MAC_BROADCAST_ADDR
        } else {
            req.dst_pan_id
        };
        let profile_id = if req.cluster_id == CLUSTER_TOUCHLINK {
            PROFILE_ZLL
        } else {
            registered_profile_id.unwrap_or(PROFILE_HA)
        };
        let mut spinel_buf = [0u8; MAX_PSDU_LEN + 3];
        let status = match host.build_interpan_spinel_into(
            dst_pan_id,
            req.dst_addr_mode,
            req.dst_addr,
            req.cluster_id,
            profile_id,
            req.data,
            &mut spinel_buf,
        ) {
            Ok(len) => {
                push_spinel_tx_with_channel_into(
                    spinel_tx,
                    use_ot_stream_raw_meta,
                    interpan_channel.unwrap_or(0),
                    &spinel_buf[..len],
                );
                ZnpStatus::Success.as_u8()
            }
            Err(_) => ZnpStatus::BufferFull.as_u8(),
        };
        return (status, false);
    }

    if fc_persist_blocked {
        return (ZnpStatus::Failure.as_u8(), false);
    }

    // Green Power (14-0563 §A.1.1): EP 242 / cluster 0x0021 frames MUST be sent
    // with `profile_id = PROFILE_GP (0xA1E0)` and `src_endpoint = 242` even when
    // the host (e.g. zigbee-herdsman) submits `AF_DATA_REQUEST` from EP 1
    // (registered as `PROFILE_HA = 0x0104`). The caller still emits
    // `AF_DATA_CONFIRM` with `req.src_endpoint` so Z2M matches its pending TX.
    let is_green_power = req.dst_endpoint == ENDPOINT_GREEN_POWER
        || req.src_endpoint == ENDPOINT_GREEN_POWER
        || req.cluster_id == CLUSTER_GREEN_POWER;
    let gp_keys_mutated = if is_green_power {
        sniff_zcl_gp_pairing(gp_keys, gp_replay, req.data)
    } else {
        false
    };
    let (profile_id, effective_src_ep) = if is_green_power {
        (PROFILE_GP, ENDPOINT_GREEN_POWER)
    } else {
        (
            registered_profile_id.unwrap_or(PROFILE_HA),
            req.src_endpoint,
        )
    };

    let dst_short = if req.dst_addr_mode == 0x03 {
        let dst_ieee = u64::from_le_bytes(req.dst_addr);
        match host.ieee_to_short(dst_ieee) {
            Some(short) => short,
            None => return (ZnpStatus::Failure.as_u8(), gp_keys_mutated),
        }
    } else {
        req.dst_short_addr()
    };

    let tx_ok = match req.dst_addr_mode {
        // Groupcast
        0x01 => {
            let aps_counter = host.alloc_aps_counter();
            let mut aps =
                ApsHeader::groupcast_ha(dst_short, effective_src_ep, req.cluster_id, aps_counter);
            aps.profile_id = Some(profile_id);
            let mut aps_buf = [0u8; MAX_PSDU_LEN];
            let hdr_len = aps.encode_into(&mut aps_buf);
            let total = hdr_len + req.data.len();
            if total <= MAX_PSDU_LEN {
                aps_buf[hdr_len..total].copy_from_slice(req.data);
                let ok = host.enqueue_aps_broadcast(
                    NWK_BROADCAST_RX_ON_IDLE,
                    req.radius,
                    aps_buf[..total].to_vec(),
                );
                if !interpan_active {
                    flush_host_spinel_into(Some(host), spinel_tx, use_ot_stream_raw_meta, now_us);
                }
                ok
            } else {
                false
            }
        }
        // Broadcast
        0x0F => {
            let nwk_dst = if dst_short >= 0xFFF8 {
                dst_short
            } else {
                NWK_BROADCAST_RX_ON_IDLE
            };
            let aps_counter = host.alloc_aps_counter();
            let aps = ApsHeader {
                frame_type: ApsFrameType::Data,
                delivery_mode: ApsDeliveryMode::Broadcast,
                ack_format: false,
                security: false,
                ack_request: false,
                extended_header: false,
                dst_endpoint: Some(req.dst_endpoint),
                group_id: None,
                cluster_id: Some(req.cluster_id),
                profile_id: Some(profile_id),
                src_endpoint: Some(effective_src_ep),
                aps_counter,
            };
            let mut aps_buf = [0u8; MAX_PSDU_LEN];
            let hdr_len = aps.encode_into(&mut aps_buf);
            let total = hdr_len + req.data.len();
            if total <= MAX_PSDU_LEN {
                aps_buf[hdr_len..total].copy_from_slice(req.data);
                let ok = host.enqueue_aps_broadcast(nwk_dst, req.radius, aps_buf[..total].to_vec());
                if !interpan_active {
                    flush_host_spinel_into(Some(host), spinel_tx, use_ot_stream_raw_meta, now_us);
                }
                ok
            } else {
                false
            }
        }
        // Short unicast (or broadcast if dst_short >= 0xFFF8) or IEEE unicast (0x03)
        _ => {
            if dst_short >= 0xFFF8 && req.dst_addr_mode == 0x02 {
                let aps_counter = host.alloc_aps_counter();
                let aps = ApsHeader {
                    frame_type: ApsFrameType::Data,
                    delivery_mode: ApsDeliveryMode::Broadcast,
                    ack_format: false,
                    security: false,
                    ack_request: false,
                    extended_header: false,
                    dst_endpoint: Some(req.dst_endpoint),
                    group_id: None,
                    cluster_id: Some(req.cluster_id),
                    profile_id: Some(profile_id),
                    src_endpoint: Some(effective_src_ep),
                    aps_counter,
                };
                let mut aps_buf = [0u8; MAX_PSDU_LEN];
                let hdr_len = aps.encode_into(&mut aps_buf);
                let total = hdr_len + req.data.len();
                if total <= MAX_PSDU_LEN {
                    aps_buf[hdr_len..total].copy_from_slice(req.data);
                    let ok = host.enqueue_aps_broadcast(
                        dst_short,
                        req.radius,
                        aps_buf[..total].to_vec(),
                    );
                    if !interpan_active {
                        flush_host_spinel_into(
                            Some(host),
                            spinel_tx,
                            use_ot_stream_raw_meta,
                            now_us,
                        );
                    }
                    ok
                } else {
                    false
                }
            } else {
                // Sniff ZCL Groups commands (cluster 0x0004: AddGroup 0x00, RemoveGroup 0x03,
                // RemoveAllGroups 0x04) to keep group_members and StormShaper in sync.
                if req.cluster_id == CLUSTER_GROUPS {
                    if let Some(group_id) = parse_zcl_add_group_id(req.data) {
                        register_group_in(group_members, Some(host), group_id, [dst_short]);
                    } else if let Some(group_id) = parse_zcl_remove_group_id(req.data) {
                        remove_from_group_in(group_members, Some(host), group_id, dst_short);
                    } else if is_zcl_remove_all_groups(req.data) {
                        remove_from_all_groups_in(group_members, Some(host), dst_short);
                    }
                }

                // Seed any caller-provided source route (AF_DATA_REQUEST_SRC_RTG) into
                // ZigbeeHost's source route cache and fall through into StormShaper so
                // multi-hop devices get full coalescing and 20 ms MultiPAN pacing.
                if !req.relay_list.is_empty() {
                    host.seed_source_route(dst_short, req.relay_list, last_tick_us);
                }

                let ok = if req.dst_endpoint == 1
                    && is_in_registered_group(group_members, dst_short)
                {
                    if req.cluster_id == CLUSTER_ON_OFF {
                        if let Some(on) = parse_zcl_on_off_state(req.data) {
                            // `false` from `command_light_on_off` means state-deduped (not full).
                            let _ = host.command_light_on_off(dst_short, on, now_us);
                            true
                        } else {
                            host.enqueue_unicast(
                                dst_short,
                                req.dst_endpoint,
                                effective_src_ep,
                                req.cluster_id,
                                profile_id,
                                req.data.to_vec(),
                            )
                        }
                    } else if let Some(cmd) = parse_coalesced_light_zcl(req.cluster_id, req.data) {
                        host.command_light_zcl(dst_short, effective_src_ep, cmd, now_us)
                    } else {
                        host.enqueue_unicast(
                            dst_short,
                            req.dst_endpoint,
                            effective_src_ep,
                            req.cluster_id,
                            profile_id,
                            req.data.to_vec(),
                        )
                    }
                } else {
                    host.enqueue_unicast(
                        dst_short,
                        req.dst_endpoint,
                        effective_src_ep,
                        req.cluster_id,
                        profile_id,
                        req.data.to_vec(),
                    )
                };
                if !interpan_active {
                    flush_host_spinel_into(Some(host), spinel_tx, use_ot_stream_raw_meta, now_us);
                }
                ok
            }
        }
    };

    let status = if tx_ok {
        ZnpStatus::Success.as_u8()
    } else {
        ZnpStatus::BufferFull.as_u8()
    };
    (status, gp_keys_mutated)
}

#[allow(clippy::too_many_arguments)]
fn handle_send_zdo(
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

/// Capacity of the live `NV_APS_LINK_KEY_TABLE` / `EX_APS_KEY_DATA_TABLE` overlay:
/// at least 64 slots (Z-Stack default), growing dynamically when >64 Zigbee 3.0 devices
/// have custom Trust Center Link Keys so backup exports never drop keys.
fn live_aps_link_key_cap(host: &ZigbeeHost) -> usize {
    let link_key_count = host
        .export_device_entries()
        .filter(|(_, _, lk)| lk.is_some())
        .count();
    64usize.max(link_key_count).min(usize::from(u16::MAX))
}

/// Build the live Z-Stack `NV_APS_LINK_KEY_TABLE` (`OSAL 0x004C`) overlay
/// linking each live device with a custom APS link key at its `EX_ADDRMGR` index `ami`
/// to `EX_APS_KEY_DATA_TABLE[slot_idx]`.
fn build_live_aps_link_key_table(host: &ZigbeeHost) -> Vec<u8> {
    let cap = live_aps_link_key_cap(host);
    let mut table = alloc::vec![0u8; 2 + cap * 5];
    table[0..2].copy_from_slice(&(cap as u16).to_le_bytes());
    for slot in 0..cap {
        let base = 2 + slot * 5;
        table[base..base + 2].copy_from_slice(&0xFFFEu16.to_le_bytes());
        table[base + 2..base + 4].copy_from_slice(&0xFFFFu16.to_le_bytes());
        table[base + 4] = 0x00;
    }
    let mut slot_idx = 0usize;
    for (ami_idx, (_short, _ext, link_key)) in host.export_device_entries().enumerate() {
        if link_key.is_some() && slot_idx < cap && ami_idx <= usize::from(u16::MAX) {
            let base = 2 + slot_idx * 5;
            table[base..base + 2].copy_from_slice(&(ami_idx as u16).to_le_bytes());
            table[base + 2..base + 4].copy_from_slice(&(slot_idx as u16).to_le_bytes());
            table[base + 4] = 0x00;
            slot_idx += 1;
        }
    }
    table
}

/// Sniff outbound ZCL Green Power `GP Pairing` (`cmd 0x01`, ZGP 14-0563 §A.3.3.5.2 Table 31)
/// on EP 242 / cluster `0x0021` to keep `gp_keys` synchronized with the Z2M/ZHA GP sink.
/// Returns `true` if `gp_keys` was mutated.
fn sniff_zcl_gp_pairing(
    gp_keys: &mut Vec<(GpKeyId, Zeroizing<[u8; 16]>)>,
    gp_replay: &mut Option<Box<GpReplayTable>>,
    data: &[u8],
) -> bool {
    // ZCL header: FCF(1), TSN(1), CmdId(1) + GP Pairing Options(3) = min 6 bytes.
    if data.len() < 6 {
        return false;
    }
    let fcf = data[0];
    // Cluster-specific (bits 0..2 == 1), no manufacturer code (bit 2 == 0),
    // server-to-client direction (bit 3 == 1), CmdId == 0x01 (GP Pairing).
    if (fcf & 0x0F) != 0x09 || data[2] != 0x01 {
        return false;
    }
    let p = &data[3..];
    let opts = u32::from_le_bytes([p[0], p[1], p[2], 0]);
    let app_id = (opts & 0x07) as u8;
    let add_sink = (opts & (1 << 3)) != 0;
    let remove_gpd = (opts & (1 << 4)) != 0;
    let mut off = 3usize;
    let key_id = match app_id {
        0x00 => {
            if p.len() < off + 4 {
                return false;
            }
            let src_id = u32::from_le_bytes([p[off], p[off + 1], p[off + 2], p[off + 3]]);
            if src_id == 0 || src_id == u32::MAX {
                return false;
            }
            off += 4;
            GpKeyId::SrcId(src_id)
        }
        0x02 => {
            if p.len() < off + 9 {
                return false;
            }
            let ieee = u64::from_le_bytes([
                p[off],
                p[off + 1],
                p[off + 2],
                p[off + 3],
                p[off + 4],
                p[off + 5],
                p[off + 6],
                p[off + 7],
            ]);
            if ieee == 0 || ieee == u64::MAX {
                return false;
            }
            off += 9; // IEEE(8) + Endpoint(1)
            GpKeyId::Ieee(ieee)
        }
        _ => return false,
    };

    if remove_gpd {
        let removed_replay = gp_replay.as_deref_mut().is_some_and(|replay| {
            let (gp_app_id, dev_id) = key_id.to_app_and_device_id();
            replay.remove(gp_app_id, dev_id)
        });
        let removed_key = if let Some(pos) = gp_keys.iter().position(|(id, _)| *id == key_id) {
            gp_keys.swap_remove(pos);
            true
        } else {
            false
        };
        return removed_replay || removed_key;
    }

    // ZGP 14-0563 Table 31: bit 15 = GPDsecurityKeyPresent, bit 14 = GPDsecurityFrameCounterPresent.
    let key_present = (opts & (1 << 15)) != 0;
    if !add_sink || !key_present {
        return false;
    }

    let comm_mode = ((opts >> 5) & 0x03) as u8;
    let sink_addr_len = match comm_mode {
        0 | 3 => 10, // SinkIEEE(8) + SinkNwkAddress(2)
        1 | 2 => 2,  // SinkGroupID(2)
        _ => return false,
    };
    off += sink_addr_len;
    // DeviceID(1) is present whenever AddSink == 1.
    off += 1;
    // GPDsecurityFrameCounter(4) is present when bit 14 is set.
    if (opts & (1 << 14)) != 0 {
        off += 4;
    }
    if p.len() < off + 16 {
        return false;
    }
    let mut key = Zeroizing::new([0u8; 16]);
    key.copy_from_slice(&p[off..off + 16]);
    if *key == [0u8; 16] {
        return false;
    }
    if let Some((_, existing)) = gp_keys.iter_mut().find(|(id, _)| *id == key_id) {
        if !bool::from(existing.ct_eq(&*key)) {
            *existing = key;
            if let Some(replay) = gp_replay.as_deref_mut() {
                let (gp_app_id, dev_id) = key_id.to_app_and_device_id();
                replay.remove(gp_app_id, dev_id);
            }
            return true;
        }
        false
    } else {
        if gp_keys.len() >= MAX_GP_KEYS {
            gp_keys.remove(0);
        }
        gp_keys.push((key_id, key));
        true
    }
}

/// Map a Zigbee ZDO response cluster ID (`0x80xx`) to its typed TI Z-Stack MT
/// `ZDO` (`0x45`) AREQ `cmd1`, or `None` if the cluster has no typed MT AREQ.
const fn zdo_rsp_cluster_to_mt_cmd1(cluster_id: u16) -> Option<u8> {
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

/// Extract the lowest IEEE 802.15.4 channel (11..=26) set in `mask`.
fn first_channel_from_mask(mask: u32) -> Option<u8> {
    (11u8..=26u8).find(|&ch| (mask & (1u32 << ch)) != 0)
}

/// Parse a ZCL client-to-server cluster-specific On/Off command (`0x00` = Off, `0x01` = On).
fn parse_zcl_on_off_state(data: &[u8]) -> Option<bool> {
    if data.len() < 3 {
        return None;
    }
    let fcf = data[0];
    // Cluster-specific (bits 0..2 == 1), no manufacturer code (bit 2 == 0), client-to-server (bit 3 == 0).
    if (fcf & 0x0F) != 0x01 {
        return None;
    }
    match data[2] {
        0x00 => Some(false),
        0x01 => Some(true),
        _ => None,
    }
}

/// Parse a ZCL client-to-server cluster-specific Level Control (`0x0008`) or Color Control
/// (`0x0300`) command eligible for full-group `StormShaper` coalescing.
fn parse_coalesced_light_zcl(cluster_id: u16, data: &[u8]) -> Option<CoalescedZclCmd> {
    if data.len() < 3 || (data[0] & 0x0F) != 0x01 {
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
fn parse_zcl_add_group_id(data: &[u8]) -> Option<u16> {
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
fn parse_zcl_remove_group_id(data: &[u8]) -> Option<u16> {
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
fn is_zcl_remove_all_groups(data: &[u8]) -> bool {
    data.len() >= 3 && (data[0] & 0x0F) == 0x01 && data[2] == 0x04
}
