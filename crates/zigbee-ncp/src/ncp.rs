//! Core `ZigbeeNcp<N: NvStore>` state machine wiring `ZnpServer` ↔ `ZigbeeHost`.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::vec;
use alloc::vec::Vec;

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, decode_stream_raw_rx, decode_uint21, encode_spinel_frame,
    encode_stream_raw_tx, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp, StreamRawTxMeta,
    STREAM_RAW_TX_META_OVERHEAD,
};
use zeroize::Zeroize;
use zigbee_host::aps_zcl::build_zcl_report_attributes;
use zigbee_host::{
    build_zcl_read_attributes_response, decode_snapshot, encode_snapshot, encrypt_nwk_frame_into,
    ApsDeliveryMode, ApsFrameType, ApsHeader, HostError, HostEvent, NwkAuxSecHeader,
    NwkFrameControl, NwkHeader, RxApsMeta, UpdateDeviceStatus, ZigbeeHost, ZigbeeHostConfig,
    CLUSTER_GROUPS, CLUSTER_ON_OFF, LINK_STATUS_JITTER_US, MAC_ASSOC_STATUS_SUCCESS,
    NWK_CMD_ROUTE_RECORD, PROFILE_HA, SNAPSHOT_FC_SAFETY_JUMP,
};
use zigbee_znp::nv::{EX_NWK_SEC_MATERIAL_TABLE, NV_SYS_ID_ZSTACK};
use zigbee_znp::{
    bdb_mode, AfIncomingMsg, AfSendRequest, AppCnfBdbCommissioningNotification, MtFrame,
    MtFrameDecoder, MtSubsys, NvStore, ZdoEndDeviceAnnceInd, ZdoLeaveInd, ZdoMsgCbIncoming,
    ZdoSrcRtgInd, ZdoTcDevInd, ZnpAction, ZnpServer, ZnpStatus,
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
/// [`SNAPSHOT_FC_SAFETY_JUMP`] = 1024 so cold-boot `+1024` jump always stays ahead).
const FC_PERSIST_STEP: u32 = 512;
const _: () = assert!(FC_PERSIST_STEP < SNAPSHOT_FC_SAFETY_JUMP);

/// Periodic dirty-snapshot flush interval in [`ZigbeeNcp::tick`] (60 seconds).
const SNAPSHOT_FLUSH_INTERVAL_US: u64 = 60_000_000;

/// OpenThread `SPINEL_STATUS_RESET__*` range (`112..=120`).
const SPINEL_STATUS_RESET_MIN: u32 = 112;
const SPINEL_STATUS_RESET_MAX: u32 = 120;

/// Z-Stack `ZDO_EXT_ADD_GROUP` command ID (`0x47`).
const ZDO_EXT_ADD_GROUP_CMD: u8 = 0x47;
/// Default LQI reported on `AF_INCOMING_MSG` when bare-PSDU Spinel RX has no metadata.
const DEFAULT_LINK_QUALITY: u8 = 200;

/// Complete onboard Zigbee 3.0 Network Co-Processor bridging Z-Stack 3.x.0 ZNP
/// serial MT frames to OpenThread Multi-IID Spinel (`IID 1`) radio frames.
pub struct ZigbeeNcp<N: NvStore> {
    server: ZnpServer<N>,
    decoder: MtFrameDecoder,
    host: Option<Box<ZigbeeHost>>,
    coordinator_ieee: u64,
    tclk_seed: Option<[u8; 32]>,
    znp_tx: Vec<Vec<u8>>,
    spinel_tx: Vec<Vec<u8>>,
    permit_join_was_open: bool,
    pending_install_codes: Vec<(u64, Vec<u8>)>,
    use_ot_stream_raw_meta: bool,
    tx_power_dbm: i8,
    snapshot_dirty: bool,
    last_snapshot_save_us: u64,
    last_tick_us: u64,
    persisted_nwk_fc: u32,
    persisted_aps_fc: u32,
    ieee_to_short: BTreeMap<u64, u16>,
    group_members: BTreeMap<u16, Vec<u16>>,
    spinel_tid: u8,
    extra_mac_seq: u8,
    extra_nwk_seq: u8,
    extra_aps_cnt: u8,
    init_nwk_fc: u32,
    init_aps_fc: u32,
}

impl<N: NvStore> Drop for ZigbeeNcp<N> {
    fn drop(&mut self) {
        if let Some(ref mut seed) = self.tclk_seed {
            seed.zeroize();
        }
        for (_, code) in &mut self.pending_install_codes {
            code.zeroize();
        }
    }
}

impl<N: NvStore> ZigbeeNcp<N> {
    /// Construct a new `ZigbeeNcp` with the given NV backend, coordinator 64-bit
    /// IEEE address, and optional 32-byte CSPRNG seed for per-device TCLKs.
    pub fn new(nv: N, coordinator_ieee: u64, tclk_seed: Option<[u8; 32]>) -> Self {
        let server = ZnpServer::new(nv, coordinator_ieee.to_le_bytes());
        Self {
            server,
            decoder: MtFrameDecoder::new(),
            host: None,
            coordinator_ieee,
            tclk_seed,
            znp_tx: Vec::new(),
            spinel_tx: Vec::new(),
            permit_join_was_open: false,
            pending_install_codes: Vec::new(),
            use_ot_stream_raw_meta: false,
            tx_power_dbm: 0,
            snapshot_dirty: false,
            last_snapshot_save_us: 0,
            last_tick_us: 0,
            persisted_nwk_fc: 0,
            persisted_aps_fc: 0,
            ieee_to_short: BTreeMap::new(),
            group_members: BTreeMap::new(),
            spinel_tid: 1,
            extra_mac_seq: 1,
            extra_nwk_seq: 1,
            extra_aps_cnt: 1,
            init_nwk_fc: 1,
            init_aps_fc: 1,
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
        if let Some(&short) = self.ieee_to_short.get(&ieee) {
            return Some(short);
        }
        self.host.as_ref().and_then(|h| {
            h.neighbors()
                .iter()
                .find(|entry| entry.ext_addr == Some(ieee))
                .map(|entry| entry.short_addr)
        })
    }

    /// Register a Zigbee group and its member short addresses for onboard
    /// `StormShaper` ZCL On/Off groupcast coalescing.
    pub fn register_group(&mut self, group_id: u16, members: impl IntoIterator<Item = u16>) {
        let entry = self.group_members.entry(group_id).or_default();
        for m in members {
            if m != COORD_SHORT_ADDR && m < 0xFFF8 && !entry.contains(&m) {
                entry.push(m);
            }
        }
        if let Some(host) = self.host.as_mut() {
            host.register_group(group_id, entry.iter().copied());
        }
    }

    fn remove_from_group(&mut self, group_id: u16, member: u16) {
        if let Some(entry) = self.group_members.get_mut(&group_id) {
            let before = entry.len();
            entry.retain(|&m| m != member);
            if entry.len() != before {
                let remaining = entry.clone();
                if entry.is_empty() {
                    self.group_members.remove(&group_id);
                }
                if let Some(host) = self.host.as_mut() {
                    host.register_group(group_id, remaining);
                }
            }
        }
    }

    fn remove_from_all_groups(&mut self, member: u16) {
        let mut affected = Vec::new();
        for (&group_id, entry) in self.group_members.iter_mut() {
            let before = entry.len();
            entry.retain(|&m| m != member);
            if entry.len() != before {
                affected.push((group_id, entry.clone()));
            }
        }
        self.group_members.retain(|_, v| !v.is_empty());
        if let Some(host) = self.host.as_mut() {
            for (group_id, remaining) in affected {
                host.register_group(group_id, remaining);
            }
        }
    }

    /// Feed raw serial bytes received from the ZNP host (e.g. Zigbee2MQTT / ZHA).
    ///
    /// Decodes complete MT frames, dispatches them through [`ZnpServer::handle_frame`],
    /// queues all immediate `SRSP`/`AREQ` responses into `znp_tx`, and executes
    /// every emitted [`ZnpAction`] against [`ZigbeeHost`] / Spinel `IID 1`.
    pub fn feed_znp_bytes(&mut self, bytes: &[u8], now_us: u64) {
        self.last_tick_us = self.last_tick_us.max(now_us);
        let frames = self.decoder.feed(bytes);
        for frame in frames {
            // Track ZDO_EXT_ADD_GROUP (subsys=Zdo, cmd1=0x47: ep(1) + group_id(2)).
            if frame.subsys == MtSubsys::Zdo
                && frame.cmd1 == ZDO_EXT_ADD_GROUP_CMD
                && frame.payload.len() >= 3
            {
                let group_id = u16::from_le_bytes([frame.payload[1], frame.payload[2]]);
                self.group_members.entry(group_id).or_default();
            }

            let output = self.server.handle_frame(&frame);
            for rsp in output.responses {
                self.push_znp_frame(&rsp);
            }
            for action in output.actions {
                self.execute_action(action, now_us);
            }
        }
    }

    /// Feed one decoded Spinel `IID 1` frame received from the MultiPAN RCP (MG24).
    ///
    /// Auto-detects OpenThread `StreamRaw` RX metadata (`u16 LE len || psdu || meta`)
    /// vs bare PSDU, handles unsolicited MG24 `STATUS_RESET_*` (`112..=120`) by
    /// automatically re-emitting radio init frames, dispatches in a single decryption
    /// pass into [`ZigbeeHost::handle_mac_psdu_rx_with_meta`], flushes immediate Spinel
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
        let (psdu, rx_lqi_opt): (&[u8], Option<u8>) = if sp.cmd == SpinelCmd::PropValueIs {
            match decode_stream_raw_rx(sp.payload) {
                Ok((p, meta)) if p.len() >= 3 && p.len() <= MAX_PSDU_LEN => (p, Some(meta.lqi)),
                _ => (sp.payload, None),
            }
        } else {
            (sp.payload, None)
        };

        let (event, aps_meta) = match self.host.as_mut() {
            Some(host) => host.handle_mac_psdu_rx_with_meta(psdu, rx_lqi_opt, now_us)?,
            None => return Ok(None),
        };
        let rx_lqi = rx_lqi_opt.unwrap_or(DEFAULT_LINK_QUALITY);

        // Flush any immediate Spinel replies generated by `handle_mac_psdu_rx_with_meta`
        // (Beacon response, Association response, Rejoin response, APS ACK,
        // ZDO auto-replies, TCLK Transport-Key/Confirm-Key).
        self.flush_host_spinel(now_us);

        // Translate `HostEvent` into ZNP AREQ indications + Trust Center actions.
        self.handle_host_event(&event, now_us, rx_lqi, aps_meta);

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
            let ind = self.server.build_zdo_permit_join_ind(0);
            self.push_znp_frame(&ind);
        }

        self.flush_host_spinel(now_us);
        self.maybe_persist_host_fc();

        if self.host.is_some()
            && self.snapshot_dirty
            && now_us.saturating_sub(self.last_snapshot_save_us) >= SNAPSHOT_FLUSH_INTERVAL_US
        {
            self.save_snapshot_now(now_us);
        }
    }

    /// Handle USB/serial host disconnect without tearing down the Zigbee network
    /// or Spinel `IID 1` radio state.
    pub fn on_host_disconnect(&mut self) {
        self.decoder.reset();
        self.znp_tx.clear();
    }

    /// Drain all queued outbound ZNP MT wire frames (ready to write to host serial/USB).
    pub fn drain_znp_tx(&mut self) -> Vec<Vec<u8>> {
        core::mem::take(&mut self.znp_tx)
    }

    /// Drain all queued outbound ZNP MT wire frames through `f`, preserving queue capacity.
    pub fn drain_znp_tx_with(&mut self, mut f: impl FnMut(&[u8])) {
        for frame in self.znp_tx.drain(..) {
            f(&frame);
        }
    }

    /// Drain all queued outbound Spinel `IID 1` frames (ready to send to MG24 RCP).
    pub fn drain_spinel_tx(&mut self) -> Vec<Vec<u8>> {
        core::mem::take(&mut self.spinel_tx)
    }

    /// Drain all queued outbound Spinel `IID 1` frames through `f`, preserving queue capacity.
    pub fn drain_spinel_tx_with(&mut self, mut f: impl FnMut(&[u8])) {
        for frame in self.spinel_tx.drain(..) {
            f(&frame);
        }
    }

    // -----------------------------------------------------------------------
    // ZnpAction execution
    // -----------------------------------------------------------------------

    fn execute_action(&mut self, action: ZnpAction, now_us: u64) {
        match action {
            ZnpAction::FormNetwork {
                channel_mask,
                pan_id,
                extended_pan_id,
                network_key,
            } => {
                let channel =
                    first_channel_from_mask(channel_mask).unwrap_or(self.server.channel());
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
                // during coordinator backup restoration onto a fresh NCP.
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
                        0
                    }
                };

                let key = network_key.unwrap_or_else(|| {
                    if let Some(ref snap) = persisted_snap {
                        if snap.ext_addr == coord_ieee && snap.pan_id == pan_id {
                            return snap.network_key;
                        }
                    }
                    self.derive_default_network_key()
                });

                let mut cfg = ZigbeeHostConfig::new(pan_id, coord_ieee, key, channel);
                cfg.extended_pan_id = ext_pan_u64;
                cfg.tclk_rng_seed = self.tclk_seed;
                cfg.initial_nwk_frame_counter =
                    self.init_nwk_fc.max(sec_mat_fc).max(fc_nwk).max(1);
                cfg.initial_aps_frame_counter = self.init_aps_fc.max(fc_aps).max(1);

                let mut host = Box::new(ZigbeeHost::new(cfg));
                host.set_periodic_link_status(true);
                host.set_link_status_jitter_us(LINK_STATUS_JITTER_US);

                // Restore persisted devices, link keys, and frame counters (ZigbeeHost::restore_snapshot
                // applies the +1024 FC safety jump) when resuming the same network.
                let mut restored = false;
                let mut channel_changed = false;
                if let Some(mut snap) = persisted_snap {
                    if snap.ext_addr == coord_ieee
                        && snap.pan_id == pan_id
                        && snap.network_key == key
                    {
                        channel_changed = snap.channel != channel;
                        snap.channel = channel;
                        snap.outgoing_nwk_fc = snap
                            .outgoing_nwk_fc
                            .max(fc_nwk)
                            .max(sec_mat_fc)
                            .max(self.init_nwk_fc);
                        snap.outgoing_aps_fc =
                            snap.outgoing_aps_fc.max(fc_aps).max(self.init_aps_fc);
                        host.restore_snapshot(&snap);
                        for dev in &snap.devices {
                            if dev.short_addr != COORD_SHORT_ADDR && dev.short_addr < 0xFFF8 {
                                self.ieee_to_short.insert(dev.ieee_addr, dev.short_addr);
                                self.server.register_device_addr(
                                    dev.ieee_addr.to_le_bytes(),
                                    dev.short_addr,
                                );
                            }
                        }
                        restored = true;
                    }
                }

                // Apply any install codes registered prior to network formation.
                let pending = core::mem::take(&mut self.pending_install_codes);
                for (ieee, code) in pending {
                    let _ = host.register_install_code(ieee, &code);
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
                    self.push_spinel_tx(f);
                }
                let phy_en = self.encode_spinel_set(SpinelProp::PhyEnabled, &[1]);
                let raw_en = self.encode_spinel_set(SpinelProp::MacRawStreamEnabled, &[1]);
                self.push_spinel_tx(phy_en);
                self.push_spinel_tx(raw_en);

                self.host = Some(host);
                self.permit_join_was_open = false;
                if !restored || channel_changed {
                    self.save_snapshot_now(now_us);
                }
                // Commit the restored (+1024) or initial frame counters immediately.
                self.persist_host_fc_now();

                // Notify ZnpServer -> emits ZDO_STATE_CHANGE_IND(0x09) +
                // APP_CNF_BDB_COMMISSIONING_NOTIFICATION(SUCCESS).
                let formed_inds = self
                    .server
                    .set_network_formed(pan_id, extended_pan_id, channel);
                for ind in formed_inds {
                    self.push_znp_frame(&ind);
                }
            }
            ZnpAction::StartNetworkSteering => {
                const STEERING_DURATION_SECS: u8 = 180;
                if let Some(host) = self.host.as_mut() {
                    if let Ok(frame) =
                        host.permit_join_with_broadcast(STEERING_DURATION_SECS, now_us)
                    {
                        self.push_spinel_tx(frame);
                    }
                    self.permit_join_was_open = true;
                }
                let pj_ind = self
                    .server
                    .build_zdo_permit_join_ind(STEERING_DURATION_SECS);
                self.push_znp_frame(&pj_ind);
                let notif = AppCnfBdbCommissioningNotification {
                    status: ZnpStatus::Success.as_u8(),
                    commissioning_mode: bdb_mode::NETWORK_STEERING,
                    remaining_commissioning_modes: 0,
                }
                .to_frame();
                self.push_znp_frame(&notif);
            }
            ZnpAction::PermitJoin {
                addr_mode: _,
                dst_addr,
                duration,
                tc_significance: _,
            } => {
                if let Some(host) = self.host.as_mut() {
                    if dst_addr == NWK_BROADCAST_ROUTERS || dst_addr == MAC_BROADCAST_ADDR {
                        if let Ok(frame) = host.permit_join_with_broadcast(duration, now_us) {
                            self.push_spinel_tx(frame);
                        }
                    } else {
                        host.permit_join(duration, now_us);
                    }
                    self.permit_join_was_open = duration > 0;
                }
                let pj_ind = self.server.build_zdo_permit_join_ind(duration);
                self.push_znp_frame(&pj_ind);
                let pj_rsp = self
                    .server
                    .build_zdo_mgmt_permit_join_rsp(COORD_SHORT_ADDR, ZnpStatus::Success.as_u8());
                self.push_znp_frame(&pj_rsp);
            }
            ZnpAction::SendAfData(req) => {
                self.handle_send_af_data(req, now_us);
            }
            ZnpAction::SendZdo {
                cluster_id,
                payload,
            } => {
                self.handle_send_zdo(cluster_id, &payload);
            }
            ZnpAction::AddInstallCode {
                format: _,
                ieee_addr,
                code,
            } => {
                let ieee = u64::from_le_bytes(ieee_addr);
                if let Some(host) = self.host.as_mut() {
                    let _ = host.register_install_code(ieee, &code);
                } else {
                    self.pending_install_codes.push((ieee, code));
                }
            }
            ZnpAction::SetTxPower { dbm } => {
                self.tx_power_dbm = dbm;
                let frame = self.encode_spinel_set(SpinelProp::PhyTxPower, &[dbm as u8]);
                self.push_spinel_tx(frame);
            }
            ZnpAction::SoftReset { reset_type: _ } => {
                if self.host.is_some() {
                    if self.snapshot_dirty {
                        self.save_snapshot_now(now_us);
                    }
                    self.persist_host_fc_now();
                }
                self.host = None;
                self.permit_join_was_open = false;
                self.pending_install_codes.clear();
                self.ieee_to_short.clear();
                let reset_frame = self.encode_spinel_soft_reset_iid();
                self.push_spinel_tx(reset_frame);
            }
        }
    }

    fn handle_send_af_data(&mut self, req: AfSendRequest, now_us: u64) {
        if self.host.is_none() {
            let cnf = self.server.build_af_data_confirm(
                ZnpStatus::Failure.as_u8(),
                req.src_endpoint,
                req.trans_id,
            );
            self.push_znp_frame(&cnf);
            return;
        }

        let profile_id = self
            .server
            .endpoints()
            .get(&req.src_endpoint)
            .map_or(PROFILE_HA, |ep| ep.app_prof_id);

        let dst_short = if req.dst_addr_mode == 0x03 {
            let dst_ieee = u64::from_le_bytes(req.dst_addr);
            match self.short_for_ieee(dst_ieee) {
                Some(short) => short,
                None => {
                    let cnf = self.server.build_af_data_confirm(
                        ZnpStatus::Failure.as_u8(),
                        req.src_endpoint,
                        req.trans_id,
                    );
                    self.push_znp_frame(&cnf);
                    return;
                }
            }
        } else {
            req.dst_short_addr()
        };

        let tx_ok = match req.dst_addr_mode {
            // Groupcast
            0x01 => {
                let aps_cnt = self.alloc_extra_aps_cnt();
                let mut aps =
                    ApsHeader::groupcast_ha(dst_short, req.src_endpoint, req.cluster_id, aps_cnt);
                aps.profile_id = Some(profile_id);
                let mut aps_bytes = aps.encode();
                aps_bytes.extend_from_slice(&req.data);
                self.send_encrypted_nwk_frame(
                    NWK_BROADCAST_RX_ON_IDLE,
                    MAC_BROADCAST_ADDR,
                    req.radius,
                    &aps_bytes,
                )
            }
            // Broadcast
            0x0F => {
                let nwk_dst = if dst_short >= 0xFFF8 {
                    dst_short
                } else {
                    NWK_BROADCAST_RX_ON_IDLE
                };
                let aps_cnt = self.alloc_extra_aps_cnt();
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
                    src_endpoint: Some(req.src_endpoint),
                    aps_counter: aps_cnt,
                };
                let mut aps_bytes = aps.encode();
                aps_bytes.extend_from_slice(&req.data);
                self.send_encrypted_nwk_frame(nwk_dst, MAC_BROADCAST_ADDR, req.radius, &aps_bytes)
            }
            // Short unicast (or broadcast if dst_short >= 0xFFF8) or IEEE unicast (0x03)
            _ => {
                if dst_short >= 0xFFF8 && req.dst_addr_mode == 0x02 {
                    let aps_cnt = self.alloc_extra_aps_cnt();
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
                        src_endpoint: Some(req.src_endpoint),
                        aps_counter: aps_cnt,
                    };
                    let mut aps_bytes = aps.encode();
                    aps_bytes.extend_from_slice(&req.data);
                    self.send_encrypted_nwk_frame(
                        dst_short,
                        MAC_BROADCAST_ADDR,
                        req.radius,
                        &aps_bytes,
                    )
                } else {
                    // Sniff ZCL Groups commands (cluster 0x0004: AddGroup 0x00, RemoveGroup 0x03,
                    // RemoveAllGroups 0x04) to keep group_members and StormShaper in sync.
                    if req.cluster_id == CLUSTER_GROUPS {
                        if let Some(group_id) = parse_zcl_add_group_id(&req.data) {
                            self.register_group(group_id, [dst_short]);
                        } else if let Some(group_id) = parse_zcl_remove_group_id(&req.data) {
                            self.remove_from_group(group_id, dst_short);
                        } else if is_zcl_remove_all_groups(&req.data) {
                            self.remove_from_all_groups(dst_short);
                        }
                    }

                    // Seed any caller-provided source route (AF_DATA_REQUEST_SRC_RTG) into
                    // ZigbeeHost's source route cache and fall through into StormShaper so
                    // multi-hop devices get full coalescing and 20 ms MultiPAN pacing.
                    if !req.relay_list.is_empty() {
                        if let Some(host) = self.host.as_mut() {
                            host.seed_source_route(dst_short, &req.relay_list, self.last_tick_us);
                        }
                    }

                    if req.cluster_id == CLUSTER_ON_OFF
                        && req.dst_endpoint == 1
                        && self.is_in_registered_group(dst_short)
                    {
                        if let Some(on) = parse_zcl_on_off_state(&req.data) {
                            if let Some(host) = self.host.as_mut() {
                                host.command_light_on_off(dst_short, on, now_us);
                            }
                            self.flush_host_spinel(now_us);
                            true
                        } else {
                            if let Some(host) = self.host.as_mut() {
                                host.command_unicast_zcl(
                                    dst_short,
                                    req.dst_endpoint,
                                    req.cluster_id,
                                    req.data,
                                );
                            }
                            self.flush_host_spinel(now_us);
                            true
                        }
                    } else {
                        if let Some(host) = self.host.as_mut() {
                            host.command_unicast_zcl(
                                dst_short,
                                req.dst_endpoint,
                                req.cluster_id,
                                req.data,
                            );
                        }
                        self.flush_host_spinel(now_us);
                        true
                    }
                }
            }
        };

        let status = if tx_ok {
            ZnpStatus::Success.as_u8()
        } else {
            ZnpStatus::BufferFull.as_u8()
        };
        let cnf = self
            .server
            .build_af_data_confirm(status, req.src_endpoint, req.trans_id);
        self.push_znp_frame(&cnf);
    }

    fn handle_send_zdo(&mut self, cluster_id: u16, payload: &[u8]) {
        if self.host.is_none() {
            return;
        }
        let dst_short = if payload.len() >= 3 {
            u16::from_le_bytes([payload[1], payload[2]])
        } else {
            NWK_BROADCAST_ROUTERS
        };
        let is_bcast = dst_short >= 0xFFF8;
        let delivery_mode = if is_bcast {
            ApsDeliveryMode::Broadcast
        } else {
            ApsDeliveryMode::Unicast
        };
        let aps_cnt = self.alloc_extra_aps_cnt();
        let mut aps_bytes = ApsHeader::zdo(delivery_mode, cluster_id, aps_cnt, !is_bcast).encode();
        aps_bytes.extend_from_slice(payload);
        let mac_dst = if is_bcast {
            MAC_BROADCAST_ADDR
        } else {
            dst_short
        };
        let _ = self.send_encrypted_nwk_frame(dst_short, mac_dst, 30, &aps_bytes);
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
        data: Vec<u8>,
        link_quality: u8,
        now_us: u64,
        aps_meta: Option<&RxApsMeta>,
    ) {
        let (dst_endpoint, group_id, was_broadcast) = match aps_meta {
            Some(m) => (m.dst_endpoint, m.group_id, u8::from(m.was_broadcast)),
            None => (1, 0x0000, 0),
        };
        let tsn = data.get(1).copied().unwrap_or(0);
        let msg = AfIncomingMsg {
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
        let frame = self.server.build_af_incoming_msg(&msg);
        self.push_znp_frame(&frame);
    }

    fn handle_host_event(
        &mut self,
        event: &HostEvent,
        now_us: u64,
        link_quality: u8,
        aps_meta: Option<RxApsMeta>,
    ) {
        match event {
            HostEvent::AssociationResponded {
                device_ieee,
                assigned_short,
                status,
            } => {
                if *status == MAC_ASSOC_STATUS_SUCCESS {
                    self.ieee_to_short.insert(*device_ieee, *assigned_short);
                    // Send APS-encrypted Transport-Key using a synchronized APS frame counter
                    // allocated directly from ZigbeeHost so CCM* nonces never collide.
                    if let Some(aps_fc) = self.alloc_host_aps_fc() {
                        if let Some(host) = self.host.as_mut() {
                            let tc_key = host.device_link_key(*device_ieee);
                            if let Ok(tk_frame) = host.build_transport_key_spinel(
                                *assigned_short,
                                *device_ieee,
                                aps_fc,
                                &tc_key,
                            ) {
                                self.push_spinel_tx(tk_frame);
                            }
                        }
                    }
                    let tc_ind = self.server.build_zdo_tc_dev_ind(&ZdoTcDevInd {
                        src_nwk_addr: *assigned_short,
                        ext_addr: device_ieee.to_le_bytes(),
                        parent_addr: COORD_SHORT_ADDR,
                    });
                    self.push_znp_frame(&tc_ind);
                    self.save_snapshot_now(now_us);
                }
            }
            HostEvent::RejoinResponded {
                device_ieee,
                assigned_short,
                status,
            } => {
                if *status == MAC_ASSOC_STATUS_SUCCESS {
                    let changed = self.ieee_to_short.get(device_ieee) != Some(assigned_short);
                    self.ieee_to_short.insert(*device_ieee, *assigned_short);
                    let tc_ind = self.server.build_zdo_tc_dev_ind(&ZdoTcDevInd {
                        src_nwk_addr: *assigned_short,
                        ext_addr: device_ieee.to_le_bytes(),
                        parent_addr: COORD_SHORT_ADDR,
                    });
                    self.push_znp_frame(&tc_ind);
                    if changed {
                        self.save_snapshot_now(now_us);
                    }
                }
            }
            HostEvent::UpdateDevice(cmd) => {
                if cmd.status != UpdateDeviceStatus::DeviceLeft {
                    let changed =
                        self.ieee_to_short.get(&cmd.device_ieee) != Some(&cmd.device_short);
                    self.ieee_to_short.insert(cmd.device_ieee, cmd.device_short);
                    let tc_ind = self.server.build_zdo_tc_dev_ind(&ZdoTcDevInd {
                        src_nwk_addr: cmd.device_short,
                        ext_addr: cmd.device_ieee.to_le_bytes(),
                        parent_addr: COORD_SHORT_ADDR,
                    });
                    self.push_znp_frame(&tc_ind);
                    if changed {
                        self.save_snapshot_now(now_us);
                    }
                }
            }
            HostEvent::DeviceAnnounced(annce) => {
                let changed = self.ieee_to_short.get(&annce.ieee_addr) != Some(&annce.nwk_addr);
                self.ieee_to_short.insert(annce.ieee_addr, annce.nwk_addr);
                let ind = self
                    .server
                    .build_zdo_end_device_annce_ind(&ZdoEndDeviceAnnceInd {
                        src_addr: annce.nwk_addr,
                        nwk_addr: annce.nwk_addr,
                        ieee_addr: annce.ieee_addr.to_le_bytes(),
                        capabilities: annce.capability,
                    });
                self.push_znp_frame(&ind);

                // Also emit ZDO_MSG_CB_INCOMING if the host registered for 0x0013.
                let mut zdo_data = Vec::with_capacity(11);
                zdo_data.extend_from_slice(&annce.nwk_addr.to_le_bytes());
                zdo_data.extend_from_slice(&annce.ieee_addr.to_le_bytes());
                zdo_data.push(annce.capability);
                let cb = ZdoMsgCbIncoming {
                    src_addr: annce.nwk_addr,
                    was_broadcast: 1,
                    cluster_id: ZDO_DEVICE_ANNCE_CLUSTER,
                    security_use: 1,
                    seq_num: annce.tsn,
                    mac_dst_addr: MAC_BROADCAST_ADDR,
                    data: zdo_data,
                };
                if let Some(cb_frame) = self.server.build_zdo_msg_cb_incoming(&cb) {
                    self.push_znp_frame(&cb_frame);
                }
                if changed {
                    self.save_snapshot_now(now_us);
                }
            }
            HostEvent::DeviceLeft { short_addr, ieee } => {
                self.ieee_to_short.remove(ieee);
                self.remove_from_all_groups(*short_addr);
                let ind = self.server.build_zdo_leave_ind(&ZdoLeaveInd {
                    src_addr: *short_addr,
                    ext_addr: ieee.to_le_bytes(),
                    request: 0,
                    remove: 0,
                    rejoin: 0,
                });
                self.push_znp_frame(&ind);
                self.save_snapshot_now(now_us);
            }
            HostEvent::TclkVerified { .. } => {
                self.save_snapshot_now(now_us);
            }
            HostEvent::NwkCommand { src_addr, cmd_id } => {
                if *cmd_id == NWK_CMD_ROUTE_RECORD {
                    if let Some(relays) = self
                        .host
                        .as_ref()
                        .and_then(|h| h.source_routes().build_subframe(*src_addr))
                        .map(|sub| sub.relays)
                    {
                        let ind = self.server.build_zdo_src_rtg_ind(&ZdoSrcRtgInd {
                            dst_addr: *src_addr,
                            relay_list: relays,
                        });
                        self.push_znp_frame(&ind);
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
                    // ZDO message on endpoint 0 -> ZDO_MSG_CB_INCOMING.
                    let (seq_num, data) = if let Some((&seq, rest)) = payload.split_first() {
                        (seq, rest.to_vec())
                    } else {
                        (0, Vec::new())
                    };
                    let was_broadcast = aps_meta.as_ref().map_or(0, |m| u8::from(m.was_broadcast));
                    let cb = ZdoMsgCbIncoming {
                        src_addr: *src_addr,
                        was_broadcast,
                        cluster_id: *cluster_id,
                        security_use: 1,
                        seq_num,
                        mac_dst_addr: COORD_SHORT_ADDR,
                        data,
                    };
                    if let Some(cb_frame) = self.server.build_zdo_msg_cb_incoming(&cb) {
                        self.push_znp_frame(&cb_frame);
                    }
                } else {
                    self.emit_af_incoming(
                        *src_addr,
                        *src_ep,
                        *cluster_id,
                        payload.clone(),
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
                reports,
            } => {
                let data = match aps_meta.as_ref() {
                    Some(m) if !m.raw_zcl.is_empty() => m.raw_zcl.clone(),
                    _ => build_zcl_report_attributes(0, reports),
                };
                self.emit_af_incoming(
                    *src_addr,
                    *src_ep,
                    *cluster_id,
                    data,
                    link_quality,
                    now_us,
                    aps_meta.as_ref(),
                );
            }
            HostEvent::ReadAttributesResponse {
                src_addr,
                src_ep,
                cluster_id,
                records,
            } => {
                let data = match aps_meta.as_ref() {
                    Some(m) if !m.raw_zcl.is_empty() => m.raw_zcl.clone(),
                    _ => build_zcl_read_attributes_response(0, records),
                };
                self.emit_af_incoming(
                    *src_addr,
                    *src_ep,
                    *cluster_id,
                    data,
                    link_quality,
                    now_us,
                    aps_meta.as_ref(),
                );
            }
            HostEvent::SpinelControl { .. } | HostEvent::IgnoredMacFrame(_) => {}
            _ => {}
        }
    }

    // -----------------------------------------------------------------------
    // Internal Spinel, Persistence & NWK helpers
    // -----------------------------------------------------------------------

    fn save_snapshot_now(&mut self, now_us: u64) {
        if let Some(host) = self.host.as_ref() {
            let snap = host.export_snapshot();
            let mut encoded = encode_snapshot(&snap);
            self.server.nv_mut().set(
                NV_SYS_ID_INTERNAL,
                NV_ITEM_HOST_SNAPSHOT,
                NV_SUB_HOST_SNAPSHOT,
                &encoded,
            );
            encoded.zeroize();
            self.persisted_nwk_fc = snap.outgoing_nwk_fc;
            self.persisted_aps_fc = snap.outgoing_aps_fc;
            self.snapshot_dirty = false;
            self.last_snapshot_save_us = now_us;
        }
    }

    fn persist_host_fc_now(&mut self) {
        if let Some(host) = self.host.as_ref() {
            let nwk_fc = host.nwk_frame_counter();
            let aps_fc = host.aps_frame_counter();
            let mut buf = [0u8; 8];
            buf[0..4].copy_from_slice(&nwk_fc.to_le_bytes());
            buf[4..8].copy_from_slice(&aps_fc.to_le_bytes());
            self.server
                .nv_mut()
                .set(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_FC, NV_SUB_HOST_FC, &buf);
            // Mirror the live NWK frame counter into EX_NWK_SEC_MATERIAL_TABLE[0..4]
            // so Z2M / zigpy-znp coordinator_backup.json exports capture a real monotonic FC.
            let mut sec_buf = [0u8; 12];
            if self
                .server
                .nv()
                .get_into(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0, &mut sec_buf)
                == Some(12)
            {
                let prev = u32::from_le_bytes([sec_buf[0], sec_buf[1], sec_buf[2], sec_buf[3]]);
                if nwk_fc > prev {
                    sec_buf[0..4].copy_from_slice(&nwk_fc.to_le_bytes());
                    self.server.nv_mut().set(
                        NV_SYS_ID_ZSTACK,
                        EX_NWK_SEC_MATERIAL_TABLE,
                        0,
                        &sec_buf,
                    );
                }
            }
            self.persisted_nwk_fc = nwk_fc;
            self.persisted_aps_fc = aps_fc;
        }
    }

    fn maybe_persist_host_fc(&mut self) {
        let needs_persist = match self.host.as_ref() {
            Some(host) => {
                host.nwk_frame_counter().saturating_sub(self.persisted_nwk_fc) >= FC_PERSIST_STEP
                    || host
                        .aps_frame_counter()
                        .saturating_sub(self.persisted_aps_fc)
                        >= FC_PERSIST_STEP
            }
            None => false,
        };
        if needs_persist {
            self.persist_host_fc_now();
        }
    }

    fn emit_radio_recovery_frames(&mut self) {
        let init_frames = match self.host.as_mut() {
            Some(host) => host.init_spinel_frames(),
            None => return,
        };
        for f in init_frames {
            self.push_spinel_tx(f);
        }
        let tx_pwr = self.encode_spinel_set(SpinelProp::PhyTxPower, &[self.tx_power_dbm as u8]);
        let phy_en = self.encode_spinel_set(SpinelProp::PhyEnabled, &[1]);
        let raw_en = self.encode_spinel_set(SpinelProp::MacRawStreamEnabled, &[1]);
        self.push_spinel_tx(tx_pwr);
        self.push_spinel_tx(phy_en);
        self.push_spinel_tx(raw_en);
    }

    fn push_stream_raw_tx(&mut self, psdu: &[u8]) {
        let tid = self.alloc_spinel_tid();
        let header = SpinelHeader::new(Iid::Zigbee, tid);
        if self.use_ot_stream_raw_meta {
            let channel = self
                .host
                .as_ref()
                .map_or(self.server.channel(), |h| h.config().channel);
            let ack_req = psdu.first().is_some_and(|b| (b & (1 << 5)) != 0);
            let meta = StreamRawTxMeta {
                channel,
                max_csma_backoffs: 4,
                max_frame_retries: if ack_req { 3 } else { 0 },
                csma_ca_enabled: true,
                is_header_updated: false,
                is_a_retransmit: false,
                is_security_processed: false,
                tx_delay_us: 0,
                tx_delay_base_time_us: 0,
            };
            let mut tx_payload = [0u8; MAX_PSDU_LEN + STREAM_RAW_TX_META_OVERHEAD];
            if let Ok(tx_len) = encode_stream_raw_tx(psdu, &meta, &mut tx_payload) {
                let wrapped = SpinelFrame {
                    header,
                    cmd: SpinelCmd::PropValueSet,
                    prop: Some(SpinelProp::StreamRaw),
                    payload: &tx_payload[..tx_len],
                };
                let mut out = vec![0u8; tx_len + 16];
                if let Ok(out_len) = encode_spinel_frame(&wrapped, &mut out) {
                    out.truncate(out_len);
                    self.spinel_tx.push(out);
                    self.maybe_persist_host_fc();
                    return;
                }
            }
        }
        let frame = SpinelFrame {
            header,
            cmd: SpinelCmd::PropValueSet,
            prop: Some(SpinelProp::StreamRaw),
            payload: psdu,
        };
        let mut out = vec![0u8; psdu.len() + 16];
        if let Ok(out_len) = encode_spinel_frame(&frame, &mut out) {
            out.truncate(out_len);
            self.spinel_tx.push(out);
        }
        self.maybe_persist_host_fc();
    }

    fn push_spinel_tx(&mut self, frame: Vec<u8>) {
        if let Ok(sp) = decode_spinel_frame(&frame) {
            if sp.cmd == SpinelCmd::PropValueSet && sp.prop == Some(SpinelProp::StreamRaw) {
                if self.use_ot_stream_raw_meta {
                    let channel = self
                        .host
                        .as_ref()
                        .map_or(self.server.channel(), |h| h.config().channel);
                    let ack_req = sp.payload.first().is_some_and(|b| (b & (1 << 5)) != 0);
                    let meta = StreamRawTxMeta {
                        channel,
                        max_csma_backoffs: 4,
                        max_frame_retries: if ack_req { 3 } else { 0 },
                        csma_ca_enabled: true,
                        is_header_updated: false,
                        is_a_retransmit: false,
                        is_security_processed: false,
                        tx_delay_us: 0,
                        tx_delay_base_time_us: 0,
                    };
                    let mut tx_payload = [0u8; MAX_PSDU_LEN + STREAM_RAW_TX_META_OVERHEAD];
                    if let Ok(tx_len) = encode_stream_raw_tx(sp.payload, &meta, &mut tx_payload) {
                        let wrapped = SpinelFrame {
                            header: sp.header,
                            cmd: sp.cmd,
                            prop: sp.prop,
                            payload: &tx_payload[..tx_len],
                        };
                        let mut out = vec![0u8; tx_len + 16];
                        if let Ok(out_len) = encode_spinel_frame(&wrapped, &mut out) {
                            out.truncate(out_len);
                            self.spinel_tx.push(out);
                            self.maybe_persist_host_fc();
                            return;
                        }
                    }
                }
                self.spinel_tx.push(frame);
                self.maybe_persist_host_fc();
                return;
            }
        }
        self.spinel_tx.push(frame);
    }

    fn flush_host_spinel(&mut self, now_us: u64) {
        let frames = match self.host.as_mut() {
            Some(host) => host.tick(now_us),
            None => return,
        };
        for f in frames {
            self.push_spinel_tx(f);
        }
    }

    fn push_znp_frame(&mut self, frame: &MtFrame) {
        self.znp_tx.push(frame.encode());
    }

    fn alloc_spinel_tid(&mut self) -> u8 {
        let tid = self.spinel_tid;
        self.spinel_tid = if tid >= 15 { 1 } else { tid + 1 };
        tid
    }

    fn alloc_extra_mac_seq(&mut self) -> u8 {
        let s = self.extra_mac_seq;
        self.extra_mac_seq = s.wrapping_add(1);
        s
    }

    fn alloc_extra_nwk_seq(&mut self) -> u8 {
        let s = self.extra_nwk_seq;
        self.extra_nwk_seq = s.wrapping_add(1);
        s
    }

    fn alloc_extra_aps_cnt(&mut self) -> u8 {
        let c = self.extra_aps_cnt;
        self.extra_aps_cnt = c.wrapping_add(1);
        c
    }

    /// Allocate the next NWK security frame counter directly from [`ZigbeeHost`]
    /// so CCM* nonces never collide across host and NCP TX paths.
    fn alloc_host_nwk_fc(&mut self) -> Option<u32> {
        self.host.as_mut()?.next_nwk_frame_counter().ok()
    }

    /// Allocate the next APS security frame counter directly from [`ZigbeeHost`]
    /// so CCM* nonces never collide across host and NCP TX paths.
    fn alloc_host_aps_fc(&mut self) -> Option<u32> {
        self.host.as_mut()?.next_aps_frame_counter().ok()
    }

    fn is_in_registered_group(&self, short_addr: u16) -> bool {
        self.group_members
            .values()
            .any(|members| members.contains(&short_addr))
    }

    fn encode_spinel_set(&mut self, prop: SpinelProp, payload: &[u8]) -> Vec<u8> {
        let tid = self.alloc_spinel_tid();
        let frame = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, tid),
            cmd: SpinelCmd::PropValueSet,
            prop: Some(prop),
            payload,
        };
        let mut buf = vec![0u8; payload.len() + 16];
        let len = encode_spinel_frame(&frame, &mut buf).unwrap_or(0);
        buf.truncate(len);
        buf
    }

    fn encode_spinel_soft_reset_iid(&mut self) -> Vec<u8> {
        let tid = self.alloc_spinel_tid();
        let frame = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, tid),
            cmd: SpinelCmd::SoftResetIid,
            prop: None,
            payload: &[],
        };
        let mut buf = vec![0u8; 16];
        let len = encode_spinel_frame(&frame, &mut buf).unwrap_or(0);
        buf.truncate(len);
        buf
    }

    fn send_encrypted_nwk_frame(
        &mut self,
        nwk_dst: u16,
        mac_dst: u16,
        radius: u8,
        aps_payload: &[u8],
    ) -> bool {
        let Some(nwk_fc) = self.alloc_host_nwk_fc() else {
            return false;
        };
        let nwk_seq = self.alloc_extra_nwk_seq();
        let mac_seq = self.alloc_extra_mac_seq();

        let mut enc_nwk = [0u8; MAX_PSDU_LEN];
        let (pan_id, enc_len) = {
            let Some(host) = self.host.as_ref() else {
                return false;
            };
            let cfg = host.config();
            let nwk_hdr = NwkHeader {
                frame_ctrl: NwkFrameControl::data_secured(),
                dst_addr: nwk_dst,
                src_addr: COORD_SHORT_ADDR,
                radius: if radius == 0 { 30 } else { radius },
                seq_num: nwk_seq,
                dst_ieee: None,
                src_ieee: None,
                multicast_ctrl: None,
                source_route: None,
            };
            let aux = NwkAuxSecHeader::network_key(nwk_fc, cfg.ext_addr, cfg.network_key_seq_num);
            let Ok(len) = encrypt_nwk_frame_into(
                &nwk_hdr,
                &aux,
                aps_payload,
                host.nwk_cipher(),
                &mut enc_nwk,
            ) else {
                return false;
            };
            (cfg.pan_id, len)
        };

        let ack_req = mac_dst != MAC_BROADCAST_ADDR;
        let mac_builder = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: ack_req,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(mac_seq),
            dst_pan_id: Some(pan_id),
            dst_addr: Addr::Short(mac_dst),
            src_pan_id: None,
            src_addr: Addr::Short(COORD_SHORT_ADDR),
            aux_security: None,
            header_ies: &[],
            payload: &enc_nwk[..enc_len],
        };

        let mut psdu = [0u8; MAX_PSDU_LEN];
        let Ok(psdu_len) = build_frame(&mac_builder, &mut psdu) else {
            return false;
        };
        self.push_stream_raw_tx(&psdu[..psdu_len]);
        true
    }

    fn derive_default_network_key(&self) -> [u8; 16] {
        if let Some(seed) = self.tclk_seed {
            let mut key = [0u8; 16];
            let ieee = self.coordinator_ieee.to_le_bytes();
            for i in 0..16 {
                key[i] = seed[i] ^ seed[i + 16] ^ ieee[i % 8];
            }
            if key != [0u8; 16] {
                return key;
            }
        }
        FALLBACK_NETWORK_KEY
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
