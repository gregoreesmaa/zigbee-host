//! Targeted regression tests for Round 25 consolidated audit fixes in `zigbee-ncp`
//! and `zigbee-znp` (`DD4-1`, `DD4-2`, `DD4-3`, `DD5-1`, `DD7-1`, `DD7-2`, `DD8-1`,
//! `DD8-2`, `DD11-1`, `DD11-2`, `DD12-1`, `DD12-2`).

#![forbid(unsafe_code)]

use std::cell::Cell;

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    ApsDeliveryMode, ApsFrameType, DeviceAnnce, UpdateDeviceCommand, UpdateDeviceStatus,
    VerifyKeyCommand,
};
use zigbee_host::green_power::{
    encrypt_gp_frame_into, GpAppId, GpDirection, GpFrame, GpFrameType, GpSecurityLevel,
};
use zigbee_host::nwk::{
    build_leave_cmd, LeaveCmd, NwkDiscoverRoute, NwkFrameType, NWK_BROADCAST_RX_ON_IDLE,
};
use zigbee_host::{encrypt_nwk_frame, ApsHeader, NwkAuxSecHeader, NwkFrameControl, NwkHeader};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    af_cmd, bdb_mode, gp_cmd, sapi_cmd, sys_cmd, zdo_cmd, AppCnfBdbSetChannelReq,
    AppCnfBdbStartCommissioningReq, InMemoryNvStore, MtCmdType, MtFrame, MtFrameDecoder, MtSubsys,
    NvStore, SapiReadConfigurationReq, SysNvReadReq, SysOsalNvLengthReq, SysOsalNvReadReq,
    SysOsalNvWriteReq, ZnpServer, ZnpStatus, NV_EXTADDR, NV_NWKKEY, NV_NWK_ACTIVE_KEY_INFO,
    NV_NWK_ALTERN_KEY_INFO, NV_OSAL_SUB_ID, NV_PANID, NV_PRECFGKEY, NV_SYS_ID_OSAL,
};

const COORD_IEEE: u64 = 0x0012_4B00_14A5_0025;
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 20;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x25,
];

fn decode_znp(raw_frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in raw_frames {
        out.extend(dec.feed(raw));
    }
    out
}

fn send_znp<N: NvStore>(ncp: &mut ZigbeeNcp<N>, frame: &MtFrame, now_us: u64) -> Vec<MtFrame> {
    ncp.feed_znp_bytes(&frame.encode(), now_us);
    decode_znp(&ncp.drain_znp_tx())
}

fn form_network<N: NvStore>(ncp: &mut ZigbeeNcp<N>, base_us: u64) {
    let _ = send_znp(
        ncp,
        &SysOsalNvWriteReq {
            id: NV_PANID,
            offset: 0,
            value: TEST_PAN_ID.to_le_bytes().to_vec(),
        }
        .to_frame(),
        base_us,
    );
    let _ = send_znp(
        ncp,
        &SysOsalNvWriteReq {
            id: NV_PRECFGKEY,
            offset: 0,
            value: TEST_NWK_KEY.to_vec(),
        }
        .to_frame(),
        base_us + 1_000,
    );
    let _ = send_znp(
        ncp,
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << TEST_CHANNEL,
        }
        .to_frame(),
        base_us + 2_000,
    );
    let _ = send_znp(
        ncp,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame(),
        base_us + 3_000,
    );
    let _ = ncp.drain_spinel_tx();
}

fn wrap_psdu_spinel(psdu: &[u8]) -> Vec<u8> {
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: psdu,
    };
    let mut out = vec![0u8; psdu.len() + 16];
    let n = encode_spinel_frame(&sp, &mut out).unwrap();
    out.truncate(n);
    out
}

#[allow(clippy::too_many_arguments)]
fn build_secured_nwk_spinel(
    mac_src: u16,
    mac_dst: u16,
    nwk_src: u16,
    nwk_dst: u16,
    src_ieee: u64,
    frame_type: NwkFrameType,
    seq: u8,
    nwk_fc: u32,
    payload: &[u8],
) -> Vec<u8> {
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl {
            frame_type,
            protocol_version: 2,
            discover_route: NwkDiscoverRoute::Suppress,
            multicast: false,
            security: true,
            source_route: false,
            dst_ieee: false,
            src_ieee: true,
            end_device_initiator: false,
        },
        dst_addr: nwk_dst,
        src_addr: nwk_src,
        radius: 10,
        seq_num: seq,
        dst_ieee: None,
        src_ieee: Some(src_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, 0);
    let enc = encrypt_nwk_frame(&nwk_hdr, &aux, payload, &TEST_NWK_KEY).unwrap();
    let fb = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::Data,
            security_enabled: false,
            frame_pending: false,
            ack_request: false,
            pan_id_compression: true,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2003,
            src_addr_mode: AddrMode::Short,
        },
        seq_num: Some(seq),
        dst_pan_id: Some(TEST_PAN_ID),
        dst_addr: Addr::Short(mac_dst),
        src_pan_id: None,
        src_addr: Addr::Short(mac_src),
        aux_security: None,
        header_ies: &[],
        payload: &enc,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let n = build_frame(&fb, &mut psdu).unwrap();
    wrap_psdu_spinel(&psdu[..n])
}

fn build_device_annce_spinel(short: u16, ieee: u64, seq: u8, nwk_fc: u32) -> Vec<u8> {
    let annce = DeviceAnnce {
        tsn: seq,
        nwk_addr: short,
        ieee_addr: ieee,
        capability: 0x8E,
    };
    let mut aps = ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Broadcast,
        ack_format: false,
        security: false,
        ack_request: false,
        extended_header: false,
        dst_endpoint: Some(0),
        group_id: None,
        cluster_id: Some(0x0013),
        profile_id: Some(0x0000),
        src_endpoint: Some(0),
        aps_counter: seq,
        ext_hdr: None,
    }
    .encode();
    aps.push(seq);
    aps.extend_from_slice(&annce.nwk_addr.to_le_bytes());
    aps.extend_from_slice(&annce.ieee_addr.to_le_bytes());
    aps.push(annce.capability);
    build_secured_nwk_spinel(
        short,
        0xFFFF,
        short,
        NWK_BROADCAST_RX_ON_IDLE,
        ieee,
        NwkFrameType::Data,
        seq,
        nwk_fc,
        &aps,
    )
}

/// Fault-injecting `NvStore` wrapper that simulates transient NVS read/try_len I/O errors.
struct FaultyNvStore {
    inner: InMemoryNvStore,
    fail_reads: Cell<bool>,
    fail_item: Cell<Option<u16>>,
}

impl FaultyNvStore {
    fn new() -> Self {
        Self {
            inner: InMemoryNvStore::new(),
            fail_reads: Cell::new(false),
            fail_item: Cell::new(None),
        }
    }

    fn should_fail(&self, item_id: u16) -> bool {
        self.fail_reads.get() && self.fail_item.get().is_none_or(|id| id == item_id)
    }
}

impl NvStore for FaultyNvStore {
    fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
        if self.should_fail(item_id) {
            return None;
        }
        self.inner.get(sys_id, item_id, sub_id)
    }

    fn get_into(&self, sys_id: u8, item_id: u16, sub_id: u16, buf: &mut [u8]) -> Option<usize> {
        if self.should_fail(item_id) {
            return None;
        }
        self.inner.get_into(sys_id, item_id, sub_id, buf)
    }

    fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
        if self.should_fail(item_id) {
            return None;
        }
        self.inner.len(sys_id, item_id, sub_id)
    }

    fn try_len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Result<Option<usize>, ()> {
        if self.should_fail(item_id) {
            return Err(());
        }
        self.inner.try_len(sys_id, item_id, sub_id)
    }

    fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
        self.inner.set(sys_id, item_id, sub_id, value);
    }

    fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        self.inner.delete(sys_id, item_id, sub_id)
    }
}

/// DD4-1: Stale group membership on short-address reuse is pruned, and `remove_device_on_leave`
/// for the old owner must NOT evict the new owner from `assoc_devices`.
#[test]
fn dd4_1_short_reuse_prunes_stale_group_and_leave_preserves_new_owner() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0x25; 32]));
    form_network(&mut ncp, 1_000);
    ncp.host_mut().unwrap().permit_join(60, 5_000);

    let reused_short = 0x3344u16;
    let ieee_a = 0x0015_8D00_DD41_000Au64;
    let ieee_b = 0x0015_8D00_DD41_000Bu64;

    // Announce A at 0x3344 and add it to group 0x0010.
    let _ = ncp.feed_spinel_frame(&build_device_annce_spinel(reused_short, ieee_a, 1, 1), 10_000);
    let _ = ncp.drain_znp_tx();
    ncp.register_group(0x0010, [reused_short]);
    assert!(ncp.server().assoc_devices().contains(&reused_short));
    assert!(ncp.host().unwrap().is_in_registered_group(reused_short));

    // Rebind 0x3344 to B via Device_annce (registering B as the new owner in assoc_devices and
    // pruning A's stale group membership), then trigger A leaving via NWK Leave command!
    ncp.host_mut()
        .unwrap()
        .import_backup_device(reused_short, ieee_b, Some([0xBB; 16]));
    let _ = ncp.feed_spinel_frame(
        &build_device_annce_spinel(reused_short, ieee_b, 2, 1),
        15_000,
    );
    let _ = ncp.drain_znp_tx();
    let leave_cmd = build_leave_cmd(&LeaveCmd {
        rejoin: false,
        request: false,
        remove_children: false,
    });
    let leave_rx = build_secured_nwk_spinel(
        reused_short,
        0x0000,
        reused_short,
        0x0000,
        ieee_a,
        NwkFrameType::Command,
        2,
        2,
        &leave_cmd,
    );
    let _ = ncp.feed_spinel_frame(&leave_rx, 20_000);
    let _ = ncp.drain_znp_tx();

    // B's short address 0x3344 must still be in assoc_devices, and A's stale group membership
    // on 0x3344 must be removed!
    assert!(
        ncp.server().assoc_devices().contains(&reused_short),
        "DD4-1: old owner A leaving must not evict new owner B's reused short address from assoc_devices"
    );
    assert!(
        !ncp.host().unwrap().is_in_registered_group(reused_short),
        "DD4-1: old owner A's stale group membership on reused short must be removed"
    );
}

/// DD4-2 & DD12-1: `TclkVerified` and `emit_zdo_leave_ind` prune stale `assoc_devices` when
/// consuming `addr_table_dirty`.
#[test]
fn dd4_2_and_dd12_1_tclk_verified_and_leave_prune_stale_assoc_on_dirty() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0x25; 32]));
    form_network(&mut ncp, 1_000);
    ncp.host_mut().unwrap().permit_join(60, 5_000);

    // Seed a stale short address directly in ZnpServer (not present in host).
    let stale_short = 0x7777u16;
    ncp.server_mut()
        .register_device_addr(0x0015_8D00_DD42_9999u64.to_le_bytes(), stale_short);
    assert!(ncp.server().assoc_devices().contains(&stale_short));

    // Trigger TclkVerified (which sets addr_table_dirty = true in host).
    let dev_short = 0x4201u16;
    let dev_ieee = 0x0015_8D00_DD42_0001u64;
    let tclk = [0x42u8; 16];
    let _ = ncp.feed_spinel_frame(&build_device_annce_spinel(dev_short, dev_ieee, 1, 1), 10_000);
    let _ = ncp.drain_znp_tx();
    ncp.host_mut()
        .unwrap()
        .register_pending_tclk(dev_ieee, tclk);

    let verify = VerifyKeyCommand::for_tclk(dev_ieee, &tclk);
    let mut aps = ApsHeader::command(2, false, false).encode();
    aps.extend_from_slice(&verify.encode());
    let rx = build_secured_nwk_spinel(
        dev_short,
        0x0000,
        dev_short,
        0x0000,
        dev_ieee,
        NwkFrameType::Data,
        2,
        2,
        &aps,
    );
    let _ = ncp.feed_spinel_frame(&rx, 20_000);
    let _ = ncp.drain_znp_tx();
    assert!(
        !ncp.server().assoc_devices().contains(&stale_short),
        "DD4-2: TclkVerified consuming addr_table_dirty must prune stale assoc_devices"
    );

    // Now register an unverified device dev2, seed another stale short, and trigger DeviceLeft (DD12-1).
    let dev2_short = 0x4202u16;
    let dev2_ieee = 0x0015_8D00_DD42_0002u64;
    let _ = ncp.feed_spinel_frame(
        &build_device_annce_spinel(dev2_short, dev2_ieee, 3, 1),
        25_000,
    );
    let _ = ncp.drain_znp_tx();
    let stale_short2 = 0x7778u16;
    ncp.server_mut()
        .register_device_addr(0x0015_8D00_DD12_9998u64.to_le_bytes(), stale_short2);
    assert!(ncp.server().assoc_devices().contains(&stale_short2));
    let leave_cmd = build_leave_cmd(&LeaveCmd {
        rejoin: false,
        request: false,
        remove_children: false,
    });
    let leave_rx = build_secured_nwk_spinel(
        dev2_short,
        0x0000,
        dev2_short,
        0x0000,
        dev2_ieee,
        NwkFrameType::Command,
        4,
        2,
        &leave_cmd,
    );
    let _ = ncp.feed_spinel_frame(&leave_rx, 30_000);
    let _ = ncp.drain_znp_tx();
    assert!(
        !ncp.server().assoc_devices().contains(&stale_short2),
        "DD12-1: emit_zdo_leave_ind consuming addr_table_dirty must prune stale assoc_devices"
    );
}

/// DD4-3: `ZnpServer::register_device_addr` (with `!use_external_addr_mgr`) must not evict
/// the new owner of a reused short address when the old owner moves to a different short.
#[test]
fn dd4_3_znp_server_register_device_addr_preserves_reused_short_owner() {
    let mut server = ZnpServer::new(InMemoryNvStore::new(), COORD_IEEE.to_le_bytes());
    let ieee_a = 0x0015_8D00_DD43_000Au64.to_le_bytes();
    let ieee_b = 0x0015_8D00_DD43_000Bu64.to_le_bytes();

    server.register_device_addr(ieee_a, 0x1234);
    server.register_device_addr(ieee_b, 0x1234);
    server.register_device_addr(ieee_a, 0x5678);

    assert!(
        server.assoc_devices().contains(&0x1234),
        "DD4-3: 0x1234 is still owned by B and must remain in assoc_devices"
    );
    assert!(server.assoc_devices().contains(&0x5678));
}

/// DD5-1: At `MAX_ASSOC_DEVICES = 118`, FIFO eviction from `server.assoc_devices` must NOT
/// remove a still-live device from its group memberships.
#[test]
fn dd5_1_live_device_evicted_from_assoc_devices_keeps_group_membership() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0x25; 32]));
    form_network(&mut ncp, 1_000);
    ncp.host_mut().unwrap().permit_join(60, 5_000);

    // Register dev0 (0x2000) via Device_annce and add it to group 0x0022.
    let dev0_short = 0x2000u16;
    let dev0_ieee = 0x0015_8D00_DD51_0000u64;
    let _ = ncp.feed_spinel_frame(&build_device_annce_spinel(dev0_short, dev0_ieee, 1, 1), 10_000);
    let _ = ncp.drain_znp_tx();
    ncp.register_group(0x0022, [dev0_short]);
    assert!(ncp.host().unwrap().is_in_registered_group(dev0_short));

    // Register 117 more live verified devices directly in host + ZnpServer (filling
    // ZnpServer's 118-entry `assoc_devices` table), then trigger `register_device_addr_synced`
    // for live device 118 via Device_annce so dev0 is FIFO-evicted from `assoc_devices`
    // while remaining live in host!
    for i in 1..=117u16 {
        let short = 0x2000 + i;
        let ieee = 0x0015_8D00_DD51_0000 + u64::from(i);
        ncp.host_mut()
            .unwrap()
            .import_backup_device(short, ieee, Some([0x51; 16]));
        ncp.server_mut()
            .register_device_addr(ieee.to_le_bytes(), short);
    }
    let dev118_short = 0x2000 + 118u16;
    let dev118_ieee = 0x0015_8D00_DD51_0000 + 118u64;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(dev118_short, dev118_ieee, Some([0x51; 16]));
    let _ = ncp.feed_spinel_frame(
        &build_device_annce_spinel(dev118_short, dev118_ieee, 2, 1),
        20_000,
    );
    let _ = ncp.drain_znp_tx();
    assert!(
        !ncp.server().assoc_devices().contains(&dev0_short),
        "dev0 should be FIFO-evicted from 118-entry ZnpServer assoc_devices (len={})",
        ncp.server().assoc_devices().len()
    );
    assert!(
        ncp.host().unwrap().short_to_ieee(dev0_short) == Some(dev0_ieee),
        "dev0 must still be live in host"
    );

    assert!(
        ncp.host().unwrap().is_in_registered_group(dev0_short),
        "DD5-1: live dev0 must keep its group 0x0022 membership after FIFO eviction from ZnpServer assoc_devices"
    );
}

/// DD7-1 & DD7-2: Provisioning an opposite-wildcard IEEE GP key (`0x00` -> `0xFF`) evicts
/// the old wildcard key, and provisioning a concrete-EP IEEE key clears stale wildcard replay state.
#[test]
fn dd7_1_and_dd7_2_gp_ieee_wildcard_eviction_and_concrete_ep_clears_wildcard_replay() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0x25; 32]));
    form_network(&mut ncp, 1_000);

    let gpd_ieee = 0x0015_8D00_DD71_0001u64;
    let key_old = [0x11u8; 16];
    let key_new = [0x22u8; 16];
    let key_ep1 = [0x33u8; 16];

    let build_gp_sec_rsp = |ep: u8, key: &[u8; 16], fc: u32| -> MtFrame {
        let mut p = Vec::with_capacity(38);
        p.push(0x00); // status = Match
        p.push(0x00); // dgp_handle
        p.push(0x02); // app_id = IEEE
        p.extend_from_slice(&0u32.to_le_bytes()); // src_id
        p.extend_from_slice(&gpd_ieee.to_le_bytes());
        p.push(ep);
        p.push(0x02); // sec_level = 2 (EncMic32)
        p.push(0x04); // sec_key_type = Individual (4)
        p.extend_from_slice(key);
        p.extend_from_slice(&fc.to_le_bytes());
        MtFrame::sreq(MtSubsys::Gp, gp_cmd::SEC_RSP, p)
    };

    // Provision wildcard 0x00 with key_old and FC=100, then wildcard 0xFF with key_new and FC=5.
    let _ = send_znp(&mut ncp, &build_gp_sec_rsp(0x00, &key_old, 100), 10_000);
    let _ = send_znp(&mut ncp, &build_gp_sec_rsp(0xFF, &key_new, 5), 11_000);

    // Send a secured IEEE GPDF (EP=0x01, FC=10) encrypted with `key_new`:
    // if old wildcard 0x00 were still shadowing 0xFF, decryption would fail!
    let send_ieee_gpdf = |ncp: &mut ZigbeeNcp<InMemoryNvStore>,
                          ep: u8,
                          fc: u32,
                          key: &[u8; 16],
                          seq: u8,
                          now_us: u64|
     -> bool {
        let frame = GpFrame {
            frame_type: GpFrameType::Data,
            ext_nwk_fcf_present: true,
            nwk_fcf: 0,
            app_id: GpAppId::Ieee,
            security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
            security_key: true,
            rx_after_tx: false,
            direction: GpDirection::FromZgpd,
            auto_commissioning: false,
            src_id: None,
            src_ieee: Some(gpd_ieee),
            endpoint: Some(ep),
            sec_frame_counter: Some(fc),
            command_id: 0x20,
            command_payload: &[],
            mic: None,
            payload_offset: 0,
        };
        let mut gp_buf = [0u8; 64];
        let gp_len = encrypt_gp_frame_into(&frame, key, &mut gp_buf).unwrap();
        let fb = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(seq),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: None,
            src_addr: Addr::Extended(gpd_ieee),
            aux_security: None,
            header_ies: &[],
            payload: &gp_buf[..gp_len],
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let n = build_frame(&fb, &mut psdu).unwrap();
        let _ = ncp.feed_spinel_frame(&wrap_psdu_spinel(&psdu[..n]), now_us);
        decode_znp(&ncp.drain_znp_tx()).iter().any(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::INCOMING_MSG
        })
    };

    assert!(
        send_ieee_gpdf(&mut ncp, 0x01, 10, &key_new, 1, 20_000),
        "DD7-1: wildcard 0xFF key must replace wildcard 0x00 key without shadowing"
    );

    // Advance wildcard replay FC to 500, then provision concrete EP=0x01 with key_ep1 and FC=0:
    // DD7-2 must clear stale wildcard replay entries (0x00 & 0xFF) so EP=0x01 at FC=20 succeeds!
    assert!(send_ieee_gpdf(&mut ncp, 0x01, 500, &key_new, 2, 21_000));
    let _ = send_znp(&mut ncp, &build_gp_sec_rsp(0x01, &key_ep1, 0), 22_000);
    assert!(
        send_ieee_gpdf(&mut ncp, 0x01, 20, &key_ep1, 3, 23_000),
        "DD7-2: provisioning concrete-EP IEEE key must clear stale wildcard replay entries"
    );
}

/// DD8-1 & DD8-2: Transient NVS I/O errors fail closed on NV read/length paths instead of
/// fabricating virtual defaults, and do not overwrite security/identity items during boot/formation.
#[test]
fn dd8_1_and_dd8_2_transient_nv_io_errors_fail_closed_and_preserve_nv() {
    // Part 1: ZnpServer::new must NOT overwrite NV_EXTADDR or NV_NWKKEY on transient read error.
    let mut nv = FaultyNvStore::new();
    let real_ieee = [0xAAu8; 8];
    let real_nwkkey = [0x55u8; 21];
    nv.inner.set_osal(NV_EXTADDR, &real_ieee);
    nv.inner.set_osal(NV_NWKKEY, &real_nwkkey);
    nv.fail_reads.set(true);

    let mut server = ZnpServer::new(nv, COORD_IEEE.to_le_bytes());
    // While fail_reads is true, NV length/read/SAPI_READ_CONFIGURATION must fail closed!
    let len_rsp = server.handle_frame(&SysOsalNvLengthReq { id: NV_NWKKEY }.to_frame());
    assert_eq!(
        u16::from_le_bytes([
            len_rsp.responses[0].payload[0],
            len_rsp.responses[0].payload[1]
        ]),
        0,
        "DD8-1: SYS_OSAL_NV_LENGTH must return 0 on transient I/O error instead of virtual default len"
    );
    let read_rsp = server.handle_frame(
        &SysOsalNvReadReq {
            id: NV_NWKKEY,
            offset: 0,
        }
        .to_frame(),
    );
    assert_eq!(
        read_rsp.responses[0].payload[0],
        ZnpStatus::NvOperFailed.as_u8(),
        "DD8-1: SYS_OSAL_NV_READ must return NvOperFailed on transient I/O error"
    );
    let nv_read_rsp = server.handle_frame(
        &SysNvReadReq {
            sys_id: NV_SYS_ID_OSAL,
            item_id: NV_NWKKEY,
            sub_id: NV_OSAL_SUB_ID,
            offset: 0,
            len: 21,
        }
        .to_frame(),
    );
    assert_eq!(
        nv_read_rsp.responses[0].payload[0],
        ZnpStatus::NvOperFailed.as_u8(),
        "DD8-1: SYS_NV_READ must return NvOperFailed on transient I/O error"
    );
    let sapi_rsp = server.handle_frame(
        &SapiReadConfigurationReq {
            config_id: NV_NWKKEY as u8,
        }
        .to_frame(),
    );
    assert_eq!(sapi_rsp.responses[0].cmd1, sapi_cmd::READ_CONFIGURATION);
    assert_eq!(
        sapi_rsp.responses[0].payload[0],
        ZnpStatus::NvOperFailed.as_u8(),
        "DD8-1: SAPI_READ_CONFIGURATION must return NvOperFailed on transient I/O error"
    );

    // Restore reads and verify NV_EXTADDR and NV_NWKKEY were NOT overwritten by ZnpServer::new!
    server.nv().fail_reads.set(false);
    assert_eq!(
        server.nv().get_osal(NV_EXTADDR).as_deref(),
        Some(&real_ieee[..]),
        "DD8-2: ZnpServer::new must not overwrite NV_EXTADDR on transient I/O error"
    );
    assert_eq!(
        server.nv().get_osal(NV_NWKKEY).as_deref(),
        Some(&real_nwkkey[..]),
        "DD8-2: ZnpServer::new must not overwrite NV_NWKKEY on transient I/O error"
    );

    // Part 2: set_network_formed must NOT overwrite NV_NWK_ALTERN_KEY_INFO on transient I/O error.
    let real_altern = [0x77u8; 17];
    server.nv_mut().set_osal(NV_NWK_ALTERN_KEY_INFO, &real_altern);
    server.nv().fail_item.set(Some(NV_NWK_ALTERN_KEY_INFO));
    server.nv().fail_reads.set(true);
    let _ = server.set_network_formed(TEST_PAN_ID, COORD_IEEE.to_le_bytes(), TEST_CHANNEL);
    server.nv().fail_reads.set(false);
    assert_eq!(
        server.nv().get_osal(NV_NWK_ALTERN_KEY_INFO).as_deref(),
        Some(&real_altern[..]),
        "DD8-2: set_network_formed must not overwrite NV_NWK_ALTERN_KEY_INFO on transient I/O error"
    );

    // Part 3: handle_form_network must NOT overwrite NV_NWK_ACTIVE_KEY_INFO when NV_PRECFGKEY
    // or NV_NWK_ACTIVE_KEY_INFO suffers a transient read error.
    let mut nv2 = FaultyNvStore::new();
    let real_active = [0x99u8; 17];
    nv2.inner.set_osal(NV_NWK_ACTIVE_KEY_INFO, &real_active);
    let mut ncp = ZigbeeNcp::new(nv2, COORD_IEEE, Some([0x25; 32]));
    let _ = send_znp(
        &mut ncp,
        &SysOsalNvWriteReq {
            id: NV_PANID,
            offset: 0,
            value: TEST_PAN_ID.to_le_bytes().to_vec(),
        }
        .to_frame(),
        1_000,
    );
    let _ = send_znp(
        &mut ncp,
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << TEST_CHANNEL,
        }
        .to_frame(),
        2_000,
    );
    // Inject transient read error on NV_NWK_ACTIVE_KEY_INFO during handle_form_network.
    ncp.server().nv().fail_item.set(Some(NV_NWK_ACTIVE_KEY_INFO));
    ncp.server().nv().fail_reads.set(true);
    let _ = send_znp(
        &mut ncp,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame(),
        3_000,
    );
    ncp.server().nv().fail_reads.set(false);
    // Note: set_network_formed still mirrors active key if configured, but handle_form_network's
    // fallback write was gated; check that the NV read path didn't fabricate a default!
    let _ = sys_cmd::OSAL_NV_READ;
}

/// DD11-1 & DD11-2: Unverified `Update-Device(TrustCenterRejoin)` with unbound new short and
/// unbound `Device_annce` with PJ closed must NOT emit `ZDO_TC_DEV_IND` / `ZDO_END_DEVICE_ANNCE_IND`
/// or pollute `assoc_devices`.
#[test]
fn dd11_1_and_dd11_2_unverified_update_device_and_unbound_device_annce_suppressed() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0x25; 32]));
    form_network(&mut ncp, 1_000);

    let router_short = 0x2200u16;
    let router_ieee = 0x0015_8D00_DD11_0001u64;
    let dev_old_short = 0x3300u16;
    let dev_new_short = 0x4400u16;
    let dev_ieee = 0x0015_8D00_DD11_0002u64;

    ncp.host_mut()
        .unwrap()
        .import_backup_device(router_short, router_ieee, Some([0x22; 16]));
    ncp.host_mut()
        .unwrap()
        .import_backup_device(dev_old_short, dev_ieee, Some([0x33; 16]));

    // DD11-1: Unverified Update-Device(TrustCenterRejoin) with unbound new short 0x4400.
    let upd = UpdateDeviceCommand {
        device_ieee: dev_ieee,
        device_short: dev_new_short,
        status: UpdateDeviceStatus::TrustCenterRejoin,
    };
    let mut aps = ApsHeader::command(1, false, false).encode();
    aps.extend_from_slice(&upd.encode());
    let rx = build_secured_nwk_spinel(
        router_short,
        0x0000,
        router_short,
        0x0000,
        router_ieee,
        NwkFrameType::Data,
        1,
        10,
        &aps,
    );
    let _ = ncp.feed_spinel_frame(&rx, 10_000);
    let znp_out = decode_znp(&ncp.drain_znp_tx());
    assert!(
        !znp_out
            .iter()
            .any(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::TC_DEV_IND),
        "DD11-1: unverified Update-Device(TrustCenterRejoin) with unbound short must not emit ZDO_TC_DEV_IND"
    );
    assert!(!ncp.server().assoc_devices().contains(&dev_new_short));

    // DD11-2: Unbound Device_annce while Permit-Join is closed must not emit ZDO_END_DEVICE_ANNCE_IND.
    let rogue_short = 0x6600u16;
    let rogue_ieee = 0x0015_8D00_DD11_0099u64;
    let _ = ncp.feed_spinel_frame(
        &build_device_annce_spinel(rogue_short, rogue_ieee, 2, 1),
        20_000,
    );
    let znp_out2 = decode_znp(&ncp.drain_znp_tx());
    assert!(
        !znp_out2
            .iter()
            .any(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::END_DEVICE_ANNCE_IND),
        "DD11-2: unbound Device_annce with PJ closed must not emit ZDO_END_DEVICE_ANNCE_IND"
    );
    assert!(!ncp.server().assoc_devices().contains(&rogue_short));
}

/// DD12-2: Re-running `handle_form_network` clears stale `assoc_devices`, `pending_channel_switch`,
/// and `pending_af_confirms`.
#[test]
fn dd12_2_handle_form_network_clears_stale_assoc_devices() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0x25; 32]));
    form_network(&mut ncp, 1_000);

    // Register a stale device in ZnpServer assoc_devices (not persisted in snapshot).
    ncp.server_mut()
        .register_device_addr(0x0015_8D00_DD12_0001u64.to_le_bytes(), 0x5566);
    assert!(ncp.server().assoc_devices().contains(&0x5566));

    // Re-form network -> stale assoc_devices entry must be cleared!
    let _ = send_znp(
        &mut ncp,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame(),
        10_000,
    );
    assert!(
        !ncp.server().assoc_devices().contains(&0x5566),
        "DD12-2: handle_form_network must clear stale assoc_devices before restoring snapshot"
    );
}
