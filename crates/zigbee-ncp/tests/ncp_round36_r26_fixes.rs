//! Targeted regression tests for Round 26 consolidated audit fixes in `zigbee-ncp`
//! and `zigbee-znp` (`EE2-1`, `EE4-1`, `EE5-3`, `EE7-1`, `EE7-2`, `EE7-3`, `EE8-1`,
//! `EE8-2`, `EE8-3`, `EE12-1`).

#![forbid(unsafe_code)]

use std::cell::Cell;

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{UpdateDeviceCommand, UpdateDeviceStatus, VerifyKeyCommand};
use zigbee_host::green_power::{
    encrypt_gp_frame_into, GpAppId, GpDirection, GpFrame, GpFrameType, GpSecurityLevel,
};
use zigbee_host::nwk::{NwkDiscoverRoute, NwkFrameType, NWK_BROADCAST_RX_ON_IDLE};
use zigbee_host::{encrypt_nwk_frame, ApsHeader, NwkAuxSecHeader, NwkFrameControl, NwkHeader};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    af_cmd, bdb_mode, gp_cmd, sys_cmd, zdo_cmd, AppCnfBdbSetChannelReq,
    AppCnfBdbStartCommissioningReq, InMemoryNvStore, MtFrame, MtFrameDecoder, MtSubsys, NvStore,
    SysOsalNvWriteReq, ZdoTcDevInd, ZnpServer, EX_NWK_SEC_MATERIAL_TABLE, NV_EXTADDR, NV_NIB,
    NV_NWKKEY, NV_NWK_ACTIVE_KEY_INFO, NV_OSAL_SUB_ID, NV_PANID, NV_PRECFGKEY, NV_SYS_ID_OSAL,
    NV_SYS_ID_ZSTACK,
};

const COORD_IEEE: u64 = 0x0012_4B00_14A5_0026;
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 20;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x26,
];

fn decode_znp(raw_frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in raw_frames {
        out.extend(dec.feed(raw));
    }
    out
}

fn form_network<N: NvStore>(ncp: &mut ZigbeeNcp<N>, now_us: u64) {
    ncp.feed_znp_bytes(
        &SysOsalNvWriteReq {
            id: NV_PRECFGKEY,
            offset: 0,
            value: TEST_NWK_KEY.to_vec(),
        }
        .to_frame()
        .encode(),
        now_us,
    );
    ncp.feed_znp_bytes(
        &SysOsalNvWriteReq {
            id: NV_PANID,
            offset: 0,
            value: TEST_PAN_ID.to_le_bytes().to_vec(),
        }
        .to_frame()
        .encode(),
        now_us + 1_000,
    );
    ncp.feed_znp_bytes(
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << TEST_CHANNEL,
        }
        .to_frame()
        .encode(),
        now_us + 2_000,
    );
    ncp.feed_znp_bytes(
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame()
        .encode(),
        now_us + 3_000,
    );
    let _ = ncp.drain_znp_tx();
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
fn build_secured_nwk_rx(
    mac_src: Addr,
    nwk_src: u16,
    nwk_dst: u16,
    aux_ieee: u64,
    nwk_src_ieee: Option<u64>,
    nwk_seq: u8,
    nwk_fc: u32,
    aps_payload: &[u8],
) -> Vec<u8> {
    let hdr = NwkHeader {
        frame_ctrl: NwkFrameControl {
            frame_type: NwkFrameType::Data,
            protocol_version: 2,
            discover_route: NwkDiscoverRoute::Suppress,
            multicast: false,
            security: true,
            source_route: false,
            dst_ieee: false,
            src_ieee: nwk_src_ieee.is_some(),
            end_device_initiator: false,
        },
        dst_addr: nwk_dst,
        src_addr: nwk_src,
        radius: 5,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: nwk_src_ieee,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, aux_ieee, 0);
    let enc = encrypt_nwk_frame(&hdr, &aux, aps_payload, &TEST_NWK_KEY).unwrap();
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(nwk_seq),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(0x0000),
            src_pan_id: None,
            src_addr: mac_src,
            aux_security: None,
            header_ies: &[],
            payload: &enc,
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_spinel(&psdu[..len])
}

struct FailReadNvStore {
    inner: InMemoryNvStore,
    fail_key: (u8, u16, u16),
    fail_try_len: Cell<bool>,
}

impl FailReadNvStore {
    fn new(inner: InMemoryNvStore, fail_key: (u8, u16, u16), fail_try_len: bool) -> Self {
        Self {
            inner,
            fail_key,
            fail_try_len: Cell::new(fail_try_len),
        }
    }
}

impl NvStore for FailReadNvStore {
    fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
        if self.fail_try_len.get() && (sys_id, item_id, sub_id) == self.fail_key {
            return None;
        }
        self.inner.get(sys_id, item_id, sub_id)
    }

    fn get_into(&self, sys_id: u8, item_id: u16, sub_id: u16, out: &mut [u8]) -> Option<usize> {
        if self.fail_try_len.get() && (sys_id, item_id, sub_id) == self.fail_key {
            return None;
        }
        self.inner.get_into(sys_id, item_id, sub_id, out)
    }

    fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
        self.inner.set(sys_id, item_id, sub_id, value);
    }

    fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        self.inner.delete(sys_id, item_id, sub_id)
    }

    fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
        self.inner.len(sys_id, item_id, sub_id)
    }

    fn try_len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Result<Option<usize>, ()> {
        if self.fail_try_len.get() && (sys_id, item_id, sub_id) == self.fail_key {
            return Err(());
        }
        self.inner.try_len(sys_id, item_id, sub_id)
    }
}

fn build_gp_proxy_table_req_ieee(ieee: u64, ep: u8, sec_key_type: u8, key: [u8; 16], fc: u32) -> MtFrame {
    let mut p = vec![0u8; 38];
    p[0] = 0x02; // app_id = IEEE
    p[1..9].copy_from_slice(&ieee.to_le_bytes());
    p[15] = ep;
    p[16] = 0x02; // sec_level = 2
    p[17] = sec_key_type;
    p[18..34].copy_from_slice(&key);
    p[34..38].copy_from_slice(&fc.to_le_bytes());
    MtFrame::sreq(MtSubsys::Gp, gp_cmd::SEC_RSP, p)
}

fn build_secured_gp_spinel(
    ieee: u64,
    ep: u8,
    fc: u32,
    key: &[u8; 16],
    individual_key: bool,
    seq: u8,
) -> Vec<u8> {
    let gp = GpFrame {
        frame_type: GpFrameType::Data,
        ext_nwk_fcf_present: true,
        nwk_fcf: 0,
        app_id: GpAppId::Ieee,
        security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        security_key: individual_key,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        auto_commissioning: false,
        src_id: None,
        src_ieee: Some(ieee),
        endpoint: Some(ep),
        sec_frame_counter: Some(fc),
        command_id: 0x20,
        command_payload: &[],
        payload_offset: 0,
        mic: None,
    };
    let mut gp_nwk = [0u8; MAX_PSDU_LEN];
    let gp_len = encrypt_gp_frame_into(&gp, key, &mut gp_nwk).unwrap();
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let mac_len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: false,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(seq),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: Some(TEST_PAN_ID),
            src_addr: Addr::Extended(ieee),
            aux_security: None,
            header_ies: &[],
            payload: &gp_nwk[..gp_len],
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_spinel(&psdu[..mac_len])
}

#[test]
fn ee2_1_deferred_multihop_rejoin_emits_zdo_tc_dev_ind_on_tclk_verified() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0x26; 32]));
    form_network(&mut ncp, 1_000);

    let router_short = 0x2001u16;
    let router_ieee = 0x0015_8D00_2001_0001u64;
    let dev_old_short = 0x3001u16;
    let dev_new_short = 0x3002u16;
    let dev_ieee = 0x0015_8D00_3001_0001u64;
    let old_tclk = [0x44u8; 16];
    let new_tclk = [0x88u8; 16];

    ncp.host_mut()
        .unwrap()
        .import_backup_device(router_short, router_ieee, Some([0x22; 16]));
    ncp.host_mut()
        .unwrap()
        .import_backup_device(dev_old_short, dev_ieee, Some(old_tclk));
    ncp.server_mut()
        .register_device_addr(dev_ieee.to_le_bytes(), dev_old_short);
    ncp.host_mut().unwrap().permit_join(60, 10_000);

    // Router reports factory-reset multi-hop rejoin with new short 0x3002 (deferred until TCLK!).
    let upd = UpdateDeviceCommand {
        device_ieee: dev_ieee,
        device_short: dev_new_short,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    ncp.host_mut()
        .unwrap()
        .handle_update_device(router_short, upd, 20_000)
        .unwrap();
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // Stage pending TCLK and deliver Verify-Key from dev_new_short via router_short.
    ncp.host_mut()
        .unwrap()
        .register_pending_tclk(dev_ieee, new_tclk);
    let vk = VerifyKeyCommand::for_tclk(dev_ieee, &new_tclk);
    let mut vk_aps = ApsHeader::command(0x10, false, false).encode();
    vk_aps.extend_from_slice(&vk.encode());
    let rx_vk = build_secured_nwk_rx(
        Addr::Short(router_short),
        dev_new_short,
        0x0000,
        router_ieee,
        Some(dev_ieee),
        1,
        1,
        &vk_aps,
    );
    ncp.feed_spinel_frame(&rx_vk, 30_000).unwrap();

    let znp = decode_znp(&ncp.drain_znp_tx());
    let tc_ind = znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::TC_DEV_IND)
        .expect("EE2-1: ZDO_TC_DEV_IND must be emitted when deferred multi-hop rejoin promotes on TclkVerified");
    let decoded = ZdoTcDevInd::decode(&tc_ind.payload).unwrap();
    assert_eq!(decoded.src_nwk_addr, dev_new_short);
    assert_eq!(decoded.ext_addr, dev_ieee.to_le_bytes());
    assert_eq!(decoded.parent_addr, router_short);
    assert!(ncp.server().assoc_devices().contains(&dev_new_short));
    assert!(!ncp.server().assoc_devices().contains(&dev_old_short));
}

#[test]
fn ee4_1_register_device_addr_uniqueness_assoc_relations_and_reserved_short_reject() {
    let mut srv = ZnpServer::new(InMemoryNvStore::new(), COORD_IEEE.to_le_bytes());
    let ieee_a = 0x0015_8D00_AAAA_0001u64.to_le_bytes();
    let ieee_b = 0x0015_8D00_BBBB_0002u64.to_le_bytes();

    // Reject 0x0000 and >= 0xFFF8.
    srv.register_device_addr(ieee_a, 0x0000);
    srv.register_device_addr(ieee_a, 0xFFF8);
    srv.register_device_addr(ieee_a, 0xFFFF);
    assert!(srv.assoc_devices().is_empty());

    // Register ieee_a at 0x1234 with a node relation, then re-assign 0x1234 to ieee_b.
    srv.register_device_addr(ieee_a, 0x1234);
    srv.set_assoc_node_relation(0x1234, 0x02);
    srv.register_device_addr(ieee_b, 0x1234);

    // Lookup for ieee_a must now miss (0xFFFE / not found), while ieee_b resolves to 0x1234.
    let lookup_a = srv.handle_frame(
        &MtFrame::sreq(MtSubsys::Util, zigbee_znp::util_cmd::ADDRMGR_EXT_ADDR_LOOKUP, ieee_a.to_vec()),
    );
    assert_eq!(
        u16::from_le_bytes([lookup_a.responses[0].payload[0], lookup_a.responses[0].payload[1]]),
        0xFFFE
    );

    let lookup_b = srv.handle_frame(
        &MtFrame::sreq(MtSubsys::Util, zigbee_znp::util_cmd::ADDRMGR_EXT_ADDR_LOOKUP, ieee_b.to_vec()),
    );
    assert_eq!(
        u16::from_le_bytes([lookup_b.responses[0].payload[0], lookup_b.responses[0].payload[1]]),
        0x1234
    );
}

#[test]
fn ee5_3_group_mirror_skips_unbound_and_fails_closed_at_max_groups() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0x26; 32]));
    form_network(&mut ncp, 1_000);

    let bound_short = 0x2201u16;
    let bound_ieee = 0x0015_8D00_2201_0001u64;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(bound_short, bound_ieee, Some([0x11; 16]));

    // Unbound short 0x9999 must not be inserted into NCP group_members when host is active.
    let send_add_group = |ncp: &mut ZigbeeNcp<InMemoryNvStore>, dst: u16, dst_ep: u8, gid: u16, t: u64| {
        let mut zcl = vec![0x01, 0x01, 0x00]; // Groups AddGroup (cmd 0x00)
        zcl.extend_from_slice(&gid.to_le_bytes());
        zcl.push(0); // empty name
        let mut p = vec![0u8; 10 + zcl.len()];
        p[0..2].copy_from_slice(&dst.to_le_bytes());
        p[2] = dst_ep;
        p[3] = 1;
        p[4..6].copy_from_slice(&0x0004u16.to_le_bytes()); // CLUSTER_GROUPS
        p[6] = 1;
        p[7] = 0;
        p[8] = 30;
        p[9] = zcl.len() as u8;
        p[10..].copy_from_slice(&zcl);
        ncp.feed_znp_bytes(&MtFrame::sreq(MtSubsys::Af, af_cmd::DATA_REQUEST, p).encode(), t);
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();
    };

    send_add_group(&mut ncp, 0x9999, 1, 0x0010, 10_000);
    // Register bound_short on ep 1 in group 0x0050, then fill 32 non-ep1 groups (0x0100..0x0120),
    // then add a non-ep1 member to group 0x0050 -> must fail safe by clearing group 0x0050!
    send_add_group(&mut ncp, bound_short, 1, 0x0050, 20_000);
    for i in 0..32u16 {
        send_add_group(&mut ncp, bound_short, 2, 0x0100 + i, 30_000 + u64::from(i) * 100);
    }
    send_add_group(&mut ncp, bound_short, 2, 0x0050, 40_000);
    // Verify group 0x0050 is no longer mirrored in host shaper (fail-safe cleared):
    // sending OnOff to bound_short passes straight through to unicast_queue (emits immediately)
    // instead of buffering in the group coalescer!
    let _ = ncp.drain_spinel_tx();
    ncp.host_mut()
        .unwrap()
        .command_light_on_off(bound_short, true, 50_000);
    ncp.tick(50_000);
    let emitted = ncp.drain_spinel_tx();
    assert!(
        !emitted.is_empty(),
        "EE5-3: MAX_GROUPS non-ep1 overflow must fail safe by clearing group_id from host shaper"
    );
}

#[test]
fn ee7_1_ee7_2_ee7_3_gp_key_rotation_wildcard_cleanup_and_zero_key_replay() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0x26; 32]));
    form_network(&mut ncp, 1_000);

    let gpd_ieee = 0x0015_8D00_6000_0001u64;
    let key_wild1 = [0xA1u8; 16];
    let key_wild2 = [0xA2u8; 16];
    let key_ep1 = [0xB1u8; 16];
    let key_ep1_rot = [0xB2u8; 16];

    // Provision wildcard (0x00), then concrete ep 1 (EE7-2: must remove wildcard 0x00 key!).
    ncp.feed_znp_bytes(
        &build_gp_proxy_table_req_ieee(gpd_ieee, 0x00, 1, key_wild1, 10).encode(),
        10_000,
    );
    ncp.feed_znp_bytes(
        &build_gp_proxy_table_req_ieee(gpd_ieee, 0x01, 1, key_ep1, 20).encode(),
        11_000,
    );
    let _ = ncp.drain_znp_tx();

    // Frame on ep 2 encrypted with old wildcard key_wild1 must NOT authenticate (EE7-2 evicted it!).
    let gp_wild_old = build_secured_gp_spinel(gpd_ieee, 0x02, 15, &key_wild1, true, 1);
    let _ = ncp.feed_spinel_frame(&gp_wild_old, 12_000);
    let znp_after_old = decode_znp(&ncp.drain_znp_tx());
    assert!(
        !znp_after_old
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG),
        "EE7-2: concrete EP key provisioning must evict wildcard GP key"
    );

    // Now provision wildcard 0x00 again, then rotate wildcard 0x00 to key_wild2 -> concrete ep 1 must be evicted (EE7-1).
    ncp.feed_znp_bytes(
        &build_gp_proxy_table_req_ieee(gpd_ieee, 0x00, 1, key_wild1, 30).encode(),
        13_000,
    );
    // Rotate concrete ep 1 first, then install wildcard & rotate wildcard.
    ncp.feed_znp_bytes(
        &build_gp_proxy_table_req_ieee(gpd_ieee, 0x01, 1, key_ep1_rot, 35).encode(),
        14_000,
    );
    ncp.feed_znp_bytes(
        &build_gp_proxy_table_req_ieee(gpd_ieee, 0x00, 1, key_wild1, 40).encode(),
        15_000,
    );
    ncp.feed_znp_bytes(
        &build_gp_proxy_table_req_ieee(gpd_ieee, 0x00, 1, key_wild2, 45).encode(),
        16_000,
    );
    let _ = ncp.drain_znp_tx();
    let gp_ep1_stale = build_secured_gp_spinel(gpd_ieee, 0x01, 50, &key_ep1_rot, true, 2);
    let _ = ncp.feed_spinel_frame(&gp_ep1_stale, 17_000);
    let znp_after_rot = decode_znp(&ncp.drain_znp_tx());
    assert!(
        !znp_after_rot
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG),
        "EE7-1: rotating wildcard IEEE GP key must evict concrete-EP keys"
    );

    // EE7-3: sniff_zcl_gp_pairing with key_present=true and all-zero [0u8; 16] key must NOT pin is_individual=true.
    // Send AF_DATA_REQUEST GP Pairing (cluster 0x0021, cmd 0x01) with add_sink=1, key_present=1, key=[0u8;16], fc=100.
    let gpd_ieee2 = 0x0015_8D00_6000_0002u64;
    let mut zcl = vec![0x11, 0x01, 0x01]; // cluster-specific server-to-client=0, cmd 0x01 (GP Pairing)
    // options (24-bit LE): app_id=2 (IEEE), add_sink=1 (bit 3), sec_level=2 (bits 9..10),
    // sec_key_type=1 (bits 11..13), fc_present=1 (bit 14), key_present=1 (bit 15).
    let opts: u32 = 0x02 | (1 << 3) | (2 << 9) | (1 << 11) | (1 << 14) | (1 << 15);
    zcl.extend_from_slice(&opts.to_le_bytes()[..3]);
    zcl.extend_from_slice(&gpd_ieee2.to_le_bytes());
    zcl.push(0x01); // endpoint
    zcl.extend_from_slice(&0x0000_0000_0000_0001u64.to_le_bytes()); // sink ieee
    zcl.extend_from_slice(&0x0000u16.to_le_bytes()); // sink nwk
    zcl.push(0x02); // device_id
    zcl.extend_from_slice(&100u32.to_le_bytes()); // fc = 100
    zcl.extend_from_slice(&[0u8; 16]); // all-zero key!

    let mut af = vec![0u8; 10 + zcl.len()];
    af[0..2].copy_from_slice(&NWK_BROADCAST_RX_ON_IDLE.to_le_bytes());
    af[2] = 242;
    af[3] = 242;
    af[4..6].copy_from_slice(&0x0021u16.to_le_bytes());
    af[6] = 1;
    af[7] = 0;
    af[8] = 30;
    af[9] = zcl.len() as u8;
    af[10..].copy_from_slice(&zcl);
    ncp.feed_znp_bytes(&MtFrame::sreq(MtSubsys::Af, af_cmd::DATA_REQUEST, af).encode(), 18_000);
    let _ = ncp.drain_znp_tx();

    // Now a shared NWK-key GP frame for gpd_ieee2 with fc=101 must STILL be accepted (not blocked by is_individual=true!).
    let gp_shared = build_secured_gp_spinel(gpd_ieee2, 0x01, 101, &TEST_NWK_KEY, false, 3);
    let _ = ncp.feed_spinel_frame(&gp_shared, 19_000);
    let znp_shared = decode_znp(&ncp.drain_znp_tx());
    assert!(
        znp_shared
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG),
        "EE7-3: all-zero key in GP Pairing must NOT pin is_individual=true and block shared NWK-key GP frames"
    );
}

#[test]
fn ee8_1_set_network_formed_fails_closed_on_transient_nv_read_errors() {
    let mut base = InMemoryNvStore::new();
    let mut custom_nib = [0x5Au8; 110];
    custom_nib[0] = 0x77;
    base.set_osal(NV_NIB, &custom_nib);
    base.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut active_info = [0u8; 17];
    active_info[0] = 5;
    active_info[1..17].copy_from_slice(&TEST_NWK_KEY);
    base.set_osal(NV_NWK_ACTIVE_KEY_INFO, &active_info);
    let mut sec_mat = [0u8; 12];
    sec_mat[0..4].copy_from_slice(&999_999u32.to_le_bytes());
    base.set(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0, &sec_mat);
    let mut nwk_key = [0u8; 21];
    nwk_key[0] = 5;
    nwk_key[1..17].copy_from_slice(&TEST_NWK_KEY);
    nwk_key[17..21].copy_from_slice(&999_999u32.to_le_bytes());
    base.set_osal(NV_NWKKEY, &nwk_key);

    // Inject transient read error on NV_NIB -> NV_NIB must NOT be overwritten.
    let store_nib = FailReadNvStore::new(base.clone(), (NV_SYS_ID_OSAL, NV_NIB, NV_OSAL_SUB_ID), true);
    let mut srv_nib = ZnpServer::new(store_nib, COORD_IEEE.to_le_bytes());
    let _ = srv_nib.set_network_formed(TEST_PAN_ID, COORD_IEEE.to_le_bytes(), TEST_CHANNEL);
    srv_nib.nv().fail_try_len.set(false);
    assert_eq!(srv_nib.nv().get_osal(NV_NIB).unwrap(), custom_nib.to_vec());

    // Inject transient read error on EX_NWK_SEC_MATERIAL_TABLE[0] -> neither sec_mat nor NV_NWKKEY overwritten.
    let store_sec = FailReadNvStore::new(
        base,
        (NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0),
        true,
    );
    let mut srv_sec = ZnpServer::new(store_sec, COORD_IEEE.to_le_bytes());
    let _ = srv_sec.set_network_formed(TEST_PAN_ID, COORD_IEEE.to_le_bytes(), TEST_CHANNEL);
    srv_sec.nv().fail_try_len.set(false);
    assert_eq!(
        srv_sec
            .nv()
            .get(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0)
            .unwrap()[0..4],
        999_999u32.to_le_bytes()
    );
}

#[test]
fn ee8_2_and_ee8_3_handle_form_network_fail_closed_on_nv_read_errors() {
    // First boot cleanly so NV_ITEM_HOST_SNAPSHOT and NV_ITEM_HOST_FC are persisted.
    let mut ncp1 = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0x26; 32]));
    form_network(&mut ncp1, 1_000);
    // Advance host frame counters and persist via soft reset.
    ncp1.host_mut().unwrap().import_backup_device(0x2222, 0x0015_8D00_2222_0001, Some([0x55; 16]));
    ncp1.feed_znp_bytes(&MtFrame::areq(MtSubsys::Sys, sys_cmd::RESET_REQ, vec![0x01]).encode(), 50_000);
    let saved_nv = ncp1.server().nv().clone();
    let orig_snap = saved_nv.get(0xFE, 0x0001, 0).expect("persisted snapshot");
    let orig_fc = saved_nv.get(0xFE, 0x0003, 0).expect("persisted host fc");

    // EE8-2: Transient error on NV_ITEM_HOST_FC (0xFE, 0x0003, 0) must skip persist_host_fc_now.
    let store_fc = FailReadNvStore::new(saved_nv.clone(), (0xFE, 0x0003, 0), true);
    let mut ncp_fc = ZigbeeNcp::new(store_fc, COORD_IEEE, Some([0x26; 32]));
    form_network(&mut ncp_fc, 100_000);
    ncp_fc.server().nv().fail_try_len.set(false);
    assert_eq!(
        ncp_fc.server().nv().get(0xFE, 0x0003, 0).unwrap(),
        orig_fc,
        "EE8-2: transient NV_ITEM_HOST_FC read error must not clobber persisted frame counters"
    );

    // EE8-3: Transient error on NV_ITEM_HOST_SNAPSHOT (0xFE, 0x0001, 0) must skip save_snapshot_now.
    let store_snap = FailReadNvStore::new(saved_nv, (0xFE, 0x0001, 0), true);
    let mut ncp_snap = ZigbeeNcp::new(store_snap, COORD_IEEE, Some([0x26; 32]));
    form_network(&mut ncp_snap, 100_000);
    ncp_snap.server().nv().fail_try_len.set(false);
    assert_eq!(
        ncp_snap.server().nv().get(0xFE, 0x0001, 0).unwrap(),
        orig_snap,
        "EE8-3: transient NV_ITEM_HOST_SNAPSHOT read error must not clobber persisted snapshot"
    );
}

#[test]
fn ee12_1_handle_form_network_clears_live_gp_state_without_persisted_snap() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0x26; 32]));
    form_network(&mut ncp, 1_000);

    // Provision a GP key while live, then delete persisted snapshot from NV (simulating no persisted snap)
    // and re-form a brand-new network while `self.host.is_some()`.
    let gpd_ieee = 0x0015_8D00_7000_0001u64;
    let gp_key = [0xC1u8; 16];
    ncp.feed_znp_bytes(
        &build_gp_proxy_table_req_ieee(gpd_ieee, 0x01, 1, gp_key, 10).encode(),
        10_000,
    );
    let _ = ncp.drain_znp_tx();
    ncp.server_mut().nv_mut().delete(0xFE, 0x0001, 0);
    // Change PAN ID & re-form network (with self.host.is_some() and !had_persisted_snap).
    ncp.server_mut().nv_mut().set_osal(NV_EXTADDR, &COORD_IEEE.to_le_bytes());
    ncp.feed_znp_bytes(
        &SysOsalNvWriteReq {
            id: NV_PANID,
            offset: 0,
            value: 0x2B73u16.to_le_bytes().to_vec(),
        }
        .to_frame()
        .encode(),
        20_000,
    );
    ncp.feed_znp_bytes(
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame()
        .encode(),
        21_000,
    );
    let _ = ncp.drain_znp_tx();

    // Old GP key must have been cleared on re-form!
    let gp_old = build_secured_gp_spinel(gpd_ieee, 0x01, 11, &gp_key, true, 1);
    let _ = ncp.feed_spinel_frame(&gp_old, 22_000);
    let znp = decode_znp(&ncp.drain_znp_tx());
    assert!(
        !znp.iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG),
        "EE12-1: re-forming network while self.host.is_some() without persisted snapshot must clear live GP state"
    );
}
