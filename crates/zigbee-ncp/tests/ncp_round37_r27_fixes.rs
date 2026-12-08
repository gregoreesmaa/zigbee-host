//! Targeted regression tests for Round 27 consolidated audit fixes in `zigbee-ncp`
//! (`FF4-1`, `FF4-2`, `FF2-2`, `FF5-2`, `FF7-1`, `FF7-2`, `FF8-1`, `FF8-2`, `FF8-3`).

#![forbid(unsafe_code)]

use std::cell::Cell;

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{ApsDeliveryMode, DeviceAnnce, ZDO_DEVICE_ANNCE};
use zigbee_host::green_power::{
    encrypt_gp_frame_into, GpAppId, GpDirection, GpFrame, GpFrameType, GpSecurityLevel,
};
use zigbee_host::nwk::{NwkDiscoverRoute, NwkFrameType};
use zigbee_host::{
    encrypt_nwk_frame, ApsHeader, NwkAuxSecHeader, NwkFrameControl, NwkHeader,
    SNAPSHOT_FC_SAFETY_JUMP,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    af_cmd, bdb_mode, gp_cmd, sys_cmd, util_cmd, AppCnfBdbSetChannelReq,
    AppCnfBdbStartCommissioningReq, InMemoryNvStore, MtFrame, MtFrameDecoder, MtSubsys, NvStore,
    SysOsalNvWriteReq, EX_NWK_SEC_MATERIAL_TABLE, NV_NWKKEY, NV_OSAL_SUB_ID, NV_PANID,
    NV_PRECFGKEY, NV_SYS_ID_OSAL, NV_SYS_ID_ZSTACK,
};

const COORD_IEEE: u64 = 0x0012_4B00_14A5_0027;
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 20;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x27,
];
const NV_SYS_ID_INTERNAL: u8 = 0xFE;
const NV_ITEM_HOST_SNAPSHOT: u16 = 0x0001;
const NV_ITEM_HOST_FC: u16 = 0x0003;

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

fn build_af_data_req(
    dst_addr: u16,
    dst_ep: u8,
    src_ep: u8,
    cluster_id: u16,
    trans_id: u8,
    options: u8,
    data: &[u8],
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(10 + data.len());
    payload.extend_from_slice(&dst_addr.to_le_bytes());
    payload.push(dst_ep);
    payload.push(src_ep);
    payload.extend_from_slice(&cluster_id.to_le_bytes());
    payload.push(trans_id);
    payload.push(options);
    payload.push(30); // radius
    payload.push(data.len() as u8);
    payload.extend_from_slice(data);
    MtFrame::sreq(MtSubsys::Af, af_cmd::DATA_REQUEST, payload).encode()
}

fn build_gp_spinel_rx(
    src_addr: Addr,
    gp_mpdu: &[u8],
    seq_num: u8,
) -> Vec<u8> {
    let src_addr_mode = match src_addr {
        Addr::Short(_) => AddrMode::Short,
        Addr::Extended(_) => AddrMode::Extended,
        Addr::None => AddrMode::None,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(
        &FrameBuilder {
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
                src_addr_mode,
            },
            seq_num: Some(seq_num),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: None,
            src_addr,
            aux_security: None,
            header_ies: &[],
            payload: gp_mpdu,
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_spinel(&psdu[..len])
}

/// Fault-injecting `NvStore` wrapper for testing transient NV I/O errors (`FF8-1`, `FF8-2`, `FF8-3`).
struct FaultyNvStore {
    inner: InMemoryNvStore,
    fail_try_len: Cell<Option<(u8, u16)>>,
}

impl FaultyNvStore {
    fn new() -> Self {
        Self {
            inner: InMemoryNvStore::new(),
            fail_try_len: Cell::new(None),
        }
    }
}

impl NvStore for FaultyNvStore {
    fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
        self.inner.get(sys_id, item_id, sub_id)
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
        if self.fail_try_len.get() == Some((sys_id, item_id)) {
            return Err(());
        }
        Ok(self.inner.len(sys_id, item_id, sub_id))
    }

    fn get_into(&self, sys_id: u8, item_id: u16, sub_id: u16, out: &mut [u8]) -> Option<usize> {
        self.inner.get_into(sys_id, item_id, sub_id, out)
    }
}

/// FF4-1 + FF4-2 + FF2-2: `assoc_device_ieee` tracks the IEEE for every `assoc_devices` short
/// address so displaced shorts reset stale `node_relation` and stale entries are pruned.
#[test]
fn ff4_1_ff4_2_ff2_2_assoc_device_ieee_prunes_displaced_short_and_clears_stale_relation() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0x27; 32]));
    form_network(&mut ncp, 1_000);

    let short = 0x2010u16;
    let ieee_a = 0x0015_8D00_2710_0001u64;
    let ieee_b = 0x0015_8D00_2710_0002u64;

    // 1. Device A joins as a sleepy direct EndDevice child (node_relation = 0x01).
    ncp.host_mut().unwrap().permit_join(60, 10_000);
    ncp.host_mut().unwrap().import_backup_device(short, ieee_a, None);
    ncp.host_mut().unwrap().mark_backup_end_device(short, false);
    // Announce Device A as RFD (capability = 0x00) to populate assoc_devices + node_relation.
    let annce_a = DeviceAnnce {
        tsn: 1,
        nwk_addr: short,
        ieee_addr: ieee_a,
        capability: 0x00,
    };
    let mut aps_a = ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
    aps_a.extend_from_slice(&annce_a.encode());
    let rx_a = build_secured_nwk_rx(
        Addr::Short(short),
        short,
        0xFFFD,
        ieee_a,
        Some(ieee_a),
        1,
        1,
        &aps_a,
    );
    ncp.feed_spinel_frame(&rx_a, 11_000).unwrap();
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // Verify UTIL_ASSOC_FIND_DEVICE(0) reports short with CHILD_RFD (0x01).
    ncp.feed_znp_bytes(
        &MtFrame::sreq(MtSubsys::Util, util_cmd::ASSOC_FIND_DEVICE, vec![0]).encode(),
        12_000,
    );
    let rsps_a = decode_znp(&ncp.drain_znp_tx());
    let find_a = rsps_a
        .iter()
        .find(|f| f.subsys == MtSubsys::Util && f.cmd1 == util_cmd::ASSOC_FIND_DEVICE)
        .expect("ASSOC_FIND_DEVICE rsp");
    assert_eq!(u16::from_le_bytes([find_a.payload[0], find_a.payload[1]]), short);
    assert_eq!(find_a.payload[4], 0x01, "Device A should have CHILD_RFD relation 0x01");

    // 2. Device B (router, FFD capability = 0x0E) displaces short while PJ is open.
    let annce_b = DeviceAnnce {
        tsn: 2,
        nwk_addr: short,
        ieee_addr: ieee_b,
        capability: 0x0E,
    };
    let mut aps_b = ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 2, false).encode();
    aps_b.extend_from_slice(&annce_b.encode());
    let rx_b = build_secured_nwk_rx(
        Addr::Short(short),
        short,
        0xFFFD,
        ieee_b,
        Some(ieee_b),
        2,
        1,
        &aps_b,
    );
    ncp.feed_spinel_frame(&rx_b, 13_000).unwrap();
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // Verify UTIL_ASSOC_FIND_DEVICE(0) now reports router relation (0x05), NOT stale CHILD_RFD (0x01).
    ncp.feed_znp_bytes(
        &MtFrame::sreq(MtSubsys::Util, util_cmd::ASSOC_FIND_DEVICE, vec![0]).encode(),
        14_000,
    );
    let rsps_b = decode_znp(&ncp.drain_znp_tx());
    let find_b = rsps_b
        .iter()
        .find(|f| f.subsys == MtSubsys::Util && f.cmd1 == util_cmd::ASSOC_FIND_DEVICE)
        .expect("ASSOC_FIND_DEVICE rsp");
    assert_eq!(u16::from_le_bytes([find_b.payload[0], find_b.payload[1]]), short);
    assert_eq!(
        find_b.payload[4], 0x05,
        "displaced short must clear stale CHILD_RFD relation and report router (0x05)"
    );
}

/// FF5-2: Once `non_ep1_group_members` overflows `MAX_GROUPS` (32), subsequent EP-1 `AddGroup`
/// must NOT bypass the fail-safe by registering a new group in `StormShaper`.
#[test]
fn ff5_2_non_ep1_max_groups_overflow_blocks_new_ep1_group_registration() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0x27; 32]));
    form_network(&mut ncp, 1_000);

    let dev_short = 0x2020u16;
    let dev_ieee = 0x0015_8D00_2720_0001u64;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(dev_short, dev_ieee, Some([0x11; 16]));

    // Send 32 non-EP1 AddGroup commands (fills MAX_GROUPS = 32) + 33rd to trigger overflow.
    for g in 1u16..=33u16 {
        let mut zcl = vec![0x01, g as u8, 0x00]; // Groups::AddGroup
        zcl.extend_from_slice(&g.to_le_bytes());
        zcl.push(0x00); // empty group name
        let req = build_af_data_req(dev_short, 2, 1, 0x0004, g as u8, 0x00, &zcl);
        ncp.feed_znp_bytes(&req, 10_000 + u64::from(g) * 1_000);
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();
    }

    // Now send an EP-1 AddGroup for the overflowed group 33 and a brand new group 34.
    for g in [33u16, 34u16] {
        let mut zcl = vec![0x01, g as u8, 0x00];
        zcl.extend_from_slice(&g.to_le_bytes());
        zcl.push(0x00);
        let req = build_af_data_req(dev_short, 1, 1, 0x0004, g as u8, 0x00, &zcl);
        ncp.feed_znp_bytes(&req, 50_000 + u64::from(g) * 1_000);
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();
    }

    // Verify neither group 33 nor group 34 was registered in StormShaper:
    // sending OnOff(Off) with disable_default_response=1 to dev_short must NOT coalesce into
    // a groupcast for groups 33/34.
    let on_off_cmd = [0x11, 0x01, 0x00]; // cluster-specific, disable_default_response=1, Off
    let req = build_af_data_req(dev_short, 1, 1, 0x0006, 0x40, 0x00, &on_off_cmd);
    ncp.feed_znp_bytes(&req, 100_000);
    ncp.tick(500_000);
    assert_eq!(
        ncp.host().unwrap().shaper_stats().coalesced_groupcasts,
        0,
        "overflowed/new groups must NOT be registered in StormShaper via subsequent EP-1 AddGroup"
    );
}

/// FF7-1: `handle_mt_gp_sec_rsp` without a key (`has_key == false`) for a GPD that ALREADY has
/// a provisioned key must preserve individual-key replay pinning (`is_individual = true`).
#[test]
fn ff7_1_gp_sec_rsp_without_key_preserves_individual_replay_pinning() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0x27; 32]));
    form_network(&mut ncp, 1_000);

    let src_id = 0x1122_3344u32;
    let gpd_key = [0xA5u8; 16];

    // 1. Provision an individual key via GP_SEC_RSP:
    // [status(1), handle(1), app_id(1), src_id(4), ieee(8), ep(1), sec_lvl(1), key_type(1), key(16), fc(4)]
    let mut rsp1 = Vec::new();
    rsp1.push(0x00); // status = SUCCESS
    rsp1.push(0x01); // dGPStubHandle
    rsp1.push(0x00); // app_id = SrcId
    rsp1.extend_from_slice(&src_id.to_le_bytes());
    rsp1.extend_from_slice(&[0u8; 8]); // ieee (unused for SrcId)
    rsp1.push(0x00); // endpoint
    rsp1.push(0x02); // sec_level = 2
    rsp1.push(0x04); // sec_key_type = 4 (individual)
    rsp1.extend_from_slice(&gpd_key);
    rsp1.extend_from_slice(&10u32.to_le_bytes()); // gpd_sec_fc
    ncp.feed_znp_bytes(
        &MtFrame::sreq(MtSubsys::Gp, gp_cmd::SEC_RSP, rsp1).encode(),
        10_000,
    );
    let _ = ncp.drain_znp_tx();

    // 2. Send a follow-up GP_SEC_RSP with zeroed key (has_key = false) and higher FC = 20.
    let mut rsp2 = Vec::new();
    rsp2.push(0x00);
    rsp2.push(0x02);
    rsp2.push(0x00); // app_id = SrcId
    rsp2.extend_from_slice(&src_id.to_le_bytes());
    rsp2.extend_from_slice(&[0u8; 8]);
    rsp2.push(0x00); // endpoint
    rsp2.push(0x02); // sec_level = 2
    rsp2.push(0x00); // key_type = 0
    rsp2.extend_from_slice(&[0u8; 16]); // no key
    rsp2.extend_from_slice(&20u32.to_le_bytes());
    ncp.feed_znp_bytes(
        &MtFrame::sreq(MtSubsys::Gp, gp_cmd::SEC_RSP, rsp2).encode(),
        11_000,
    );
    let _ = ncp.drain_znp_tx();

    // 3. Remove the key via GP_SEC_RSP? No, even simpler: verify that a shared-NWK-key spoofed
    // GPDF (security_key = false) at FC = 25 is rejected (not accepted as shared-key) because
    // the replay entry remained pinned as individual AND key is provisioned.
    let spoof_gp = GpFrame {
        nwk_fcf: 0,
        frame_type: GpFrameType::Data,
        ext_nwk_fcf_present: true,
        app_id: GpAppId::SrcId,
        direction: GpDirection::FromZgpd,
        auto_commissioning: false,
        rx_after_tx: false,
        security_level: GpSecurityLevel::Full4ByteFc4ByteMic,
        security_key: false, // claims shared NWK key
        src_id: Some(src_id),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: Some(25),
        command_id: 0x20, // Toggle
        command_payload: &[],
        mic: None,
        payload_offset: 0,
    };
    let mut mpdu = [0u8; 64];
    let n = encrypt_gp_frame_into(&spoof_gp, &TEST_NWK_KEY, &mut mpdu).unwrap();
    let _ = ncp.feed_spinel_frame(&build_gp_spinel_rx(Addr::None, &mpdu[..n], 1), 12_000);
    let znp = decode_znp(&ncp.drain_znp_tx());
    assert!(
        !znp.iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG),
        "shared-NWK-key spoofed GPDF must be rejected for individual-key GPD"
    );
}

/// FF7-2: Wildcard-endpoint (`0xFF`) `AppId::Ieee` GPDF must try ALL provisioned concrete-endpoint
/// keys for that IEEE when no wildcard-endpoint key exists.
#[test]
fn ff7_2_wildcard_ep_ieee_gpdf_tries_all_concrete_endpoint_keys() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0x27; 32]));
    form_network(&mut ncp, 1_000);

    let gpd_ieee = 0x0015_8D00_2772_0001u64;
    let key_ep1 = [0x11u8; 16];
    let key_ep2 = [0x22u8; 16];

    // Provision two concrete-endpoint keys: EP 1 first, then EP 2.
    for (ep, key) in [(1u8, key_ep1), (2u8, key_ep2)] {
        let mut rsp = Vec::new();
        rsp.push(0x00); // status
        rsp.push(ep); // handle
        rsp.push(0x02); // app_id = Ieee
        rsp.extend_from_slice(&0u32.to_le_bytes()); // src_id unused
        rsp.extend_from_slice(&gpd_ieee.to_le_bytes());
        rsp.push(ep); // endpoint
        rsp.push(0x02); // sec_level = 2
        rsp.push(0x04); // sec_key_type = 4 (individual)
        rsp.extend_from_slice(&key);
        rsp.extend_from_slice(&0u32.to_le_bytes());
        ncp.feed_znp_bytes(
            &MtFrame::sreq(MtSubsys::Gp, gp_cmd::SEC_RSP, rsp).encode(),
            10_000 + u64::from(ep) * 1_000,
        );
        let _ = ncp.drain_znp_tx();
    }

    // Send a wildcard-endpoint (0xFF) GPDF encrypted with key_ep2 (the SECOND provisioned key).
    let gp = GpFrame {
        nwk_fcf: 0,
        frame_type: GpFrameType::Data,
        ext_nwk_fcf_present: true,
        app_id: GpAppId::Ieee,
        direction: GpDirection::FromZgpd,
        auto_commissioning: false,
        rx_after_tx: false,
        security_level: GpSecurityLevel::Full4ByteFc4ByteMic,
        security_key: true,
        src_id: None,
        src_ieee: Some(gpd_ieee),
        endpoint: Some(0xFF),
        sec_frame_counter: Some(5),
        command_id: 0x20, // Toggle
        command_payload: &[],
        mic: None,
        payload_offset: 0,
    };
    let mut mpdu = [0u8; 64];
    let n = encrypt_gp_frame_into(&gp, &key_ep2, &mut mpdu).unwrap();
    let _ = ncp.feed_spinel_frame(
        &build_gp_spinel_rx(Addr::Extended(gpd_ieee), &mpdu[..n], 1),
        20_000,
    );
    let znp = decode_znp(&ncp.drain_znp_tx());
    assert!(
        znp.iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG),
        "wildcard-endpoint AppId::Ieee GPDF must authenticate against second concrete-endpoint key"
    );
}

/// FF8-1 + FF8-3: Transient NV I/O error reading `NV_ITEM_HOST_FC` or `EX_NWK_SEC_MATERIAL_TABLE`
/// or `NV_NWKKEY` during `handle_form_network` must NOT allow `tick()` / `flush_persistence()` to
/// overwrite NV with low FC; once NV recovers, it must reconcile by raising host FCs above stored
/// values + `SNAPSHOT_FC_SAFETY_JUMP` before persisting.
#[test]
fn ff8_1_ff8_3_fc_io_err_on_form_network_reconciles_before_persisting() {
    for &(fault_sys, fault_item, stored_nwk_fc) in &[
        (NV_SYS_ID_INTERNAL, NV_ITEM_HOST_FC, 50_000u32),
        (NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 60_000u32),
        (NV_SYS_ID_OSAL, NV_NWKKEY, 70_000u32),
    ] {
        let mut nv = FaultyNvStore::new();
        // Seed the persisted frame counter in the corresponding NV item.
        if fault_item == NV_ITEM_HOST_FC {
            let mut buf = [0u8; 8];
            buf[0..4].copy_from_slice(&stored_nwk_fc.to_le_bytes());
            buf[4..8].copy_from_slice(&40_000u32.to_le_bytes());
            nv.set(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_FC, 0, &buf);
        } else if fault_item == EX_NWK_SEC_MATERIAL_TABLE {
            let mut sec_buf = [0u8; 12];
            sec_buf[0..4].copy_from_slice(&stored_nwk_fc.to_le_bytes());
            nv.set(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0, &sec_buf);
        } else {
            let mut nwkkey = [0u8; 21];
            nwkkey[1..17].copy_from_slice(&TEST_NWK_KEY);
            nwkkey[17..21].copy_from_slice(&stored_nwk_fc.to_le_bytes());
            nv.set(NV_SYS_ID_OSAL, NV_NWKKEY, NV_OSAL_SUB_ID, &nwkkey);
        }

        // Inject transient try_len failure during handle_form_network.
        nv.fail_try_len.set(Some((fault_sys, fault_item)));
        let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some([0x27; 32]));
        form_network(&mut ncp, 1_000);

        // While fault persists, tick() + flush_persistence() MUST NOT overwrite NV_ITEM_HOST_FC with low FC.
        ncp.tick(10_000_000);
        ncp.flush_persistence(20_000_000);
        if fault_item == NV_ITEM_HOST_FC {
            let raw = ncp
                .server()
                .nv()
                .get(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_FC, 0)
                .unwrap();
            let on_disk = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            assert_eq!(
                on_disk, stored_nwk_fc,
                "NV_ITEM_HOST_FC must NOT be overwritten while fc_needs_reconcile cannot read NV"
            );
        } else {
            assert!(
                ncp.server()
                    .nv()
                    .get(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_FC, 0)
                    .is_none(),
                "NV_ITEM_HOST_FC must NOT be written with low FC while sec_mat/nwkkey read errors"
            );
        }

        // Clear fault and advance past NV_FAIL_BACKOFF_US -> reconcile must raise host FC and persist!
        ncp.server().nv().fail_try_len.set(None);
        ncp.flush_persistence(100_000_000);
        let expected_min = stored_nwk_fc + SNAPSHOT_FC_SAFETY_JUMP;
        assert!(
            ncp.host().unwrap().nwk_frame_counter() >= expected_min,
            "host NWK FC must be raised to >= {expected_min} after reconciliation"
        );
        let persisted = ncp
            .server()
            .nv()
            .get(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_FC, 0)
            .expect("NV_ITEM_HOST_FC should be persisted after reconciliation");
        let persisted_nwk = u32::from_le_bytes([persisted[0], persisted[1], persisted[2], persisted[3]]);
        assert!(
            persisted_nwk >= expected_min,
            "persisted NWK FC ({persisted_nwk}) must be >= {expected_min}"
        );
    }
}

/// FF8-2: Transient NV I/O error reading `NV_ITEM_HOST_SNAPSHOT` during `handle_form_network`
/// must block subsequent `save_snapshot_now()` calls until `SoftReset` so an existing persisted
/// snapshot is never clobbered with an empty device table.
#[test]
fn ff8_2_snapshot_io_err_on_form_network_blocks_subsequent_snapshot_overwrites() {
    let mut nv = FaultyNvStore::new();
    let sentinel_snap = b"EXISTING_VALID_SNAPSHOT_SENTINEL".to_vec();
    nv.set(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_SNAPSHOT, 0, &sentinel_snap);

    nv.fail_try_len
        .set(Some((NV_SYS_ID_INTERNAL, NV_ITEM_HOST_SNAPSHOT)));
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some([0x27; 32]));
    form_network(&mut ncp, 1_000);

    // Clear the NV read fault and trigger dirty snapshot flushes.
    ncp.server().nv().fail_try_len.set(None);
    ncp.host_mut()
        .unwrap()
        .import_backup_device(0x2090, 0x0015_8D00_2790_0001, None);
    ncp.flush_persistence(60_000_000);

    let after = ncp
        .server()
        .nv()
        .get(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_SNAPSHOT, 0)
        .unwrap();
    assert_eq!(
        after, sentinel_snap,
        "snapshot_write_blocked must prevent overwriting existing snapshot after read I/O error"
    );

    // After SoftReset + clean handle_form_network, snapshot saving resumes.
    ncp.feed_znp_bytes(
        &MtFrame::areq(MtSubsys::Sys, sys_cmd::RESET_REQ, vec![0x01]).encode(),
        70_000_000,
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
    form_network(&mut ncp, 80_000_000);
    let after_reset = ncp
        .server()
        .nv()
        .get(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_SNAPSHOT, 0)
        .unwrap();
    assert_ne!(
        after_reset, sentinel_snap,
        "snapshot saves should resume normally after SoftReset and clean form_network"
    );
}
