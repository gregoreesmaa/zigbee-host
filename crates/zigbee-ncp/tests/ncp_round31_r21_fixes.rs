//! Targeted regression tests for Round 21 consolidated audit fixes in `zigbee-ncp` & `zigbee-znp`
//! (`Z5-1`, `Z6-2`, `Z7-1`, `Z7-2`).

#![forbid(unsafe_code)]

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::ZDO_DEVICE_ANNCE;
use zigbee_host::{
    decode_snapshot, encrypt_nwk_frame, ApsDeliveryMode, ApsHeader, DeviceAnnce, NwkAuxSecHeader,
    NwkFrameControl, NwkHeader, CLUSTER_GREEN_POWER, ENDPOINT_GREEN_POWER, PROFILE_GP,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    bdb_mode, sys_cmd, zdo_cmd, AppCnfBdbSetChannelReq, AppCnfBdbStartCommissioningReq,
    InMemoryNvStore, MtFrame, MtFrameDecoder, MtSubsys, NvStore, SysOsalNvWriteReq, ZnpServer,
    ZnpStatus, NV_PANID, NV_PRECFGKEY,
};

const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 20;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
];

const NV_SYS_ID_INTERNAL: u8 = 0xFE;
const NV_ITEM_HOST_SNAPSHOT: u16 = 0x0001;
const NV_SUB_HOST_SNAPSHOT: u16 = 0x0000;

fn decode_znp(raw_frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in raw_frames {
        out.extend(dec.feed(raw));
    }
    out
}

fn send_znp(ncp: &mut ZigbeeNcp<InMemoryNvStore>, frame: &MtFrame, now_us: u64) -> Vec<MtFrame> {
    ncp.feed_znp_bytes(&frame.encode(), now_us);
    decode_znp(&ncp.drain_znp_tx())
}

fn form_network(ncp: &mut ZigbeeNcp<InMemoryNvStore>, base_us: u64) {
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

fn build_rf_nwk_spinel(
    src_short: u16,
    src_ieee: u64,
    nwk_dst: u16,
    mac_dst: u16,
    nwk_seq: u8,
    nwk_fc: u32,
    aps_bytes: &[u8],
) -> Vec<u8> {
    let hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: nwk_dst,
        src_addr: src_short,
        radius: 5,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, 0);
    let enc = encrypt_nwk_frame(&hdr, &aux, aps_bytes, &TEST_NWK_KEY).unwrap();
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: mac_dst < 0xFFF8,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(nwk_seq),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(mac_dst),
            src_pan_id: None,
            src_addr: Addr::Short(src_short),
            aux_security: None,
            header_ies: &[],
            payload: &enc,
        },
        &mut psdu,
    )
    .unwrap();
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: &psdu[..len],
    };
    let mut out = vec![0u8; len + 16];
    let n = encode_spinel_frame(&sp, &mut out).unwrap();
    out.truncate(n);
    out
}

/// Z5-1: `Mgmt_NWK_Update_req` (`0x0038`) rejects invalid multi-bit / out-of-band channel masks
/// for `0xFE`, does not switch local channel on unicast `0xFE`, and rejects reserved durations
/// (`0x06..=0xFD`).
#[test]
fn r21_z5_1_mgmt_nwk_update_validation() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, None);
    form_network(&mut ncp, 10_000);
    ncp.tick(15_000);
    let _ = ncp.drain_spinel_tx();

    // Helper to build ZDO_MGMT_NWK_UPDATE_REQ payload:
    // [dst:2][dstAddrMode:1][channelMask:4][scanDuration:1][scanCount:1][nwkMgrAddr:2]
    let build_upd = |dst: u16, mode: u8, mask: u32, dur: u8| -> MtFrame {
        let mut p = Vec::with_capacity(11);
        p.extend_from_slice(&dst.to_le_bytes());
        p.push(mode);
        p.extend_from_slice(&mask.to_le_bytes());
        p.push(dur);
        p.push(0);
        p.extend_from_slice(&0x0000u16.to_le_bytes());
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_NWK_UPDATE_REQ, p)
    };
    let has_stream_raw = |frames: &[Vec<u8>]| {
        frames
            .iter()
            .any(|f| decode_spinel_frame(f).is_ok_and(|sp| sp.prop == Some(SpinelProp::StreamRaw)))
    };

    // 1. Multi-bit mask on 0xFE -> rejected (no OTA frame, no channel switch).
    let _ = send_znp(
        &mut ncp,
        &build_upd(0xFFFD, 0xFF, (1 << 15) | (1 << 20), 0xFE),
        20_000,
    );
    ncp.tick(20_000);
    assert!(
        !has_stream_raw(&ncp.drain_spinel_tx()),
        "Z5-1: multi-bit channel mask on 0xFE must be rejected"
    );

    // 2. Out-of-band mask (ch 10) on 0xFE -> rejected.
    let _ = send_znp(&mut ncp, &build_upd(0xFFFD, 0xFF, 1 << 10, 0xFE), 30_000);
    ncp.tick(30_000);
    assert!(
        !has_stream_raw(&ncp.drain_spinel_tx()),
        "Z5-1: out-of-band channel mask on 0xFE must be rejected"
    );

    // 3. Reserved scan_duration 0x55 -> rejected.
    let _ = send_znp(&mut ncp, &build_upd(0xFFFD, 0xFF, 1 << 15, 0x55), 40_000);
    ncp.tick(40_000);
    assert!(
        !has_stream_raw(&ncp.drain_spinel_tx()),
        "Z5-1: reserved scan_duration 0x06..=0xFD must be rejected"
    );

    // 4. Unicast 0xFE to 0x1234 with valid single-bit mask (ch 15) -> must NOT schedule local channel switch!
    let _ = send_znp(&mut ncp, &build_upd(0x1234, 0x02, 1 << 15, 0xFE), 50_000);
    ncp.tick(50_000);
    let _ = ncp.drain_spinel_tx();
    // Advance well past channel-switch delay (10 s) and confirm no PhyChan set to 15 is emitted.
    ncp.tick(15_000_000);
    let late_tx = ncp.drain_spinel_tx();
    assert!(
        !late_tx.iter().any(|f| {
            decode_spinel_frame(f).is_ok_and(|sp| sp.prop == Some(SpinelProp::PhyChan))
        }),
        "Z5-1: unicast 0xFE must not schedule local coordinator channel switch"
    );
}

/// Z6-2 & Z7-1:
/// - Inbound ZCL GP Pairing on EP 242 / cluster 0x0021 updates `gp_keys` and persists snapshot.
/// - `Device_annce` sets `snapshot_dirty` after `handle_host_event` (not prematurely drained).
#[test]
fn r21_z6_2_and_z7_1_inbound_gp_pairing_and_snapshot_dirty() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, None);
    form_network(&mut ncp, 10_000);
    let _ = send_znp(
        &mut ncp,
        &MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::MGMT_PERMIT_JOIN_REQ,
            vec![0x02, 0x00, 0x00, 60, 0x00],
        ),
        15_000,
    );
    let _ = ncp.drain_spinel_tx();

    // Z7-1: Inbound Device_annce marks addr_table_dirty -> must persist snapshot on tick/save.
    let rtr_short = 0x4444u16;
    let rtr_ieee = 0x0015_8D00_0021_4444u64;
    let annce = DeviceAnnce {
        tsn: 1,
        nwk_addr: rtr_short,
        ieee_addr: rtr_ieee,
        capability: 0x0E,
    };
    let mut annce_aps =
        ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
    annce_aps.extend_from_slice(&annce.encode());
    let annce_rx = build_rf_nwk_spinel(rtr_short, rtr_ieee, 0xFFFD, 0xFFFF, 1, 1, &annce_aps);
    ncp.feed_spinel_frame(&annce_rx, 20_000).unwrap();
    // Advance past periodic snapshot persist interval (60 s) so snapshot_dirty flushes to NV.
    ncp.tick(70_000_000);
    let snap_bytes = ncp
        .server()
        .nv()
        .get(
            NV_SYS_ID_INTERNAL,
            NV_ITEM_HOST_SNAPSHOT,
            NV_SUB_HOST_SNAPSHOT,
        )
        .expect("Z7-1: Device_annce must leave snapshot_dirty=true and persist snapshot");
    let snap = decode_snapshot(&snap_bytes).unwrap();
    assert!(
        snap.devices.iter().any(|d| d.ieee_addr == rtr_ieee),
        "Z7-1: persisted snapshot must include announced device"
    );

    // Z6-2: Inbound GP Pairing (AddSink=1, SecurityKeyPresent=1, SrcId=0x11223344) on EP 242.
    // Options (3 bytes LE): app_id=0 (bits 0..2), add_sink=1 (bit 3), comm_mode=0 (bits 5..6),
    // sec_level=2 (bits 9..10), sec_key_type=4 (bits 11..13), fc_present=1 (bit 14), key_present=1 (bit 15).
    let options: u32 = (1 << 3) | (2 << 9) | (4 << 11) | (1 << 14) | (1 << 15);
    let mut zcl_gp_pairing = vec![
        0x19, // cluster-specific (0x01) | server-to-client (0x08) | DDR (0x10)
        0x07, // TSN
        0x01, // GP Pairing cmd_id
    ];
    zcl_gp_pairing.extend_from_slice(&options.to_le_bytes()[..3]);
    zcl_gp_pairing.extend_from_slice(&0x1122_3344u32.to_le_bytes()); // GPD SrcId
    zcl_gp_pairing.extend_from_slice(&COORD_IEEE.to_le_bytes()); // Sink IEEE
    zcl_gp_pairing.extend_from_slice(&0x0000u16.to_le_bytes()); // Sink NWK
    zcl_gp_pairing.push(0x02); // DeviceId
    zcl_gp_pairing.extend_from_slice(&42u32.to_le_bytes()); // SecurityFrameCounter
    let gpd_key = [0x9Au8; 16];
    zcl_gp_pairing.extend_from_slice(&gpd_key);

    let mut gp_aps = ApsHeader {
        frame_type: zigbee_host::ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: false,
        ack_request: false,
        extended_header: false,
        dst_endpoint: Some(ENDPOINT_GREEN_POWER),
        group_id: None,
        cluster_id: Some(CLUSTER_GREEN_POWER),
        profile_id: Some(PROFILE_GP),
        src_endpoint: Some(ENDPOINT_GREEN_POWER),
        aps_counter: 2,
        ext_hdr: None,
    }
    .encode();
    gp_aps.extend_from_slice(&zcl_gp_pairing);
    // AA11-1 (supersedes Z6-2 OTA sniffing): Inbound OTA GP Pairing on EP 242 from a remote
    // NWK-key holder MUST be ignored (cannot inject/overwrite GPD keys or wipe replay state).
    let gp_rx = build_rf_nwk_spinel(rtr_short, rtr_ieee, 0x0000, 0x0000, 2, 2, &gp_aps);
    ncp.feed_spinel_frame(&gp_rx, 80_000_000).unwrap();

    let snap2_bytes = ncp
        .server()
        .nv()
        .get(
            NV_SYS_ID_INTERNAL,
            NV_ITEM_HOST_SNAPSHOT,
            NV_SUB_HOST_SNAPSHOT,
        )
        .unwrap();
    let snap2 = decode_snapshot(&snap2_bytes).unwrap();
    assert!(
        !snap2
            .gp_keys
            .iter()
            .any(|k| k.device_id == 0x1122_3344),
        "AA11-1: inbound OTA GP Pairing on EP 242 must NOT mutate gp_keys"
    );

    // Local host outbound AF_DATA_REQUEST GP Pairing on EP 242 MUST still update gp_keys and
    // persist via save_snapshot_ota.
    let mut af_req = Vec::new();
    af_req.extend_from_slice(&0xFFFDu16.to_le_bytes()); // DstAddr (broadcast)
    af_req.push(ENDPOINT_GREEN_POWER); // DstEndpoint
    af_req.push(ENDPOINT_GREEN_POWER); // SrcEndpoint
    af_req.extend_from_slice(&CLUSTER_GREEN_POWER.to_le_bytes()); // ClusterId
    af_req.push(0x07); // TransId
    af_req.push(0x00); // Options
    af_req.push(0x1E); // Radius
    af_req.push(zcl_gp_pairing.len() as u8);
    af_req.extend_from_slice(&zcl_gp_pairing);
    let _ = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Af, zigbee_znp::af_cmd::DATA_REQUEST, af_req),
        90_000_000,
    );
    let snap3_bytes = ncp
        .server()
        .nv()
        .get(
            NV_SYS_ID_INTERNAL,
            NV_ITEM_HOST_SNAPSHOT,
            NV_SUB_HOST_SNAPSHOT,
        )
        .unwrap();
    let snap3 = decode_snapshot(&snap3_bytes).unwrap();
    assert!(
        snap3
            .gp_keys
            .iter()
            .any(|k| k.device_id == 0x1122_3344 && k.key == gpd_key),
        "AA11-1: local outbound AF_DATA_REQUEST GP Pairing on EP 242 must update gp_keys and persist snapshot"
    );
}

/// Z7-2: `ZnpServer` returns `NvOperFailed` instead of zero-filling when `NvStore::get_into`
/// returns `None` for an existing item whose `len()` returned `Some`.
#[test]
fn r21_z7_2_nv_write_fails_closed_on_get_into_none() {
    struct FailingGetIntoNv {
        inner: InMemoryNvStore,
        fail_item: u16,
    }
    impl NvStore for FailingGetIntoNv {
        fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
            self.inner.get(sys_id, item_id, sub_id)
        }
        fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
            self.inner.len(sys_id, item_id, sub_id)
        }
        fn get_into(&self, sys_id: u8, item_id: u16, sub_id: u16, dst: &mut [u8]) -> Option<usize> {
            if item_id == self.fail_item {
                return None;
            }
            self.inner.get_into(sys_id, item_id, sub_id, dst)
        }
        fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, data: &[u8]) {
            self.inner.set(sys_id, item_id, sub_id, data);
        }
        fn try_set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, data: &[u8]) -> bool {
            self.inner.try_set(sys_id, item_id, sub_id, data)
        }
        fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
            self.inner.delete(sys_id, item_id, sub_id)
        }
    }

    let mut nv = FailingGetIntoNv {
        inner: InMemoryNvStore::new(),
        fail_item: 0x008F,
    };
    assert!(nv.inner.try_set(
        zigbee_znp::NV_SYS_ID_OSAL,
        0x008F,
        0x0000,
        &[0xDE, 0xAD, 0xBE, 0xEF]
    ));
    let mut srv = ZnpServer::new(nv, COORD_IEEE.to_le_bytes());

    let req = SysOsalNvWriteReq {
        id: 0x008F,
        offset: 2,
        value: vec![0xAA],
    }
    .to_frame();
    let out = srv.handle_frame(&req);
    assert_eq!(out.responses.len(), 1);
    assert_eq!(out.responses[0].cmd1, sys_cmd::OSAL_NV_WRITE);
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::NvOperFailed.as_u8()],
        "Z7-2: get_into returning None must return NvOperFailed instead of zero-filling"
    );
    // Original data must remain uncorrupted!
    assert_eq!(
        srv.nv().get(zigbee_znp::NV_SYS_ID_OSAL, 0x008F, 0x0000),
        Some(vec![0xDE, 0xAD, 0xBE, 0xEF])
    );
}
