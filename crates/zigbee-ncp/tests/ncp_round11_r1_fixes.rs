//! Round 1 blind-audit regression tests for `zigbee-ncp` (S11, S12, A8, S9, A7).

use std::cell::Cell;
use std::rc::Rc;

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, encode_stream_raw_rx, Iid, SpinelCmd, SpinelFrame,
    SpinelHeader, SpinelProp, StreamRawRxMeta,
};
use zigbee_host::{
    decrypt_nwk_frame, encrypt_gp_frame_into, encrypt_nwk_frame_into, ApsDeliveryMode, ApsHeader,
    GpAppId, GpDirection, GpFrame, GpFrameType, GpSecurityLevel, NwkAuxSecHeader, NwkFrameControl,
    NwkHeader, CLUSTER_GREEN_POWER, CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF, ENDPOINT_GREEN_POWER,
    MAC_CMD_DISASSOCIATION_NOTIFICATION, PROFILE_HA, ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
};
use zigbee_ncp::ncp::NV_ITEM_HOST_FC;
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::nv::NV_PRECFGKEY;
use zigbee_znp::{
    af_cmd, bdb_mode, zdo_cmd, AfDataRequest, AfIncomingMsg, AfRegisterReq,
    AppCnfBdbStartCommissioningReq, InMemoryNvStore, MtFrame, MtFrameDecoder, MtSubsys, NvStore,
    UtilAssocFindDeviceReq, UtilAssocFindDeviceRsp, ZdoExtAddGroupReq, ZdoExtRemoveGroupReq,
    ZnpStatus,
};

const COORD_IEEE: u64 = 0x0012_4B00_26B4_1111;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
];
const TEST_TCLK_SEED: [u8; 32] = [0x5Au8; 32];
const PAN_ID: u16 = 0x1A62;

fn decode_znp(frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in frames {
        out.extend(dec.feed(raw));
    }
    out
}

fn form_ncp<N: NvStore>(ncp: &mut ZigbeeNcp<N>, now_us: u64) {
    let ep1 = AfRegisterReq {
        endpoint: 1,
        app_prof_id: PROFILE_HA,
        app_device_id: 0x0005,
        app_dev_ver: 0,
        latency_req: 0,
        in_clusters: vec![CLUSTER_ON_OFF, CLUSTER_LEVEL_CONTROL],
        out_clusters: vec![CLUSTER_ON_OFF, CLUSTER_LEVEL_CONTROL],
    };
    ncp.feed_znp_bytes(&ep1.to_frame().encode(), now_us);
    let ep242 = AfRegisterReq {
        endpoint: ENDPOINT_GREEN_POWER,
        app_prof_id: 0xA1E0,
        app_device_id: 0x0061,
        app_dev_ver: 0,
        latency_req: 0,
        in_clusters: vec![CLUSTER_GREEN_POWER],
        out_clusters: vec![CLUSTER_GREEN_POWER],
    };
    ncp.feed_znp_bytes(&ep242.to_frame().encode(), now_us + 100);
    let start = AppCnfBdbStartCommissioningReq {
        mode: bdb_mode::NETWORK_FORMATION,
    };
    ncp.feed_znp_bytes(&start.to_frame().encode(), now_us + 200);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
}

fn wrap_nwk_rx_spinel(
    src_short: u16,
    src_ieee: u64,
    nwk_fc: u32,
    nwk_seq: u8,
    aps_bytes: &[u8],
) -> Vec<u8> {
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: 0x0000,
        src_addr: src_short,
        radius: 30,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, 0);
    let cipher = ieee802154_core::aes_ccm::Aes128::new(&TEST_NWK_KEY);
    let mut nwk_buf = [0u8; MAX_PSDU_LEN];
    let nwk_len = encrypt_nwk_frame_into(&nwk_hdr, &aux, aps_bytes, &cipher, &mut nwk_buf).unwrap();

    let fb = FrameBuilder {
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
        dst_pan_id: Some(PAN_ID),
        dst_addr: Addr::Short(0x0000),
        src_pan_id: None,
        src_addr: Addr::Short(src_short),
        aux_security: None,
        header_ies: &[],
        payload: &nwk_buf[..nwk_len],
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(&fb, &mut psdu).unwrap();
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: &psdu[..psdu_len],
    };
    let mut raw = vec![0u8; psdu_len + 16];
    let len = encode_spinel_frame(&sp, &mut raw).unwrap();
    raw.truncate(len);
    raw
}

fn wrap_gp_rx_spinel_with_meta(
    mac_seq: u8,
    src_addr: Addr,
    gp_mpdu: &[u8],
    rssi: i8,
    lqi: u8,
) -> Vec<u8> {
    let src_addr_mode = match src_addr {
        Addr::None => AddrMode::None,
        Addr::Short(_) => AddrMode::Short,
        Addr::Extended(_) => AddrMode::Extended,
    };
    let fb = FrameBuilder {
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
            src_addr_mode,
        },
        seq_num: Some(mac_seq),
        dst_pan_id: Some(0xFFFF),
        dst_addr: Addr::Short(0xFFFF),
        src_pan_id: if src_addr_mode != AddrMode::None {
            Some(0xFFFF)
        } else {
            None
        },
        src_addr,
        aux_security: None,
        header_ies: &[],
        payload: gp_mpdu,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(&fb, &mut psdu).unwrap();
    let rx_meta = StreamRawRxMeta {
        rssi,
        noise_floor: -95,
        flags: 0,
        channel: 15,
        lqi,
        timestamp_us: 100_000,
        rx_error: 0,
        ack_key_id: 0,
        ack_frame_counter: 0,
    };
    let mut raw_rx = [0u8; MAX_PSDU_LEN + 32];
    let raw_rx_len = encode_stream_raw_rx(&psdu[..psdu_len], &rx_meta, &mut raw_rx).unwrap();
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: &raw_rx[..raw_rx_len],
    };
    let mut raw = vec![0u8; raw_rx_len + 16];
    let len = encode_spinel_frame(&sp, &mut raw).unwrap();
    raw.truncate(len);
    raw
}

#[test]
fn r1_s12_s9_form_network_wires_mtorr_120s_and_passive_ack_2() {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    form_ncp(&mut ncp, 1_000);

    let cfg = ncp.host().unwrap().config();
    assert_eq!(cfg.mtorr_period_us, Some(120_000_000));
    assert_eq!(cfg.passive_ack_retries, 2);
}

#[test]
fn r1_s9_zcl_coalescing_requires_disable_default_response() {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    form_ncp(&mut ncp, 1_000);

    let bulbs = [0x2001u16, 0x2002u16];
    for (i, &bulb) in bulbs.iter().enumerate() {
        ncp.host_mut()
            .unwrap()
            .import_backup_device(bulb, 0x0015_8D00_2010_0001 + i as u64, None);
    }
    ncp.register_group(0x0010, bulbs);
    // Drain initial periodic Link Status frame before measuring ZCL TX.
    ncp.tick(2_000);
    let _ = ncp.drain_spinel_tx();

    // ZCL On/Off with disable_default_response == 0 (fcf = 0x01) MUST NOT coalesce;
    // it must emit immediately as individual unicasts preserving Z2M's TSN.
    let req1 = AfDataRequest {
        dst_addr: bulbs[0],
        dst_endpoint: 1,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 1,
        options: 0x00,
        radius: 30,
        data: vec![0x01, 0x42, 0x01],
    };
    ncp.feed_znp_bytes(&req1.to_frame().encode(), 10_000);
    let _ = ncp.drain_znp_tx();
    let tx_immediate = ncp.drain_spinel_tx();
    assert_eq!(
        tx_immediate.len(),
        1,
        "fcf=0x01 (default response expected) must pass through immediately, not coalesce"
    );
    let sp = decode_spinel_frame(&tx_immediate[0]).unwrap();
    let mac = parse_frame(sp.payload).unwrap();
    let nwk = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).unwrap();
    let (aps, aps_len) = ApsHeader::parse(&nwk.payload).unwrap();
    assert_eq!(aps.delivery_mode, ApsDeliveryMode::Unicast);
    assert_eq!(&nwk.payload[aps_len..], &[0x01, 0x42, 0x01]);

    // Same for Level::MoveToLevelWithOnOff with fcf = 0x01: must pass through immediately.
    let req_lvl = AfDataRequest {
        dst_addr: bulbs[1],
        dst_endpoint: 1,
        src_endpoint: 1,
        cluster_id: CLUSTER_LEVEL_CONTROL,
        trans_id: 2,
        options: 0x00,
        radius: 30,
        data: vec![
            0x01,
            0x43,
            ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
            128,
            10,
            0,
        ],
    };
    ncp.feed_znp_bytes(&req_lvl.to_frame().encode(), 50_000);
    let _ = ncp.drain_znp_tx();
    assert_eq!(ncp.drain_spinel_tx().len(), 1);

    // Drain boot MTORR + its 2 passive-ACK retries and refill broadcast token bucket.
    for t in [2_500_000u64, 3_100_000, 3_700_000] {
        ncp.tick(t);
        let _ = ncp.drain_spinel_tx();
    }

    // With fcf = 0x11 (disable_default_response == 1), both bulbs coalesce into 1 groupcast.
    for (i, &bulb) in bulbs.iter().enumerate() {
        let req = AfDataRequest {
            dst_addr: bulb,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 10 + i as u8,
            options: 0x20,
            radius: 30,
            data: vec![0x11, 0x50 + i as u8, 0x01],
        };
        ncp.feed_znp_bytes(&req.to_frame().encode(), 6_000_000 + (i as u64) * 5_000);
    }
    let _ = ncp.drain_znp_tx();
    assert!(
        ncp.drain_spinel_tx().is_empty(),
        "fcf=0x11 commands must wait in StormShaper coalescing window"
    );
    ncp.tick(6_200_000);
    let coalesced = ncp.drain_spinel_tx();
    assert_eq!(coalesced.len(), 1);
    let sp = decode_spinel_frame(&coalesced[0]).unwrap();
    let mac = parse_frame(sp.payload).unwrap();
    let nwk = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).unwrap();
    let (aps, _) = ApsHeader::parse(&nwk.payload).unwrap();
    assert_eq!(aps.delivery_mode, ApsDeliveryMode::Group);
    assert_eq!(aps.group_id, Some(0x0010));
}

#[test]
fn r1_s11_snapshot_hash_dedup_and_nv_fail_backoff() {
    #[derive(Clone)]
    struct CountingFailNv {
        inner: InMemoryNvStore,
        fail_internal: Rc<Cell<bool>>,
        snap_attempts: Rc<Cell<usize>>,
        fc_attempts: Rc<Cell<usize>>,
    }
    impl NvStore for CountingFailNv {
        fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
            self.inner.get(sys_id, item_id, sub_id)
        }
        fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
            let _ = self.try_set(sys_id, item_id, sub_id, value);
        }
        fn try_set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) -> bool {
            if sys_id == 0xFE && item_id == 0x0001 {
                self.snap_attempts.set(self.snap_attempts.get() + 1);
                if self.fail_internal.get() {
                    return false;
                }
            }
            if sys_id == 0xFE && item_id == NV_ITEM_HOST_FC {
                self.fc_attempts.set(self.fc_attempts.get() + 1);
                if self.fail_internal.get() {
                    return false;
                }
            }
            self.inner.try_set(sys_id, item_id, sub_id, value)
        }
        fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
            self.inner.delete(sys_id, item_id, sub_id)
        }
        fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
            self.inner.len(sys_id, item_id, sub_id)
        }
    }

    let fail_internal = Rc::new(Cell::new(false));
    let snap_attempts = Rc::new(Cell::new(0));
    let fc_attempts = Rc::new(Cell::new(0));
    let mut inner = InMemoryNvStore::new();
    inner.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let nv = CountingFailNv {
        inner,
        fail_internal: fail_internal.clone(),
        snap_attempts: snap_attempts.clone(),
        fc_attempts: fc_attempts.clone(),
    };
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    form_ncp(&mut ncp, 1_000);
    let initial_snaps = snap_attempts.get();
    assert_eq!(initial_snaps, 1);

    // 1. Identical snapshot write is skipped via FxHash deduplication.
    ncp.host_mut().unwrap().mark_backup_end_device(0xFFFF, true); // no-op
    ncp.flush_persistence(10_000);
    assert_eq!(
        snap_attempts.get(),
        initial_snaps,
        "identical snapshot must skip NV write"
    );

    // 2. Failing NV writes trigger 5 s backoff so repeated tick() calls do not hammer flash.
    fail_internal.set(true);
    ncp.host_mut()
        .unwrap()
        .import_backup_device(0x2222, 0x0015_8D00_1111_2222, None);
    ncp.host_mut().unwrap().raise_aps_frame_counter(1_200);
    let fc_before = fc_attempts.get();
    ncp.flush_persistence(70_000_000);
    let snaps_after_fail = snap_attempts.get();
    let fc_after_fail = fc_attempts.get();
    assert_eq!(snaps_after_fail, initial_snaps + 1);
    assert_eq!(fc_after_fail, fc_before + 1);

    // Repeated ticks within 5 s must NOT touch NV again.
    for dt in [100_000u64, 500_000, 1_000_000, 4_900_000] {
        ncp.tick(70_000_000 + dt);
    }
    assert_eq!(
        snap_attempts.get(),
        snaps_after_fail,
        "snapshot write must back off for 5 s after NV failure"
    );
    assert_eq!(
        fc_attempts.get(),
        fc_after_fail,
        "FC persist must back off for 5 s after NV failure"
    );

    // After 5 s backoff expires and NV recovers, both succeed.
    fail_internal.set(false);
    ncp.tick(75_000_000);
    assert_eq!(snap_attempts.get(), snaps_after_fail + 1);
    assert_eq!(fc_attempts.get(), fc_after_fail + 1);
}

#[test]
fn r1_s11_s12_a8_snapshot_restore_repopulates_assoc_relations_and_disassoc_cleans_up() {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    form_ncp(&mut ncp, 1_000);

    let router_ieee = 0x0015_8D00_0001_0001u64;
    let awake_ed_ieee = 0x0015_8D00_0001_0002u64;
    let sleepy_ed_ieee = 0x0015_8D00_0001_0003u64;
    {
        let host = ncp.host_mut().unwrap();
        host.import_backup_device(0x1001, router_ieee, None);
        host.import_backup_device(0x1002, awake_ed_ieee, None);
        host.mark_backup_end_device(0x1002, true);
        host.import_backup_device(0x1003, sleepy_ed_ieee, None);
        host.mark_backup_end_device(0x1003, false);
    }
    ncp.flush_persistence(10_000);

    // Cold reboot from persisted NV snapshot.
    let saved_nv = ncp.server().nv().clone();
    let mut rebooted = ZigbeeNcp::new(saved_nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    form_ncp(&mut rebooted, 1_000);

    let mut relations = Vec::new();
    for idx in 0u8..3 {
        rebooted.feed_znp_bytes(
            &UtilAssocFindDeviceReq { number: idx }.to_frame().encode(),
            20_000,
        );
        let rsps = decode_znp(&rebooted.drain_znp_tx());
        let rsp = UtilAssocFindDeviceRsp::decode(&rsps[0].payload).unwrap();
        relations.push((rsp.short_addr, rsp.node_relation));
    }
    assert!(relations.contains(&(0x1001, 0x05)), "router must be 0x05");
    assert!(
        relations.contains(&(0x1002, 0x02)),
        "rx-on-idle RFD must be 0x02"
    );
    assert!(
        relations.contains(&(0x1003, 0x01)),
        "sleepy RFD must be 0x01"
    );

    // S12 #3: MAC Disassociation Notification removes short_addr from server.assoc_devices().
    let disassoc = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::MacCommand,
            security_enabled: false,
            frame_pending: false,
            ack_request: true,
            pan_id_compression: true,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2003,
            src_addr_mode: AddrMode::Extended,
        },
        seq_num: Some(7),
        dst_pan_id: Some(PAN_ID),
        dst_addr: Addr::Short(0x0000),
        src_pan_id: None,
        src_addr: Addr::Extended(sleepy_ed_ieee),
        aux_security: None,
        header_ies: &[],
        payload: &[MAC_CMD_DISASSOCIATION_NOTIFICATION, 0x02],
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(&disassoc, &mut psdu).unwrap();
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: &psdu[..psdu_len],
    };
    let mut raw = vec![0u8; psdu_len + 16];
    let len = encode_spinel_frame(&sp, &mut raw).unwrap();
    raw.truncate(len);

    assert!(rebooted.server().assoc_devices().contains(&0x1003));
    rebooted
        .host_mut()
        .unwrap()
        .set_allow_unauthenticated_mac_disassoc(true);
    rebooted.feed_spinel_frame(&raw, 30_000).unwrap();
    assert!(
        !rebooted.server().assoc_devices().contains(&0x1003),
        "HostEvent::Disassociated must remove short_addr from ZnpServer::assoc_devices"
    );
}

#[test]
fn r1_s12_mgmt_nwk_update_bumps_id_and_ext_remove_group() {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    form_ncp(&mut ncp, 1_000);

    // ZDO_MGMT_NWK_UPDATE_REQ (0xFE channel change, then 0xFF channel mask + manager)
    for (i, scan_dur) in [0xFEu8, 0xFFu8].into_iter().enumerate() {
        let mut payload = Vec::new();
        payload.extend_from_slice(&0xFFFDu16.to_le_bytes()); // DstAddr
        payload.push(0x0F); // DstAddrMode
        payload.extend_from_slice(&(1u32 << 20).to_le_bytes()); // ChannelMask
        payload.push(scan_dur);
        payload.push(0x00); // ScanCount
        payload.extend_from_slice(&0x0000u16.to_le_bytes()); // NwkManagerAddr
        let frame = MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_NWK_UPDATE_REQ, payload);
        ncp.feed_znp_bytes(&frame.encode(), 20_000 + (i as u64) * 10_000);
        assert_eq!(ncp.host().unwrap().config().nwk_update_id, (i + 1) as u8);
    }

    // ZDO_EXT_ADD_GROUP followed by ZDO_EXT_REMOVE_GROUP succeeds cleanly.
    let add = ZdoExtAddGroupReq {
        endpoint: 1,
        group_id: 0x1234,
        group_name: b"test".to_vec(),
    };
    ncp.feed_znp_bytes(&add.to_frame().encode(), 40_000);
    let rem = ZdoExtRemoveGroupReq {
        endpoint: 1,
        group_id: 0x1234,
    };
    ncp.feed_znp_bytes(&rem.to_frame().encode(), 50_000);
    let rsps = decode_znp(&ncp.drain_znp_tx());
    assert!(rsps
        .iter()
        .any(|f| f.cmd1 == zdo_cmd::EXT_REMOVE_GROUP && f.payload == [ZnpStatus::Success.as_u8()]));
}

#[test]
fn r1_a8_nwk_addr_rsp_12byte_and_short_pad_and_local_page_len() {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    form_ncp(&mut ncp, 1_000);

    let router_short = 0x3001u16;
    let router_ieee = 0x0015_8D00_3001_0001u64;

    // 1. 12-byte OTA Extended NWK_addr_rsp (0x8000): [TSN(1), Status(1), IEEE(8), NWK(2), NumAssocDev(1)]
    let mut zdo12 = vec![0x01u8, 0x00]; // TSN=1, Status=Success
    zdo12.extend_from_slice(&router_ieee.to_le_bytes());
    zdo12.extend_from_slice(&router_short.to_le_bytes());
    zdo12.push(0x00); // NumAssocDev=0 (12-byte body)
    let mut aps12 = ApsHeader::zdo(ApsDeliveryMode::Unicast, 0x8000, 1, false).encode();
    aps12.extend_from_slice(&zdo12);
    let rx12 = wrap_nwk_rx_spinel(router_short, router_ieee, 1, 1, &aps12);
    ncp.feed_spinel_frame(&rx12, 10_000).unwrap();
    let inds = decode_znp(&ncp.drain_znp_tx());
    let rsp12 = inds
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::NWK_ADDR_RSP)
        .expect("ZDO_NWK_ADDR_RSP for 12-byte OTA body");
    assert_eq!(rsp12.payload.len(), 13);
    assert_eq!(rsp12.payload[11], 0); // StartIndex
    assert_eq!(rsp12.payload[12], 0); // NumAssocDev = zdo_body[11]

    // 2. Short (< 12 B) error NWK_addr_rsp: [TSN(1), Status=0x81 (DeviceNotFound)]
    let zdo_err = vec![0x02u8, 0x81];
    let mut aps_err = ApsHeader::zdo(ApsDeliveryMode::Unicast, 0x8000, 2, false).encode();
    aps_err.extend_from_slice(&zdo_err);
    let rx_err = wrap_nwk_rx_spinel(router_short, router_ieee, 2, 2, &aps_err);
    ncp.feed_spinel_frame(&rx_err, 20_000).unwrap();
    let inds = decode_znp(&ncp.drain_znp_tx());
    let rsp_err = inds
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::NWK_ADDR_RSP)
        .expect("ZDO_NWK_ADDR_RSP for short error body");
    assert_eq!(rsp_err.payload.len(), 13);
    assert_eq!(rsp_err.payload[0], 0x81);
    assert_eq!(&rsp_err.payload[1..], &[0u8; 12]);

    // 3. Local ZDO_IEEE_ADDR_REQ (req_type=1, start_index=2) with 4 neighbors -> NumAssocDev == 2 (page.len()).
    for i in 0..4u16 {
        let s = 0x4000 + i;
        let e = 0x0015_8D00_4000_0000u64 + u64::from(i);
        ncp.host_mut().unwrap().import_backup_device(s, e, None);
        ncp.host_mut().unwrap().mark_backup_end_device(s, true);
    }
    let req = MtFrame::sreq(
        MtSubsys::Zdo,
        zdo_cmd::IEEE_ADDR_REQ,
        vec![0x00, 0x00, 0x01, 0x02],
    );
    ncp.feed_znp_bytes(&req.encode(), 30_000);
    let rsps = decode_znp(&ncp.drain_znp_tx());
    let local_rsp = rsps
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::IEEE_ADDR_RSP)
        .expect("local ZDO_IEEE_ADDR_RSP");
    assert_eq!(local_rsp.payload[11], 2); // StartIndex
    assert_eq!(local_rsp.payload[12], 2); // NumAssocDev == page.len() (2), not total (4)
    assert_eq!(local_rsp.payload.len(), 13 + 2 * 2);
}

#[test]
fn r1_a7_gp_autocomm_decomm_replay_maintenance_keytype_and_wildcard_remove() {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    form_ncp(&mut ncp, 1_000);

    let gp_key = [0x33u8; 16];
    let gpd_ieee = 0x0015_8D00_7777_0001u64;

    // 1. AutoCommissioning = 1 operational Data GPDF (cmd 0x20) while NOT in commissioning mode
    //    MUST forward as GP Notification (0x00) with gpTxQueueFull (bit 12), NOT drop!
    let auto_gp = GpFrame {
        nwk_fcf: 0x4C, // Data, ProtoVer=3, AutoCommissioning=1, Ext=0
        frame_type: GpFrameType::Data,
        auto_commissioning: true,
        ext_nwk_fcf_present: false,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::NoSecurity,
        security_key: false,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: Some(0x1122_3344),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: None,
        payload_offset: 5,
        command_id: 0x20,
        command_payload: &[],
        mic: None,
    };
    let mut gp_buf = [0u8; 64];
    let gp_len = encrypt_gp_frame_into(&auto_gp, &gp_key, &mut gp_buf).unwrap();
    // Also test RSSI clamping: +20 dBm clamps to +8 dBm -> rssi_6bit = (8+110)/2 = 59 (0x3B).
    let rx_auto = wrap_gp_rx_spinel_with_meta(1, Addr::None, &gp_buf[..gp_len], 20, 0xC0);
    ncp.feed_spinel_frame(&rx_auto, 10_000).unwrap();
    let inds = decode_znp(&ncp.drain_znp_tx());
    let af_ind = inds
        .iter()
        .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
        .expect("AutoCommissioning operational GPDF must emit GP Notification");
    let inc = AfIncomingMsg::decode(&af_ind.payload).unwrap();
    assert_eq!(inc.data[2], 0x00, "ZCL cmd must be GP Notification (0x00)");
    let opts = u16::from_le_bytes([inc.data[3], inc.data[4]]);
    assert_ne!(opts & (1 << 12), 0, "gpTxQueueFull (bit 12) must be set");
    let gpp_distance = *inc.data.last().unwrap();
    assert_eq!(
        gpp_distance & 0x3F,
        59,
        "RSSI +20 dBm must clamp to +8 dBm (59)"
    );

    // 2. Commissioning-only secured frame (0xE0) dropped while !commissioning_active must NOT advance gp_replay.
    let comm_gp = GpFrame {
        nwk_fcf: 0x8C,
        frame_type: GpFrameType::Data,
        auto_commissioning: false,
        ext_nwk_fcf_present: true,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        security_key: false, // shared NWK key
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: Some(0x5566_7788),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: Some(42),
        payload_offset: 10,
        command_id: 0xE0,
        command_payload: &[0x02],
        mic: None,
    };
    let comm_len = encrypt_gp_frame_into(&comm_gp, &TEST_NWK_KEY, &mut gp_buf).unwrap();
    let rx_comm_dropped = wrap_gp_rx_spinel_with_meta(2, Addr::None, &gp_buf[..comm_len], -50, 200);
    ncp.feed_spinel_frame(&rx_comm_dropped, 20_000).unwrap();
    assert!(
        decode_znp(&ncp.drain_znp_tx()).is_empty(),
        "0xE0 must be dropped while !commissioning_active"
    );

    // Enter GP Proxy Commissioning Mode (cmd 0x02, Action = Enter (0x01)).
    let enter_comm = AfDataRequest {
        dst_addr: 0xFFFD,
        dst_endpoint: ENDPOINT_GREEN_POWER,
        src_endpoint: ENDPOINT_GREEN_POWER,
        cluster_id: CLUSTER_GREEN_POWER,
        trans_id: 1,
        options: 0x00,
        radius: 30,
        data: vec![0x09, 0x01, 0x02, 0x01],
    };
    ncp.feed_znp_bytes(&enter_comm.to_frame().encode(), 25_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // Re-send same 0xE0 with SAME FC=42 (different MAC seq) -> MUST be accepted (replay wasn't advanced!).
    let rx_comm_ok = wrap_gp_rx_spinel_with_meta(3, Addr::None, &gp_buf[..comm_len], -50, 200);
    ncp.feed_spinel_frame(&rx_comm_ok, 30_000).unwrap();
    let inds = decode_znp(&ncp.drain_znp_tx());
    let inc = AfIncomingMsg::decode(
        &inds
            .iter()
            .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
            .expect("0xE0 with FC=42 must succeed once commissioning mode is active")
            .payload,
    )
    .unwrap();
    assert_eq!(inc.data[2], 0x04);

    // 3. Decommissioning (0xE1) routes to 0x04 while commissioning_active.
    let decomm_gp = GpFrame {
        nwk_fcf: 0x0C,
        frame_type: GpFrameType::Data,
        auto_commissioning: false,
        ext_nwk_fcf_present: false,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::NoSecurity,
        security_key: false,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: Some(0x1122_3344),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: None,
        payload_offset: 5,
        command_id: 0xE1,
        command_payload: &[],
        mic: None,
    };
    let decomm_len = encrypt_gp_frame_into(&decomm_gp, &gp_key, &mut gp_buf).unwrap();
    let rx_decomm = wrap_gp_rx_spinel_with_meta(4, Addr::None, &gp_buf[..decomm_len], -60, 200);
    ncp.feed_spinel_frame(&rx_decomm, 35_000).unwrap();
    let inds = decode_znp(&ncp.drain_znp_tx());
    let inc = AfIncomingMsg::decode(
        &inds
            .iter()
            .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
            .expect("0xE1 must emit GP Commissioning Notification while commissioning_active")
            .payload,
    )
    .unwrap();
    assert_eq!(inc.data[2], 0x04);

    // 4. Maintenance GPDF (no ExtFCF) forces effective_app_id = SrcId (0b000, GPD ID = 0)
    //    and encodes effective_rx_after_tx = !auto_commissioning in options bit 3.
    let maint_raw = [0x0Du8, 0xE3, 0x15]; // Maintenance (auto_comm=0, ext=0) + ChannelReq
    let rx_maint = wrap_gp_rx_spinel_with_meta(5, Addr::None, &maint_raw, -120, 64);
    ncp.feed_spinel_frame(&rx_maint, 40_000).unwrap();
    let inds = decode_znp(&ncp.drain_znp_tx());
    let inc = AfIncomingMsg::decode(
        &inds
            .iter()
            .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
            .expect("Maintenance GPDF must emit GP Commissioning Notification")
            .payload,
    )
    .unwrap();
    assert_eq!(inc.data[2], 0x04);
    let opts = u16::from_le_bytes([inc.data[3], inc.data[4]]);
    assert_eq!(opts & 0x07, 0, "Maintenance GPDF must force AppId = 0b000");
    assert_ne!(
        opts & (1 << 3),
        0,
        "Maintenance GPDF with auto_commissioning=false must set RxAfterTx (bit 3)"
    );
    assert_eq!(
        &inc.data[5..9],
        &[0, 0, 0, 0],
        "Maintenance GPDF must encode GPD ID = 0"
    );
    assert_eq!(
        *inc.data.last().unwrap() & 0x3F,
        0,
        "RSSI -120 dBm must clamp to -109 dBm (0)"
    );

    // 5. SecurityKeyType == 0b000 when !gp.security_key && sec_processing_failed.
    let wrong_shared_key = [0x99u8; 16];
    let bad_shared_gp = GpFrame {
        nwk_fcf: 0x8C,
        frame_type: GpFrameType::Data,
        auto_commissioning: false,
        ext_nwk_fcf_present: true,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        security_key: false,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: Some(0x9988_7766),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: Some(7),
        payload_offset: 10,
        command_id: 0x20,
        command_payload: &[],
        mic: None,
    };
    let bad_len = encrypt_gp_frame_into(&bad_shared_gp, &wrong_shared_key, &mut gp_buf).unwrap();
    let rx_bad = wrap_gp_rx_spinel_with_meta(6, Addr::None, &gp_buf[..bad_len], -50, 200);
    ncp.feed_spinel_frame(&rx_bad, 45_000).unwrap();
    let inds = decode_znp(&ncp.drain_znp_tx());
    let inc = AfIncomingMsg::decode(
        &inds
            .iter()
            .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
            .expect("failed shared-key GPDF must emit GP Commissioning Notification")
            .payload,
    )
    .unwrap();
    let opts = u16::from_le_bytes([inc.data[3], inc.data[4]]);
    assert_ne!(opts & (1 << 9), 0, "SecurityProcessingFailed must be set");
    assert_eq!(
        (opts >> 6) & 0x07,
        0,
        "SecurityKeyType must be 0b000 when !security_key && sec_processing_failed"
    );

    // 6. Wildcard GP Pairing(RemoveGPD, endpoint=0xFF) removes all endpoint keys & replay entries for IEEE.
    // Provision keys for ep 1 and ep 2 via GP_SEC_RSP.
    for ep in [1u8, 2u8] {
        let mut p = vec![0x00, 0x01, 0x02]; // status=0, handle=1, app_id=Ieee
        p.extend_from_slice(&0u32.to_le_bytes()); // src_id
        p.extend_from_slice(&gpd_ieee.to_le_bytes());
        p.push(ep);
        p.push(0x03); // sec_lvl
        p.push(0x04); // key_type
        p.extend_from_slice(&gp_key);
        let f = MtFrame::sreq(MtSubsys::Gp, 0x02, p);
        ncp.feed_znp_bytes(&f.encode(), 50_000 + u64::from(ep) * 100);
    }
    let _ = ncp.drain_znp_tx();

    // Send one secured frame on ep 1 and one on ep 2 to populate replay table.
    for (seq, ep) in [(7u8, 1u8), (8u8, 2u8)] {
        let f = GpFrame {
            nwk_fcf: 0x8C,
            frame_type: GpFrameType::Data,
            auto_commissioning: false,
            ext_nwk_fcf_present: true,
            app_id: GpAppId::Ieee,
            security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
            security_key: true,
            rx_after_tx: false,
            direction: GpDirection::FromZgpd,
            src_id: None,
            src_ieee: Some(gpd_ieee),
            endpoint: Some(ep),
            sec_frame_counter: Some(10),
            payload_offset: 7,
            command_id: 0x20,
            command_payload: &[],
            mic: None,
        };
        let len = encrypt_gp_frame_into(&f, &gp_key, &mut gp_buf).unwrap();
        let rx =
            wrap_gp_rx_spinel_with_meta(seq, Addr::Extended(gpd_ieee), &gp_buf[..len], -50, 200);
        ncp.feed_spinel_frame(&rx, 60_000 + u64::from(ep) * 100)
            .unwrap();
    }
    let _ = ncp.drain_znp_tx();

    // Send outbound GP Pairing(RemoveGPD=1, AppId=2, IEEE=gpd_ieee, endpoint=0xFF).
    let opts_rm: u32 = 0x02 | (1 << 4); // AppId=2, RemoveGPD=1
    let mut rm_zcl = vec![0x09, 0x10, 0x01]; // ZCL S->C cluster-specific, GP Pairing
    rm_zcl.extend_from_slice(&opts_rm.to_le_bytes()[..3]);
    rm_zcl.extend_from_slice(&gpd_ieee.to_le_bytes());
    rm_zcl.push(0xFF); // wildcard endpoint
    let rm_req = AfDataRequest {
        dst_addr: 0xFFFD,
        dst_endpoint: ENDPOINT_GREEN_POWER,
        src_endpoint: ENDPOINT_GREEN_POWER,
        cluster_id: CLUSTER_GREEN_POWER,
        trans_id: 2,
        options: 0x00,
        radius: 30,
        data: rm_zcl,
    };
    ncp.feed_znp_bytes(&rm_req.to_frame().encode(), 70_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // Re-sending ep 1 frame with FC=10 now fails key lookup (SecurityProcessingFailed = 1),
    // proving all per-endpoint keys for `gpd_ieee` were purged by wildcard RemoveGPD.
    let f_ep1 = GpFrame {
        nwk_fcf: 0x8C,
        frame_type: GpFrameType::Data,
        auto_commissioning: false,
        ext_nwk_fcf_present: true,
        app_id: GpAppId::Ieee,
        security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        security_key: true,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: None,
        src_ieee: Some(gpd_ieee),
        endpoint: Some(1),
        sec_frame_counter: Some(10),
        payload_offset: 7,
        command_id: 0x20,
        command_payload: &[],
        mic: None,
    };
    let len = encrypt_gp_frame_into(&f_ep1, &gp_key, &mut gp_buf).unwrap();
    let rx = wrap_gp_rx_spinel_with_meta(9, Addr::Extended(gpd_ieee), &gp_buf[..len], -50, 200);
    ncp.feed_spinel_frame(&rx, 80_000).unwrap();
    let inds = decode_znp(&ncp.drain_znp_tx());
    let inc = AfIncomingMsg::decode(
        &inds
            .iter()
            .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
            .expect(
                "after wildcard RemoveGPD, frame should hit SecurityProcessingFailed in comm mode",
            )
            .payload,
    )
    .unwrap();
    let opts = u16::from_le_bytes([inc.data[3], inc.data[4]]);
    assert_ne!(
        opts & (1 << 9),
        0,
        "key for ep 1 must have been removed by wildcard RemoveGPD"
    );
}
