//! Round 7 consolidated regression tests for `zigbee-ncp` and `zigbee-znp`.
//!
//! Covers:
//! - S11-2: `Device_annce` marks `snapshot_dirty = true` instead of triggering 5 s `save_snapshot_ota`
//! - S11-4: Green Power commissioning mode sniffer requires EP 242 (`ENDPOINT_GREEN_POWER`) and clamps window to 180 s
//! - S12-3: `allow_rejoins_with_well_known_key` is tied to `!tc_require_key_exchange` on form and on `SetTcRequireKeyExchange`
//! - S12-5 & S12-7: Cold live NV overlay handles `NV_APS_LINK_KEY_TABLE` slicing + `EX_DEVICE_LIST` + `EX_APS_KEY_DATA_TABLE` without allocating

use ieee802154_core::aes_ccm::Aes128;
use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    ApsDeliveryMode, ApsHeader, DeviceAnnce, CLUSTER_GREEN_POWER, CLUSTER_ON_OFF,
    ENDPOINT_GREEN_POWER, PROFILE_GP, PROFILE_HA, ZDO_DEVICE_ANNCE,
};
use zigbee_host::green_power::{
    encode_gp_frame_into, GpAppId, GpDirection, GpFrame, GpFrameType, GpSecurityLevel,
};
use zigbee_host::nwk::{
    encrypt_nwk_frame_into, NwkAuxSecHeader, NwkFrameControl, NwkHeader, NWK_BROADCAST_RX_ON_IDLE,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::nv::{
    EX_APS_KEY_DATA_TABLE, EX_DEVICE_LIST, NV_APS_LINK_KEY_TABLE, NV_OSAL_SUB_ID, NV_PANID,
    NV_PRECFGKEY, NV_SYS_ID_OSAL, NV_SYS_ID_ZSTACK,
};
use zigbee_znp::{
    af_cmd, app_cnf_cmd, bdb_mode, sys_cmd, AfRegisterReq, AppCnfBdbStartCommissioningReq,
    InMemoryNvStore, MtCmdType, MtFrame, MtFrameDecoder, MtSubsys, NvStore, SysNvReadReq,
};

const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_26B4_7778;
const TEST_NWK_KEY: [u8; 16] = [
    0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x07,
];
const TEST_TCLK_SEED: [u8; 32] = [0x8Cu8; 32];
const PAN_ID: u16 = 0x1A62;

fn decode_znp(frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in frames {
        out.extend(dec.feed(raw));
    }
    out
}

fn new_formed_ncp(now_us: u64) -> ZigbeeNcp<InMemoryNvStore> {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PANID, &PAN_ID.to_le_bytes());
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    let ep1 = AfRegisterReq {
        endpoint: 1,
        app_prof_id: PROFILE_HA,
        app_device_id: 0x0005,
        app_dev_ver: 0,
        latency_req: 0,
        in_clusters: vec![CLUSTER_ON_OFF],
        out_clusters: vec![CLUSTER_ON_OFF],
    };
    ncp.feed_znp_bytes(&ep1.to_frame().encode(), now_us);
    let start = AppCnfBdbStartCommissioningReq {
        mode: bdb_mode::NETWORK_FORMATION,
    };
    ncp.feed_znp_bytes(&start.to_frame().encode(), now_us + 100);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
    ncp
}

fn build_nwk_rx(
    src_short: u16,
    dst_short: u16,
    src_ieee: u64,
    nwk_fc: u32,
    nwk_seq: u8,
    aps_bytes: &[u8],
) -> Vec<u8> {
    let hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: dst_short,
        src_addr: src_short,
        radius: 10,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, 0);
    let aes = Aes128::new(&TEST_NWK_KEY);
    let mut nwk_buf = [0u8; MAX_PSDU_LEN];
    let nwk_len = encrypt_nwk_frame_into(&hdr, &aux, aps_bytes, &aes, &mut nwk_buf).unwrap();
    let mac_dst = if dst_short >= 0xFFF8 {
        0xFFFF
    } else {
        COORD_SHORT
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let mac_len = build_frame(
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
            dst_pan_id: Some(PAN_ID),
            dst_addr: Addr::Short(mac_dst),
            src_pan_id: None,
            src_addr: Addr::Short(src_short),
            aux_security: None,
            header_ies: &[],
            payload: &nwk_buf[..nwk_len],
        },
        &mut psdu,
    )
    .unwrap();
    let mut out = [0u8; MAX_PSDU_LEN + 16];
    let n = encode_spinel_frame(
        &SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &psdu[..mac_len],
        },
        &mut out,
    )
    .unwrap();
    out[..n].to_vec()
}

#[test]
fn ncp_r7_s11_2_device_annce_marks_snapshot_dirty_without_immediate_5s_flash() {
    let mut ncp = new_formed_ncp(1_000_000);
    let dev_short = 0x3101u16;
    let dev_ieee = 0x0015_8D00_9100_0001u64;

    let mut annce_aps =
        ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
    annce_aps.extend_from_slice(
        &DeviceAnnce {
            tsn: 1,
            nwk_addr: dev_short,
            ieee_addr: dev_ieee,
            capability: 0b0000_1110,
        }
        .encode(),
    );
    let before_snap = ncp.server().nv().get(0xF0, 0x0001, 0);
    ncp.feed_spinel_frame(
        &build_nwk_rx(
            dev_short,
            NWK_BROADCAST_RX_ON_IDLE,
            dev_ieee,
            1,
            1,
            &annce_aps,
        ),
        20_000_000,
    )
    .unwrap();
    // S11-2: Device_annce must NOT immediately flush snapshot to NVS (defers to 60 s periodic tick).
    let after_snap = ncp.server().nv().get(0xF0, 0x0001, 0);
    assert_eq!(before_snap, after_snap);
}

#[test]
fn ncp_r7_s11_4_gp_commissioning_requires_ep242_and_clamps_window_to_180s() {
    let mut ncp = new_formed_ncp(1_000_000);
    let rtr_short = 0x3201u16;
    let rtr_ieee = 0x0015_8D00_9200_0001u64;

    let make_comm_gpdf = |src_id: u32, mac_seq: u8| {
        let f = GpFrame {
            nwk_fcf: 0x8C,
            frame_type: GpFrameType::Data,
            auto_commissioning: false,
            ext_nwk_fcf_present: true,
            app_id: GpAppId::SrcId,
            security_level: GpSecurityLevel::NoSecurity,
            security_key: false,
            rx_after_tx: true,
            direction: GpDirection::FromZgpd,
            src_id: Some(src_id),
            src_ieee: None,
            endpoint: None,
            sec_frame_counter: None,
            command_id: 0xE0,
            command_payload: &[0x02, 0x11],
            mic: None,
            payload_offset: 0,
        };
        let mut gp_buf = [0u8; 32];
        let gp_len = encode_gp_frame_into(&f, &mut gp_buf).unwrap();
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
                    src_addr_mode: AddrMode::None,
                },
                seq_num: Some(mac_seq),
                dst_pan_id: Some(0xFFFF),
                dst_addr: Addr::Short(0xFFFF),
                src_pan_id: None,
                src_addr: Addr::None,
                aux_security: None,
                header_ies: &[],
                payload: &gp_buf[..gp_len],
            },
            &mut psdu,
        )
        .unwrap();
        let mut out = [0u8; MAX_PSDU_LEN + 16];
        let n = encode_spinel_frame(
            &SpinelFrame {
                header: SpinelHeader::new(Iid::Zigbee, 0),
                cmd: SpinelCmd::PropValueIs,
                prop: Some(SpinelProp::StreamRaw),
                payload: &psdu[..mac_len],
            },
            &mut out,
        )
        .unwrap();
        out[..n].to_vec()
    };

    let has_gp_comm_notif = |ncp: &mut ZigbeeNcp<InMemoryNvStore>| {
        decode_znp(&ncp.drain_znp_tx())
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
    };

    // 1. GP Proxy Commissioning Mode (cmd 0x02, enter=1, window_present=1, window=60000s) on EP 1 -> ignored!
    let mut non_gp_ep_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_GREEN_POWER, 1, false).encode();
    non_gp_ep_aps.extend_from_slice(&[0x09, 1, 0x02, 0x03, 0x60, 0xEA]); // window=60000s
    ncp.feed_spinel_frame(
        &build_nwk_rx(rtr_short, COORD_SHORT, rtr_ieee, 1, 1, &non_gp_ep_aps),
        2_000_000,
    )
    .unwrap();
    let _ = ncp.drain_znp_tx();
    ncp.feed_spinel_frame(&make_comm_gpdf(0x1122_3344, 1), 2_100_000)
        .unwrap();
    assert!(
        !has_gp_comm_notif(&mut ncp),
        "S11-4: non-EP242 frame must not activate GP commissioning mode"
    );

    // 2. Same command inbound OTA on EP 242 -> ignored (AA11-1: remote NWK-key holder cannot
    //    open GP commissioning mode over the air).
    let mut gp_ep_aps = ApsHeader {
        frame_type: zigbee_host::aps_zcl::ApsFrameType::Data,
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
    gp_ep_aps.extend_from_slice(&[0x09, 2, 0x02, 0x03, 0x60, 0xEA]); // window=60000s
    ncp.feed_spinel_frame(
        &build_nwk_rx(rtr_short, COORD_SHORT, rtr_ieee, 2, 2, &gp_ep_aps),
        2_500_000,
    )
    .unwrap();
    let _ = ncp.drain_znp_tx();
    ncp.feed_spinel_frame(&make_comm_gpdf(0x1122_3344, 1), 2_600_000)
        .unwrap();
    assert!(
        !has_gp_comm_notif(&mut ncp),
        "AA11-1: inbound OTA GP commissioning mode on EP 242 must be ignored"
    );

    // 3. Same command via local outbound AF_DATA_REQUEST on EP 242 -> accepted, window clamped to 180 s!
    let zcl_comm = [0x09u8, 2, 0x02, 0x03, 0x60, 0xEA]; // window=60000s
    let mut af_req = Vec::new();
    af_req.extend_from_slice(&0xFFFDu16.to_le_bytes()); // DstAddr (broadcast)
    af_req.push(ENDPOINT_GREEN_POWER); // DstEndpoint
    af_req.push(ENDPOINT_GREEN_POWER); // SrcEndpoint
    af_req.extend_from_slice(&CLUSTER_GREEN_POWER.to_le_bytes()); // ClusterId
    af_req.push(0x02); // TransId
    af_req.push(0x00); // Options
    af_req.push(0x1E); // Radius
    af_req.push(zcl_comm.len() as u8);
    af_req.extend_from_slice(&zcl_comm);
    let af_frame = MtFrame::new(MtCmdType::Sreq, MtSubsys::Af, af_cmd::DATA_REQUEST, af_req);
    ncp.feed_znp_bytes(&af_frame.encode(), 3_000_000);
    let _ = ncp.drain_znp_tx();

    // At +179 s -> still active, commissioning notification forwarded.
    ncp.feed_spinel_frame(&make_comm_gpdf(0x1122_3345, 2), 3_000_000 + 179_000_000)
        .unwrap();
    assert!(has_gp_comm_notif(&mut ncp));

    // At +181 s -> expired (clamped to 180 s, not 60000 s!), dropped.
    ncp.feed_spinel_frame(&make_comm_gpdf(0x1122_3346, 3), 3_000_000 + 181_000_000)
        .unwrap();
    assert!(
        !has_gp_comm_notif(&mut ncp),
        "S11-4: GP commissioning window must be clamped to 180 s"
    );
}

#[test]
fn ncp_r7_s12_3_allow_rejoins_with_wk_key_tracks_tc_require_key_exchange() {
    let mut ncp = new_formed_ncp(1_000_000);
    // Default tc_require_key_exchange on ZnpServer is true -> allow_rejoins_with_well_known_key == false.
    assert!(ncp.host().unwrap().tc_require_key_exchange());
    assert!(!ncp.host().unwrap().allow_rejoins_with_well_known_key());

    // Z2M sends APP_CNF_BDB_SET_TC_REQUIRE_KEY_EXCHANGE(false) -> allows legacy HA 1.2 rejoins.
    let disable_req = MtFrame::new(
        MtCmdType::Sreq,
        MtSubsys::AppCnf,
        app_cnf_cmd::BDB_SET_TC_REQUIRE_KEY_EXCHANGE,
        vec![0x00],
    );
    ncp.feed_znp_bytes(&disable_req.encode(), 2_000_000);
    assert!(!ncp.host().unwrap().tc_require_key_exchange());
    assert!(ncp.host().unwrap().allow_rejoins_with_well_known_key());

    // Re-enabling tc_require_key_exchange(true) disables well-known-key rejoins again.
    let enable_req = MtFrame::new(
        MtCmdType::Sreq,
        MtSubsys::AppCnf,
        app_cnf_cmd::BDB_SET_TC_REQUIRE_KEY_EXCHANGE,
        vec![0x01],
    );
    ncp.feed_znp_bytes(&enable_req.encode(), 3_000_000);
    assert!(ncp.host().unwrap().tc_require_key_exchange());
    assert!(!ncp.host().unwrap().allow_rejoins_with_well_known_key());
}

#[test]
fn ncp_r7_s12_5_s12_7_live_nv_overlay_aps_link_key_table_slice_and_direct_children() {
    let mut ncp = new_formed_ncp(1_000_000);
    let key1 = [0xAAu8; 16];
    let host = ncp.host_mut().unwrap();
    host.import_backup_device(0x4001, 0x0015_8D00_9300_0001, None);
    host.import_backup_device(0x4002, 0x0015_8D00_9300_0002, Some(key1));
    assert!(host.mark_backup_end_device(0x4002, false));

    // Read NV_APS_LINK_KEY_TABLE via SYS_NV_READ (sliced directly into stack buffer).
    let read_lkt = SysNvReadReq {
        sys_id: NV_SYS_ID_OSAL,
        item_id: NV_APS_LINK_KEY_TABLE,
        sub_id: NV_OSAL_SUB_ID,
        offset: 0,
        len: 12,
    };
    ncp.feed_znp_bytes(&read_lkt.to_frame().encode(), 2_000_000);
    let rsps = decode_znp(&ncp.drain_znp_tx());
    let lkt_rsp = rsps
        .iter()
        .find(|f| f.subsys == MtSubsys::Sys && f.cmd1 == sys_cmd::NV_READ)
        .expect("NV_APS_LINK_KEY_TABLE SRSP");
    assert_eq!(lkt_rsp.payload[0], 0x00); // Success
    assert_eq!(lkt_rsp.payload[1], 12);
    let data = &lkt_rsp.payload[2..14];
    assert_eq!(u16::from_le_bytes([data[0], data[1]]), 64); // cap=64
    assert_eq!(u16::from_le_bytes([data[2], data[3]]), 1); // ami=1 (0x...0002)
    assert_eq!(u16::from_le_bytes([data[4], data[5]]), 0); // key_nv_id=0

    // Read EX_APS_KEY_DATA_TABLE[0] -> O(1) lookup returns key1.
    let read_kd = SysNvReadReq {
        sys_id: NV_SYS_ID_ZSTACK,
        item_id: EX_APS_KEY_DATA_TABLE,
        sub_id: 0,
        offset: 0,
        len: 24,
    };
    ncp.feed_znp_bytes(&read_kd.to_frame().encode(), 2_100_000);
    let kd_rsps = decode_znp(&ncp.drain_znp_tx());
    let kd_rsp = kd_rsps
        .iter()
        .find(|f| f.subsys == MtSubsys::Sys && f.cmd1 == sys_cmd::NV_READ)
        .expect("EX_APS_KEY_DATA_TABLE SRSP");
    assert_eq!(kd_rsp.payload[0], 0x00);
    assert_eq!(&kd_rsp.payload[2..18], &key1);

    // Read EX_DEVICE_LIST[0] -> binary_search ami_idx == 1, short == 0x4002.
    let read_dl = SysNvReadReq {
        sys_id: NV_SYS_ID_ZSTACK,
        item_id: EX_DEVICE_LIST,
        sub_id: 0,
        offset: 0,
        len: 28,
    };
    ncp.feed_znp_bytes(&read_dl.to_frame().encode(), 2_200_000);
    let dl_rsps = decode_znp(&ncp.drain_znp_tx());
    let dl_rsp = dl_rsps
        .iter()
        .find(|f| f.subsys == MtSubsys::Sys && f.cmd1 == sys_cmd::NV_READ)
        .expect("EX_DEVICE_LIST SRSP");
    assert_eq!(dl_rsp.payload[0], 0x00);
    assert_eq!(
        u16::from_le_bytes([dl_rsp.payload[2], dl_rsp.payload[3]]),
        0x4002
    );
    assert_eq!(
        u16::from_le_bytes([dl_rsp.payload[4], dl_rsp.payload[5]]),
        1
    );
}
