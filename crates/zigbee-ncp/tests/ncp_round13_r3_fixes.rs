//! Round 3 blind-audit regression tests for `zigbee-znp` and `zigbee-ncp` (Items 1–14).

use ieee802154_core::aes_ccm::Aes128;
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, encode_stream_raw_rx, Iid, SpinelCmd, SpinelFrame,
    SpinelHeader, SpinelProp, StreamRawRxMeta, SPINEL_MD_FLAG_BAD_FCS, SPINEL_MD_FLAG_TX,
};
use zigbee_host::{
    decrypt_nwk_frame_with_cipher, encode_gp_frame_into, encrypt_gp_frame_into, parse_leave_cmd,
    GpAppId, GpDirection, GpFrame, GpFrameType, GpSecurityLevel, CLUSTER_GREEN_POWER,
    CLUSTER_ON_OFF, ENDPOINT_GREEN_POWER, NWK_CMD_LEAVE, PROFILE_HA,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::nv::{
    EX_BINDING_TABLE, EX_NWK_SEC_MATERIAL_TABLE, EX_TCLK_IC_TABLE, NV_ADDRMGR,
    NV_APS_LINK_KEY_TABLE, NV_DEVICE_LIST, NV_NWKKEY, NV_PANID, NV_PRECFGKEY, NV_STARTUP_OPTION,
    NV_SYS_ID_ZSTACK,
};
use zigbee_znp::{
    af_cmd, bdb_mode, bdb_notif_mode, gp_cmd, sys_cmd, zdo_cmd, AfDataRequest, AfIncomingMsg,
    AfRegisterReq, AppCnfBdbCommissioningNotification, AppCnfBdbStartCommissioningReq,
    InMemoryNvStore, MtCmdType, MtFrame, MtFrameDecoder, MtSubsys, NvStore,
    SapiReadConfigurationReq, SapiReadConfigurationRsp, SysOsalNvDeleteReq, SysOsalNvItemInitReq,
    SysOsalNvWriteExtReq, SysResetReq, ZnpServer, ZnpStatus,
};

const COORD_IEEE: u64 = 0x0012_4B00_26B4_3333;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x03,
];
const TEST_TCLK_SEED: [u8; 32] = [0x6Cu8; 32];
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
        in_clusters: vec![CLUSTER_ON_OFF],
        out_clusters: vec![CLUSTER_ON_OFF],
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

fn new_formed_ncp(now_us: u64) -> ZigbeeNcp<InMemoryNvStore> {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PANID, &PAN_ID.to_le_bytes());
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    form_ncp(&mut ncp, now_us);
    ncp
}

fn wrap_gp_mac_spinel(gp_nwk: &[u8], mac_seq: u8) -> Vec<u8> {
    let builder = FrameBuilder {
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
        payload: gp_nwk,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(&builder, &mut psdu).unwrap();
    let mut sp_buf = [0u8; MAX_PSDU_LEN + 32];
    let sp_len = encode_spinel_frame(
        &SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &psdu[..psdu_len],
        },
        &mut sp_buf,
    )
    .unwrap();
    sp_buf[..sp_len].to_vec()
}

/// Items 1 & 2: `SYS_OSAL_NV_WRITE_EXT` uses 1-byte `Len` (SWRA198 §3.8.1.35) and
/// `APP_CNF_BDB_COMMISSIONING_NOTIFICATION` uses `bdb_notif_mode::FORMATION` (`0x02`).
#[test]
fn r3_osal_nv_write_ext_u8_len_and_bdb_notif_formation_0x02() {
    let mut server = ZnpServer::new(InMemoryNvStore::new(), COORD_IEEE.to_le_bytes());

    let req = SysOsalNvWriteExtReq {
        id: 0x0420,
        offset: 0x0002,
        value: vec![0xAA, 0xBB, 0xCC],
    };
    let frame = req.to_frame();
    // [id(2), offset(2), len(1), value(3)] = 8 bytes
    assert_eq!(
        frame.payload,
        vec![0x20, 0x04, 0x02, 0x00, 0x03, 0xAA, 0xBB, 0xCC]
    );
    assert_eq!(SysOsalNvWriteExtReq::decode(&frame.payload).unwrap(), req);

    let out = server.handle_frame(&frame);
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(
        server.nv().get_osal(0x0420).as_deref(),
        Some(&[0, 0, 0xAA, 0xBB, 0xCC][..])
    );

    // 4-byte payload (< 5) -> InvalidParam
    let short_out = server.handle_frame(&MtFrame::sreq(
        MtSubsys::Sys,
        sys_cmd::OSAL_NV_WRITE_EXT,
        vec![0x20, 0x04, 0x00, 0x00],
    ));
    assert_eq!(
        short_out.responses[0].payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );

    // BDB formation notification uses mode 0x02 (FORMATION), not 0x04 (TOUCHLINK).
    let inds = server.set_network_formed(PAN_ID, COORD_IEEE.to_le_bytes(), 15);
    let notif = AppCnfBdbCommissioningNotification::decode(&inds[1].payload).unwrap();
    assert_eq!(notif.commissioning_mode, bdb_notif_mode::FORMATION);
    assert_eq!(notif.commissioning_mode, 0x02);
}

/// Items 3 & 9: Local `ZDO_*_REQ` checks `NWKAddrOfInterest`, `SIMPLE_DESC_REQ` distinguishes
/// `0x83` (`NOT_ACTIVE`) vs `0x82` (`INVALID_EP`), and `NODE_DESC_RSP` aligns buffer sizes to 82.
#[test]
fn r3_local_zdo_nwk_addr_of_interest_simple_desc_status_and_node_desc_82() {
    let mut server = ZnpServer::new(InMemoryNvStore::new(), COORD_IEEE.to_le_bytes());

    // Register EP 1 so EP 2 is valid-but-inactive (0x83) and EP 0 / 241 are invalid (0x82).
    let _ = server.handle_frame(
        &AfRegisterReq {
            endpoint: 1,
            app_prof_id: PROFILE_HA,
            app_device_id: 0x0005,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![0x0006],
            out_clusters: vec![],
        }
        .to_frame(),
    );

    // Non-coordinator NWKAddrOfInterest (0x1234) with DstAddr == 0x0000 -> 0x81 DEVICE_NOT_FOUND
    for (req_cmd, rsp_cmd, extra) in [
        (zdo_cmd::ACTIVE_EP_REQ, zdo_cmd::ACTIVE_EP_RSP, vec![]),
        (zdo_cmd::NODE_DESC_REQ, zdo_cmd::NODE_DESC_RSP, vec![]),
        (zdo_cmd::SIMPLE_DESC_REQ, zdo_cmd::SIMPLE_DESC_RSP, vec![1]),
        (zdo_cmd::POWER_DESC_REQ, zdo_cmd::POWER_DESC_RSP, vec![]),
        (
            zdo_cmd::MATCH_DESC_REQ,
            zdo_cmd::MATCH_DESC_RSP,
            vec![0x04, 0x01, 0x00, 0x00],
        ),
    ] {
        let mut payload = vec![0x00, 0x00, 0x34, 0x12];
        payload.extend_from_slice(&extra);
        let out = server.handle_frame(&MtFrame::sreq(MtSubsys::Zdo, req_cmd, payload));
        assert_eq!(out.responses.len(), 2, "cmd 0x{req_cmd:02X}");
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert_eq!(out.responses[1].cmd1, rsp_cmd);
        assert_eq!(&out.responses[1].payload[0..2], &[0x00, 0x00]);
        assert_eq!(out.responses[1].payload[2], 0x81, "cmd 0x{req_cmd:02X}");
        assert_eq!(&out.responses[1].payload[3..5], &[0x34, 0x12]);
    }

    // MATCH_DESC_REQ with broadcast NWKAddrOfInterest (0xFFFD) still matches coordinator.
    let match_bcast = server.handle_frame(&MtFrame::sreq(
        MtSubsys::Zdo,
        zdo_cmd::MATCH_DESC_REQ,
        vec![0x00, 0x00, 0xFD, 0xFF, 0x04, 0x01, 0x01, 0x06, 0x00, 0x00],
    ));
    assert_eq!(
        match_bcast.responses[1].payload[2],
        ZnpStatus::Success.as_u8()
    );
    assert_eq!(match_bcast.responses[1].payload[5], 1);
    assert_eq!(match_bcast.responses[1].payload[6], 1);

    // SIMPLE_DESC_REQ for inactive valid EP 2 -> 0x83; invalid EP 0 and 241 -> 0x82.
    let ep2 = server.handle_frame(&MtFrame::sreq(
        MtSubsys::Zdo,
        zdo_cmd::SIMPLE_DESC_REQ,
        vec![0x00, 0x00, 0x00, 0x00, 2],
    ));
    assert_eq!(ep2.responses[1].payload[2], 0x83);

    for invalid_ep in [0u8, 241u8, 255u8] {
        let rsp = server.handle_frame(&MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::SIMPLE_DESC_REQ,
            vec![0x00, 0x00, 0x00, 0x00, invalid_ep],
        ));
        assert_eq!(rsp.responses[1].payload[2], 0x82, "ep={invalid_ep}");
    }

    // NODE_DESC_REQ for coordinator -> maxbuffersize=82, maxintransfersize=82, maxouttransfersize=82.
    let nd = server.handle_frame(&MtFrame::sreq(
        MtSubsys::Zdo,
        zdo_cmd::NODE_DESC_REQ,
        vec![0x00, 0x00, 0x00, 0x00],
    ));
    let p = &nd.responses[1].payload;
    assert_eq!(p[2], ZnpStatus::Success.as_u8());
    assert_eq!(p[10], 82);
    assert_eq!(u16::from_le_bytes([p[11], p[12]]), 82);
    assert_eq!(u16::from_le_bytes([p[15], p[16]]), 82);
}

/// Item 4: Intercept `DstAddr == 0x0000` for `ZDO_BIND_REQ`/`ZDO_UNBIND_REQ` (`0x84`) and
/// `ZDO_MGMT_LEAVE_REQ` (encrypted NWK Leave to known child + `0x00`, or `0x81` if unknown).
#[test]
fn r3_coord_bind_unbind_not_supported_and_mgmt_leave_sends_nwk_leave() {
    let mut ncp = new_formed_ncp(1_000);

    // 1. BIND_REQ and UNBIND_REQ to 0x0000 -> local RSP with 0x84 (NOT_SUPPORTED), no RF TX.
    for (req_cmd, rsp_cmd) in [
        (zdo_cmd::BIND_REQ, zdo_cmd::BIND_RSP),
        (zdo_cmd::UNBIND_REQ, zdo_cmd::UNBIND_RSP),
    ] {
        let mut payload = vec![0x00, 0x00]; // DstAddr = 0x0000
        payload.extend_from_slice(&COORD_IEEE.to_le_bytes());
        payload.push(1); // SrcEp
        payload.extend_from_slice(&0x0006u16.to_le_bytes());
        payload.push(0x01); // DstAddrMode = group
        payload.extend_from_slice(&0x1234u16.to_le_bytes());
        ncp.feed_znp_bytes(
            &MtFrame::sreq(MtSubsys::Zdo, req_cmd, payload).encode(),
            2_000,
        );
        let znp = decode_znp(&ncp.drain_znp_tx());
        let rsp = znp
            .iter()
            .find(|f| {
                f.cmd_type == MtCmdType::Areq && f.subsys == MtSubsys::Zdo && f.cmd1 == rsp_cmd
            })
            .expect("expected local BIND/UNBIND_RSP");
        assert_eq!(rsp.payload, vec![0x00, 0x00, 0x84]);
        assert!(ncp.drain_spinel_tx().is_empty());
    }

    // 2. MGMT_LEAVE_REQ to 0x0000 for unknown IEEE -> 0x81 (DEVICE_NOT_FOUND), no RF TX.
    let unknown_ieee: u64 = 0x0015_8D00_DEAD_BEEF;
    let mut leave_unknown = vec![0x00, 0x00];
    leave_unknown.extend_from_slice(&unknown_ieee.to_le_bytes());
    leave_unknown.push(0x01); // rejoin = true
    ncp.feed_znp_bytes(
        &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_LEAVE_REQ, leave_unknown).encode(),
        3_000,
    );
    let znp = decode_znp(&ncp.drain_znp_tx());
    let rsp = znp
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::MGMT_LEAVE_RSP
        })
        .expect("expected local MGMT_LEAVE_RSP");
    assert_eq!(rsp.payload, vec![0x00, 0x00, 0x81]);
    assert!(ncp.drain_spinel_tx().is_empty());

    // 3. Register a known device via import_backup_device, then send MGMT_LEAVE_REQ to 0x0000.
    let child_short: u16 = 0x4567;
    let child_ieee: u64 = 0x0015_8D00_1122_3344;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(child_short, child_ieee, None);

    let mut leave_known = vec![0x00, 0x00];
    leave_known.extend_from_slice(&child_ieee.to_le_bytes());
    leave_known.push(0x03); // rejoin=1 (bit 0) | remove_children=1 (bit 1)
    ncp.feed_znp_bytes(
        &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_LEAVE_REQ, leave_known).encode(),
        4_000,
    );
    let znp = decode_znp(&ncp.drain_znp_tx());
    let rsp = znp
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::MGMT_LEAVE_RSP
        })
        .expect("expected local MGMT_LEAVE_RSP");
    assert_eq!(rsp.payload, vec![0x00, 0x00, ZnpStatus::Success.as_u8()]);

    // Verify encrypted NWK Leave command was transmitted over Spinel to child_short.
    let spinel = ncp.drain_spinel_tx();
    assert!(!spinel.is_empty(), "must transmit encrypted NWK Leave");
    let sp = decode_spinel_frame(&spinel[0]).unwrap();
    let mac = parse_frame(sp.payload).unwrap();
    assert_eq!(mac.prefix.dst_addr, Addr::Short(child_short));
    let cipher = Aes128::new(&TEST_NWK_KEY);
    let dec = decrypt_nwk_frame_with_cipher(mac.payload, &cipher, Some(COORD_IEEE)).unwrap();
    assert_eq!(dec.payload[0], NWK_CMD_LEAVE);
    let parsed_leave = parse_leave_cmd(&dec.payload).unwrap();
    assert!(parsed_leave.request);
    assert!(parsed_leave.rejoin);
    assert!(parsed_leave.remove_children);
}

/// Items 5, 6 & 7: Green Power NoSecurity downgrade drop, `SecurityKeyType` preservation,
/// `Exit mode` bit 0 on `GP Pairing`, and unverified commissioning burst dedup.
#[test]
fn r3_gp_downgrade_drop_key_type_exit_on_pairing_and_burst_dedup() {
    let mut ncp = new_formed_ncp(1_000);
    let gpd_src_id: u32 = 0x0102_0304;
    let gpd_key: [u8; 16] = [0xA5u8; 16];

    // Enter GP Proxy Commissioning Mode with ExitOnPairing (options bit 2 = 0x04) + Action=Enter (0x01) + WindowPresent (0x02)
    let comm_enter = AfDataRequest {
        dst_addr: 0xFFFD,
        dst_endpoint: ENDPOINT_GREEN_POWER,
        src_endpoint: ENDPOINT_GREEN_POWER,
        cluster_id: CLUSTER_GREEN_POWER,
        trans_id: 1,
        options: 0,
        radius: 30,
        data: vec![0x09, 0x01, 0x02, 0x07, 60, 0], // options=0x07 (enter|window|exit_on_pairing), 60s
    };
    ncp.feed_znp_bytes(&comm_enter.to_frame().encode(), 2_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // Item 7b: Unverified secured GPDF burst (same FC=77 twice within 2s) deduplicates 2nd frame.
    let unknown_gpd: u32 = 0x0506_0708;
    let unknown_key = [0x33u8; 16];
    let gp_frame = GpFrame {
        nwk_fcf: 0,
        frame_type: GpFrameType::Data,
        auto_commissioning: false,
        ext_nwk_fcf_present: true,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        security_key: true,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: Some(unknown_gpd),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: Some(77),
        payload_offset: 0,
        command_id: 0x20,
        command_payload: &[],
        mic: None,
    };
    let mut gp_buf = [0u8; 96];
    let gp_len = encrypt_gp_frame_into(&gp_frame, &unknown_key, &mut gp_buf).unwrap();
    let burst_sp = wrap_gp_mac_spinel(&gp_buf[..gp_len], 1);

    ncp.feed_spinel_frame(&burst_sp, 3_000).unwrap();
    let first = decode_znp(&ncp.drain_znp_tx());
    assert!(
        first
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG),
        "first unverified burst frame must forward 0x04"
    );

    // Second identical burst frame 50 ms later -> deduplicated!
    ncp.feed_spinel_frame(&burst_sp, 53_000).unwrap();
    let second = decode_znp(&ncp.drain_znp_tx());
    assert!(
        !second
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG),
        "duplicate unverified burst frame within 2 s must be dropped"
    );

    // Item 6 & 7a: Send ZCL GP Pairing (add_sink=1, key_present=1, sec_key_type=7 = Derived individual key)
    // This should (a) store sec_key_type=7 and (b) exit commissioning mode because ExitOnPairing was set.
    // opts: app_id=0 (bits 0..2), add_sink=1 (bit 3), remove_gpd=0 (bit 4), comm_mode=1 (bits 5..6 -> 2B group),
    // sec_level=3 (bits 9..10), sec_key_type=7 (bits 11..13), key_present=1 (bit 15).
    let pairing_opts: u32 = (1 << 3) | (1 << 5) | (3 << 9) | (7 << 11) | (1 << 15);
    let mut pairing_zcl = vec![0x09, 0x02, 0x01]; // FCF=0x09 (cluster-specific, server-to-client), TSN=2, Cmd=0x01
    pairing_zcl.extend_from_slice(&pairing_opts.to_le_bytes()[..3]);
    pairing_zcl.extend_from_slice(&gpd_src_id.to_le_bytes());
    pairing_zcl.extend_from_slice(&0x1111u16.to_le_bytes()); // SinkGroupID
    pairing_zcl.push(0x02); // DeviceID
    pairing_zcl.extend_from_slice(&gpd_key);
    let pairing_req = AfDataRequest {
        dst_addr: 0xFFFD,
        dst_endpoint: ENDPOINT_GREEN_POWER,
        src_endpoint: ENDPOINT_GREEN_POWER,
        cluster_id: CLUSTER_GREEN_POWER,
        trans_id: 2,
        options: 0,
        radius: 30,
        data: pairing_zcl,
    };
    ncp.feed_znp_bytes(&pairing_req.to_frame().encode(), 60_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // Verify commissioning mode exited on GP Pairing: another unverified frame (after 2s window) is dropped!
    ncp.feed_spinel_frame(&burst_sp, 3_000_000).unwrap();
    let after_exit = decode_znp(&ncp.drain_znp_tx());
    assert!(
        !after_exit
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG),
        "ExitOnPairing must have closed commissioning mode"
    );

    // Item 5: Unsecured (NoSecurity) GPDF from gpd_src_id MUST be dropped because key is provisioned!
    let unsec_gp = GpFrame {
        nwk_fcf: 0,
        frame_type: GpFrameType::Data,
        auto_commissioning: false,
        ext_nwk_fcf_present: true,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::NoSecurity,
        security_key: false,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: Some(gpd_src_id),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: None,
        payload_offset: 0,
        command_id: 0x20,
        command_payload: &[],
        mic: None,
    };
    let mut unsec_buf = [0u8; 64];
    let unsec_len = encode_gp_frame_into(&unsec_gp, &mut unsec_buf).unwrap();
    ncp.feed_spinel_frame(&wrap_gp_mac_spinel(&unsec_buf[..unsec_len], 2), 3_100_000)
        .unwrap();
    let dropped = decode_znp(&ncp.drain_znp_tx());
    assert!(
        !dropped
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG),
        "NoSecurity downgrade frame for keyed GPD must be silently dropped"
    );

    // Item 6: Valid secured GPDF from gpd_src_id emits GP Notification with preserved sec_key_type=7 (bits 8..10).
    let sec_gp = GpFrame {
        nwk_fcf: 0,
        frame_type: GpFrameType::Data,
        auto_commissioning: false,
        ext_nwk_fcf_present: true,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        security_key: true,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: Some(gpd_src_id),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: Some(10),
        payload_offset: 0,
        command_id: 0x20,
        command_payload: &[],
        mic: None,
    };
    let mut sec_buf = [0u8; 96];
    let sec_len = encrypt_gp_frame_into(&sec_gp, &gpd_key, &mut sec_buf).unwrap();
    ncp.feed_spinel_frame(&wrap_gp_mac_spinel(&sec_buf[..sec_len], 3), 3_200_000)
        .unwrap();
    let znp = decode_znp(&ncp.drain_znp_tx());
    let af_frame = znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
        .expect("expected GP Notification");
    let af = AfIncomingMsg::decode(&af_frame.payload).unwrap();
    assert_eq!(af.data[2], 0x00); // GP Notification
    let notif_opts = u16::from_le_bytes([af.data[3], af.data[4]]);
    let emitted_key_type = (notif_opts >> 8) & 0x07;
    assert_eq!(
        emitted_key_type, 7,
        "must preserve sec_key_type=7 from GP Pairing"
    );

    // Also test GP_SEC_RSP updating sec_key_type to 2 (GPD Group key).
    let mut sec_rsp = vec![0u8; 38];
    sec_rsp[0] = 0x00;
    sec_rsp[3..7].copy_from_slice(&gpd_src_id.to_le_bytes());
    sec_rsp[17] = 2; // key_type = 2
    sec_rsp[18..34].copy_from_slice(&gpd_key);
    ncp.feed_znp_bytes(
        &MtFrame::sreq(MtSubsys::Gp, gp_cmd::SEC_RSP, sec_rsp).encode(),
        3_300_000,
    );
    let _ = ncp.drain_znp_tx();

    let sec_gp2 = GpFrame {
        sec_frame_counter: Some(11),
        ..sec_gp
    };
    let sec_len2 = encrypt_gp_frame_into(&sec_gp2, &gpd_key, &mut sec_buf).unwrap();
    ncp.feed_spinel_frame(&wrap_gp_mac_spinel(&sec_buf[..sec_len2], 4), 3_400_000)
        .unwrap();
    let znp2 = decode_znp(&ncp.drain_znp_tx());
    let af2 = AfIncomingMsg::decode(
        &znp2
            .iter()
            .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
            .unwrap()
            .payload,
    )
    .unwrap();
    let notif_opts2 = u16::from_le_bytes([af2.data[3], af2.data[4]]);
    assert_eq!(
        (notif_opts2 >> 8) & 0x07,
        2,
        "must preserve sec_key_type=2 from GP_SEC_RSP"
    );
}

/// Item 8: Validate ZDO SREQ minimum payload lengths in `server.rs` and 21-byte OTA body
/// for `BIND_REQ`/`UNBIND_REQ` with `DstAddrMode == 0x03` in `mt_zdo.rs`.
#[test]
fn r3_zdo_sreq_min_lengths_and_bind_ieee_21_byte_body() {
    let mut server = ZnpServer::new(InMemoryNvStore::new(), COORD_IEEE.to_le_bytes());
    for (cmd1, short_payload) in [
        (zdo_cmd::NWK_ADDR_REQ, vec![0u8; 9]),
        (zdo_cmd::IEEE_ADDR_REQ, vec![0u8; 3]),
        (zdo_cmd::BIND_REQ, vec![0u8; 15]),
        (zdo_cmd::UNBIND_REQ, vec![0u8; 15]),
        (zdo_cmd::MGMT_LQI_REQ, vec![0u8; 2]),
        (zdo_cmd::MGMT_RTG_REQ, vec![0u8; 2]),
        (zdo_cmd::MGMT_BIND_REQ, vec![0u8; 2]),
        (zdo_cmd::MGMT_LEAVE_REQ, vec![0u8; 10]),
    ] {
        let out = server.handle_frame(&MtFrame::sreq(MtSubsys::Zdo, cmd1, short_payload));
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()],
            "cmd 0x{cmd1:02X} must reject short payload"
        );
        assert!(out.actions.is_empty());
    }

    // BIND_REQ with DstAddrMode == 0x03 (IEEE) and only 22 bytes (< 23) -> InvalidParam.
    let mut short_ieee_bind = vec![0u8; 22];
    short_ieee_bind[0..2].copy_from_slice(&0x1234u16.to_le_bytes());
    short_ieee_bind[13] = 0x03;
    let out = server.handle_frame(&MtFrame::sreq(
        MtSubsys::Zdo,
        zdo_cmd::BIND_REQ,
        short_ieee_bind,
    ));
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );
    assert!(out.actions.is_empty());
}

/// Items 10, 11 & 12: `SYS_OSAL_NV_DELETE` validates existence & length, `SYS_RESET_REQ`
/// `clear_state` wipes `EX_BINDING_TABLE`, `EX_TCLK_IC_TABLE`, `NV_DEVICE_LIST`, `NV_ADDRMGR`,
/// and `set_network_formed` uses `existing_fc.max(nwk_key_fc)`.
#[test]
fn r3_osal_nv_delete_clear_state_tables_and_set_network_formed_fc_max() {
    let mut server = ZnpServer::new(InMemoryNvStore::new(), COORD_IEEE.to_le_bytes());

    // Item 10: OSAL_NV_DELETE on missing item -> NvItemUninit (0x09)
    let out = server.handle_frame(
        &SysOsalNvDeleteReq {
            id: 0x0455,
            item_len: 4,
        }
        .to_frame(),
    );
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::NvItemUninit.as_u8()]
    );

    // Create 4-byte item; delete with wrong length (8) -> NvBadItemLen (0x0C) without deleting
    let _ = server.handle_frame(
        &SysOsalNvItemInitReq {
            id: 0x0455,
            item_len: 4,
            init_data: vec![1, 2, 3, 4],
        }
        .to_frame(),
    );
    let out = server.handle_frame(
        &SysOsalNvDeleteReq {
            id: 0x0455,
            item_len: 8,
        }
        .to_frame(),
    );
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::NvBadItemLen.as_u8()]
    );
    assert_eq!(
        server.nv().get_osal(0x0455).as_deref(),
        Some(&[1, 2, 3, 4][..])
    );

    // Delete with matching length (4) -> Success (0x00)
    let out = server.handle_frame(
        &SysOsalNvDeleteReq {
            id: 0x0455,
            item_len: 4,
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert!(server.nv().get_osal(0x0455).is_none());

    // Item 11: clear_state deletes EX_BINDING_TABLE, EX_TCLK_IC_TABLE, NV_DEVICE_LIST, NV_ADDRMGR
    server
        .nv_mut()
        .set(NV_SYS_ID_ZSTACK, EX_BINDING_TABLE, 0, &[1, 2, 3]);
    server
        .nv_mut()
        .set(NV_SYS_ID_ZSTACK, EX_TCLK_IC_TABLE, 0, &[4, 5, 6]);
    server.nv_mut().set_osal(NV_DEVICE_LIST, &[7, 8]);
    server.nv_mut().set_osal(NV_ADDRMGR, &[9, 10]);
    server.nv_mut().set_osal(NV_STARTUP_OPTION, &[0x02]); // clear_state
    let _ = server.handle_frame(&SysResetReq { reset_type: 1 }.to_frame());
    assert!(server
        .nv()
        .get(NV_SYS_ID_ZSTACK, EX_BINDING_TABLE, 0)
        .is_none());
    assert!(server
        .nv()
        .get(NV_SYS_ID_ZSTACK, EX_TCLK_IC_TABLE, 0)
        .is_none());
    assert!(server.nv().get_osal(NV_DEVICE_LIST).is_none());
    assert!(server.nv().get_osal(NV_ADDRMGR).is_none());

    // Item 12: set_network_formed takes max of EX_NWK_SEC_MATERIAL_TABLE FC and NV_NWKKEY FC.
    let mut nwk_key_blob = [0u8; 21];
    nwk_key_blob[1..17].copy_from_slice(&TEST_NWK_KEY);
    nwk_key_blob[17..21].copy_from_slice(&50_000u32.to_le_bytes());
    server.nv_mut().set_osal(NV_NWKKEY, &nwk_key_blob);
    let mut sec_mat_blob = [0u8; 12];
    sec_mat_blob[0..4].copy_from_slice(&1_000u32.to_le_bytes());
    server.nv_mut().set(
        NV_SYS_ID_ZSTACK,
        EX_NWK_SEC_MATERIAL_TABLE,
        0,
        &sec_mat_blob,
    );

    let _ = server.set_network_formed(PAN_ID, COORD_IEEE.to_le_bytes(), 15);
    let sec_mat_after = server
        .nv()
        .get(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0)
        .unwrap();
    let nwk_key_after = server.nv().get_osal(NV_NWKKEY).unwrap();
    assert_eq!(
        u32::from_le_bytes([
            sec_mat_after[0],
            sec_mat_after[1],
            sec_mat_after[2],
            sec_mat_after[3]
        ]),
        50_000
    );
    assert_eq!(
        u32::from_le_bytes([
            nwk_key_after[17],
            nwk_key_after[18],
            nwk_key_after[19],
            nwk_key_after[20]
        ]),
        50_000
    );
}

/// Item 13: `SAPI_READ_CONFIGURATION` falls back to virtual NV defaults, and `commands.rs`
/// `to_frame()` builders clamp both length prefix and payload slice consistently.
#[test]
fn r3_sapi_read_config_virtual_defaults_and_commands_length_clamping() {
    let mut server = ZnpServer::new(InMemoryNvStore::new(), COORD_IEEE.to_le_bytes());

    // NV_APS_LINK_KEY_TABLE (0x4C) is a virtual default when not explicitly stored.
    assert!(server.nv().get_osal(NV_APS_LINK_KEY_TABLE).is_none());
    let out = server.handle_frame(
        &SapiReadConfigurationReq {
            config_id: NV_APS_LINK_KEY_TABLE as u8,
        }
        .to_frame(),
    );
    let rsp = SapiReadConfigurationRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(rsp.status, ZnpStatus::Success.as_u8());
    assert_eq!(rsp.config_id, NV_APS_LINK_KEY_TABLE as u8);
    assert!(!rsp.value.is_empty());

    // Oversized value in SysOsalNvWriteExtReq::to_frame() clamps BOTH prefix and payload to 255.
    let big_req = SysOsalNvWriteExtReq {
        id: 0x0401,
        offset: 0,
        value: vec![0xAB; 300],
    };
    let big_frame = big_req.to_frame();
    assert_eq!(big_frame.payload[4], 255);
    assert_eq!(big_frame.payload.len(), 5 + 255);
    let decoded = SysOsalNvWriteExtReq::decode(&big_frame.payload).unwrap();
    assert_eq!(decoded.value.len(), 255);
}

/// Item 14: Spinel `STREAM_RAW` filters `SPINEL_MD_FLAG_TX`, `SPINEL_MD_FLAG_BAD_FCS`, and
/// `rx_error != 0`; `gp_replay` advance flushes snapshot at 60 s (not 30 min).
#[test]
fn r3_spinel_stream_raw_meta_filter_and_fast_gp_replay_persistence() {
    let mut ncp = new_formed_ncp(1_000);
    let gpd_src_id: u32 = 0x090A_0B0C;
    let gpd_key: [u8; 16] = [0x77u8; 16];

    // Provision GP key via GP_SEC_RSP (flushes initial snapshot at t=2_000).
    let mut sec_rsp = vec![0u8; 38];
    sec_rsp[0] = 0x00;
    sec_rsp[3..7].copy_from_slice(&gpd_src_id.to_le_bytes());
    sec_rsp[17] = 4;
    sec_rsp[18..34].copy_from_slice(&gpd_key);
    ncp.feed_znp_bytes(
        &MtFrame::sreq(MtSubsys::Gp, gp_cmd::SEC_RSP, sec_rsp).encode(),
        2_000,
    );
    let _ = ncp.drain_znp_tx();

    // Build a valid secured GP frame wrapped in IEEE 802.15.4 MAC PSDU.
    let gp = GpFrame {
        nwk_fcf: 0,
        frame_type: GpFrameType::Data,
        auto_commissioning: false,
        ext_nwk_fcf_present: true,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        security_key: true,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: Some(gpd_src_id),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: Some(42),
        payload_offset: 0,
        command_id: 0x20,
        command_payload: &[],
        mic: None,
    };
    let mut gp_buf = [0u8; 96];
    let gp_len = encrypt_gp_frame_into(&gp, &gpd_key, &mut gp_buf).unwrap();
    let mac_builder = FrameBuilder {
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
        seq_num: Some(1),
        dst_pan_id: Some(0xFFFF),
        dst_addr: Addr::Short(0xFFFF),
        src_pan_id: None,
        src_addr: Addr::None,
        aux_security: None,
        header_ies: &[],
        payload: &gp_buf[..gp_len],
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(&mac_builder, &mut psdu).unwrap();

    // Feed with TX echo, BAD_FCS, and rx_error != 0 -> all MUST be filtered out!
    for bad_meta in [
        StreamRawRxMeta {
            rssi: -40,
            noise_floor: -90,
            flags: SPINEL_MD_FLAG_TX,
            channel: 15,
            lqi: 200,
            timestamp_us: 3_000,
            rx_error: 0,
            ack_key_id: 0,
            ack_frame_counter: 0,
        },
        StreamRawRxMeta {
            rssi: -40,
            noise_floor: -90,
            flags: SPINEL_MD_FLAG_BAD_FCS,
            channel: 15,
            lqi: 200,
            timestamp_us: 3_000,
            rx_error: 0,
            ack_key_id: 0,
            ack_frame_counter: 0,
        },
        StreamRawRxMeta {
            rssi: -40,
            noise_floor: -90,
            flags: 0,
            channel: 15,
            lqi: 200,
            timestamp_us: 3_000,
            rx_error: 1,
            ack_key_id: 0,
            ack_frame_counter: 0,
        },
    ] {
        let mut raw_buf = [0u8; MAX_PSDU_LEN + 64];
        let raw_len = encode_stream_raw_rx(&psdu[..psdu_len], &bad_meta, &mut raw_buf).unwrap();
        let mut sp_buf = [0u8; MAX_PSDU_LEN + 96];
        let sp_len = encode_spinel_frame(
            &SpinelFrame {
                header: SpinelHeader::new(Iid::Zigbee, 0),
                cmd: SpinelCmd::PropValueIs,
                prop: Some(SpinelProp::StreamRaw),
                payload: &raw_buf[..raw_len],
            },
            &mut sp_buf,
        )
        .unwrap();
        let ev = ncp.feed_spinel_frame(&sp_buf[..sp_len], 3_000).unwrap();
        assert!(ev.is_none(), "filtered StreamRaw RX must return Ok(None)");
        assert!(ncp.drain_znp_tx().is_empty());
    }

    // Now feed with clean metadata -> accepted and marks snapshot_dirty (60 s flush).
    let good_meta = StreamRawRxMeta {
        rssi: -40,
        noise_floor: -90,
        flags: 0,
        channel: 15,
        lqi: 200,
        timestamp_us: 4_000,
        rx_error: 0,
        ack_key_id: 0,
        ack_frame_counter: 0,
    };
    let mut raw_buf = [0u8; MAX_PSDU_LEN + 64];
    let raw_len = encode_stream_raw_rx(&psdu[..psdu_len], &good_meta, &mut raw_buf).unwrap();
    let mut sp_buf = [0u8; MAX_PSDU_LEN + 96];
    let sp_len = encode_spinel_frame(
        &SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &raw_buf[..raw_len],
        },
        &mut sp_buf,
    )
    .unwrap();
    let snap_before = ncp.server().nv().get(0xFE, 0x0001, 0x0000);
    let _ = ncp.feed_spinel_frame(&sp_buf[..sp_len], 4_000).unwrap();
    assert!(!ncp.drain_znp_tx().is_empty());

    // Tick to 60 s after last snapshot save (t=2_000 + 60_000_000) -> snapshot MUST flush!
    ncp.tick(2_000 + 60_000_000);
    let snap_after = ncp.server().nv().get(0xFE, 0x0001, 0x0000);
    assert_ne!(
        snap_before, snap_after,
        "gp_replay advance must flush snapshot within 60 s"
    );
}
