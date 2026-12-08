use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{ApsHeader, CLUSTER_ON_OFF, PROFILE_HA};
use zigbee_host::{encrypt_nwk_frame, HostEvent, NwkAuxSecHeader, NwkFrameControl, NwkHeader};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::commands::{
    af_cmd, util_cmd, zdo_cmd, AfDataConfirm, AfDataRequestExt, AfIncomingMsg, AfRegisterReq,
    UtilGetNvInfoRsp, ZnpStatus,
};
use zigbee_znp::frame::{MtCmdType, MtFrame, MtFrameDecoder, MtSubsys, MAX_PAYLOAD_LEN};
use zigbee_znp::nv::{InMemoryNvStore, NvStore, NV_OSAL_SUB_ID, NV_PRECFGKEY, NV_SYS_ID_OSAL};
use zigbee_znp::server::ZnpServer;

const MAX_ASSOC_DEVICES: usize = (MAX_PAYLOAD_LEN - 14) / 2;

const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_1122_3344;
const NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];
const TEST_TCLK_SEED: [u8; 32] = [0x42; 32];

fn decode_znp_frames(raw_frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in raw_frames {
        out.extend(dec.feed(raw));
    }
    out
}

fn form_test_network() -> ZigbeeNcp<InMemoryNvStore> {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    let req = zigbee_znp::commands::ZdoStartupFromAppReq { start_delay: 0 };
    ncp.feed_znp_bytes(&req.to_frame().encode(), 1_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
    // Register HA EP 1.
    ncp.feed_znp_bytes(
        &AfRegisterReq {
            endpoint: 1,
            app_prof_id: PROFILE_HA,
            app_device_id: 0x0005,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![CLUSTER_ON_OFF],
            out_clusters: vec![CLUSTER_ON_OFF],
        }
        .to_frame()
        .encode(),
        2_000,
    );
    let _ = ncp.drain_znp_tx();
    ncp
}

#[test]
fn i9_1_zdo_node_and_power_desc_rsp_error_payload_fixed_lengths() {
    let mut server = ZnpServer::new(InMemoryNvStore::new(), COORD_IEEE.to_le_bytes());
    // ZDO_NODE_DESC_REQ targeting coordinator (0x0000) for unknown nwk_addr_of_interest (0x1234).
    let mut req_payload = [0u8; 4];
    req_payload[0..2].copy_from_slice(&0x0000u16.to_le_bytes());
    req_payload[2..4].copy_from_slice(&0x1234u16.to_le_bytes());
    let out = server.handle_frame(&MtFrame::sreq(
        MtSubsys::Zdo,
        zdo_cmd::NODE_DESC_REQ,
        req_payload.to_vec(),
    ));
    let node_rsp = out
        .responses
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::NODE_DESC_RSP)
        .expect("NODE_DESC_RSP");
    assert_eq!(
        node_rsp.payload.len(),
        18,
        "SWRA198 §3.12.2.3 fixed 18 bytes"
    );
    assert_eq!(node_rsp.payload[2], 0x81); // ZDO_DEVICE_NOT_FOUND
    assert_eq!(
        u16::from_le_bytes([node_rsp.payload[3], node_rsp.payload[4]]),
        0x1234
    );
    assert!(node_rsp.payload[5..].iter().all(|&b| b == 0));

    // ZDO_POWER_DESC_REQ targeting coordinator (0x0000) for unknown nwk_addr_of_interest (0x5678).
    req_payload[2..4].copy_from_slice(&0x5678u16.to_le_bytes());
    let out2 = server.handle_frame(&MtFrame::sreq(
        MtSubsys::Zdo,
        zdo_cmd::POWER_DESC_REQ,
        req_payload.to_vec(),
    ));
    let power_rsp = out2
        .responses
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::POWER_DESC_RSP)
        .expect("POWER_DESC_RSP");
    assert_eq!(
        power_rsp.payload.len(),
        7,
        "SWRA198 §3.12.2.4 fixed 7 bytes"
    );
    assert_eq!(power_rsp.payload[2], 0x81);
    assert_eq!(
        u16::from_le_bytes([power_rsp.payload[3], power_rsp.payload[4]]),
        0x5678
    );
    assert_eq!(&power_rsp.payload[5..7], &[0, 0]);
}

#[test]
fn i9_2_assoc_devices_eviction_prunes_addr_mgr() {
    let mut server = ZnpServer::new(InMemoryNvStore::new(), COORD_IEEE.to_le_bytes());
    let first_ieee = 0x0015_8D00_0001_0001u64.to_le_bytes();
    server.register_device_addr(first_ieee, 0x1001);
    for i in 1..=MAX_ASSOC_DEVICES {
        let ieee = (0x0015_8D00_0001_0001u64 + i as u64).to_le_bytes();
        server.register_device_addr(ieee, 0x1001 + i as u16);
    }

    // First entry was evicted from assoc_devices -> must also be pruned from internal addr_mgr!
    let out = server.handle_frame(&MtFrame::sreq(
        MtSubsys::Util,
        util_cmd::ADDRMGR_EXT_ADDR_LOOKUP,
        first_ieee.to_vec(),
    ));
    assert_eq!(out.responses.len(), 1);
    assert_eq!(
        u16::from_le_bytes([out.responses[0].payload[0], out.responses[0].payload[1]]),
        0xFFFE
    );
}

#[test]
fn i9_3_util_get_nv_info_missing_precfgkey_sets_bit4_and_0xff() {
    let mut server = ZnpServer::new(InMemoryNvStore::new(), COORD_IEEE.to_le_bytes());
    let out = server.handle_frame(&MtFrame::sreq(
        MtSubsys::Util,
        util_cmd::GET_NV_INFO,
        Vec::new(),
    ));
    let rsp = UtilGetNvInfoRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(rsp.status, 1 << 4);
    assert_eq!(rsp.preconfig_key, [0xFF; 16]);

    // After writing NV_PRECFGKEY, status returns 0 and the exact 16-byte key.
    server
        .nv_mut()
        .set(NV_SYS_ID_OSAL, NV_PRECFGKEY, NV_OSAL_SUB_ID, &NWK_KEY);
    let out2 = server.handle_frame(&MtFrame::sreq(
        MtSubsys::Util,
        util_cmd::GET_NV_INFO,
        Vec::new(),
    ));
    let rsp2 = UtilGetNvInfoRsp::decode(&out2.responses[0].payload).unwrap();
    assert_eq!(rsp2.status, ZnpStatus::Success.as_u8());
    assert_eq!(rsp2.preconfig_key, NWK_KEY);
}

#[test]
fn i10_1_oversized_broadcast_and_groupcast_return_invalid_param() {
    let mut ncp = form_test_network();
    // MAX_PSDU_LEN (127) - 37 = 90; APS header is 8 bytes, so 83 bytes of data -> total = 91 > 90.
    let cases = [
        (0x01u8, 0x1001u16, 1u8), // Groupcast
        (0x0Fu8, 0xFFFDu16, 2u8), // Broadcast mode 0x0F
        (0x02u8, 0xFFFDu16, 3u8), // Short mode 0x02 with broadcast short addr
    ];
    for (mode, dst, trans_id) in cases {
        let mut dst_addr = [0u8; 8];
        dst_addr[0..2].copy_from_slice(&dst.to_le_bytes());
        let req = AfDataRequestExt {
            dst_addr_mode: mode,
            dst_addr,
            dst_endpoint: 1,
            dst_pan_id: 0,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id,
            options: 0,
            radius: 30,
            data: vec![0x55; 83],
        };
        ncp.feed_znp_bytes(
            &req.to_frame().encode(),
            10_000 + u64::from(trans_id) * 1_000,
        );
        let frames = decode_znp_frames(&ncp.drain_znp_tx());
        let cnf = frames
            .iter()
            .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM)
            .expect("AF_DATA_CONFIRM");
        let parsed = AfDataConfirm::decode(&cnf.payload).unwrap();
        assert_eq!(
            parsed.status,
            ZnpStatus::InvalidParam.as_u8(),
            "mode=0x{mode:02X} dst=0x{dst:04X} must reject oversized broadcast/groupcast with InvalidParam"
        );
    }
}

#[test]
fn s12_2_zero_alloc_rx_zcl_populates_scratch_and_emits_af_incoming() {
    let mut ncp = form_test_network();
    let host_key = ncp.host().unwrap().config().network_key;
    let host_pan = ncp.host().unwrap().config().pan_id;

    let dev_short = 0x2222u16;
    let dev_ieee = 0x0015_8D00_2222_0001u64;
    let zcl_bytes = [0x18u8, 0x05, 0x0A, 0x00, 0x00, 0x10, 0x01]; // OnOff Report=true
    let mut aps_buf = [0u8; 64];
    let aps_hdr_len =
        ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode_into(&mut aps_buf);
    aps_buf[aps_hdr_len..aps_hdr_len + zcl_bytes.len()].copy_from_slice(&zcl_bytes);

    let mut fcf = NwkFrameControl::data_secured();
    fcf.src_ieee = true;
    let nwk_hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: COORD_SHORT,
        src_addr: dev_short,
        radius: 10,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: Some(dev_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(1, dev_ieee, 0);
    let enc_nwk = encrypt_nwk_frame(
        &nwk_hdr,
        &aux,
        &aps_buf[..aps_hdr_len + zcl_bytes.len()],
        &host_key,
    )
    .unwrap();

    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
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
            seq_num: Some(1),
            dst_pan_id: Some(host_pan),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr: Addr::Short(dev_short),
            aux_security: None,
            header_ies: &[],
            payload: &enc_nwk,
        },
        &mut psdu,
    )
    .unwrap();

    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: &psdu[..psdu_len],
    };
    let mut raw = vec![0u8; psdu_len + 16];
    let sp_len = encode_spinel_frame(&sp, &mut raw).unwrap();
    raw.truncate(sp_len);

    let ev = ncp.feed_spinel_frame(&raw, 50_000).unwrap();
    assert_eq!(
        ev,
        Some(HostEvent::ZclFrame {
            src_addr: dev_short,
            src_ep: 1,
            cluster_id: CLUSTER_ON_OFF,
            payload: Vec::new(),
        })
    );
    assert_eq!(ncp.host().unwrap().last_rx_zcl_payload(), &zcl_bytes);

    let znp_out = decode_znp_frames(&ncp.drain_znp_tx());
    let inc_frame = znp_out
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::INCOMING_MSG
        })
        .expect("AF_INCOMING_MSG");
    let inc = AfIncomingMsg::decode(&inc_frame.payload).unwrap();
    assert_eq!(inc.src_addr, dev_short);
    assert_eq!(inc.cluster_id, CLUSTER_ON_OFF);
    assert_eq!(inc.data, zcl_bytes);
}
