//! Unit & end-to-end tests for remote ZDO response translation (`0x80xx` OTA ZDO
//! frames on endpoint 0 -> typed TI Z-Stack MT ZDO AREQs `0x4580..=0x45B8` +
//! optional `ZDO_MSG_CB_INCOMING` `0x45FF`).

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::{
    encrypt_nwk_frame, ApsDeliveryMode, ApsHeader, NwkAuxSecHeader, NwkFrameControl, NwkHeader,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    bdb_mode, zdo_cmd, AppCnfBdbSetChannelReq, AppCnfBdbStartCommissioningReq, InMemoryNvStore,
    MtCmdType, MtFrame, MtFrameDecoder, MtSubsys, SysOsalNvWriteReq, ZdoMsgCbIncoming,
    ZdoMsgCbRegisterReq, NV_PRECFGKEY,
};

const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const DEVICE_IEEE: u64 = 0x0015_8D00_0234_5678;
const DEVICE_SHORT: u16 = 0x3456;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
];
const TEST_TCLK_SEED: [u8; 32] = [0x5A; 32];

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

fn form_test_network() -> ZigbeeNcp<InMemoryNvStore> {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    let _ = send_znp(
        &mut ncp,
        &SysOsalNvWriteReq {
            id: NV_PRECFGKEY,
            offset: 0,
            value: TEST_NWK_KEY.to_vec(),
        }
        .to_frame(),
        1_000,
    );
    let _ = send_znp(
        &mut ncp,
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << 15,
        }
        .to_frame(),
        2_000,
    );
    let _ = send_znp(
        &mut ncp,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame(),
        3_000,
    );
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();
    ncp
}

fn inject_remote_zdo(
    ncp: &mut ZigbeeNcp<InMemoryNvStore>,
    src_short: u16,
    cluster_id: u16,
    zdo_payload: &[u8],
    frame_counter: u32,
    now_us: u64,
) -> Vec<MtFrame> {
    let pan_id = ncp.server().pan_id();
    let mut aps = ApsHeader::zdo(
        ApsDeliveryMode::Unicast,
        cluster_id,
        frame_counter as u8,
        false,
    )
    .encode();
    aps.extend_from_slice(zdo_payload);

    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: 0x0000,
        src_addr: src_short,
        radius: 10,
        seq_num: frame_counter as u8,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(frame_counter, DEVICE_IEEE, 0);
    let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, &aps, &TEST_NWK_KEY).unwrap();

    let mac_builder = FrameBuilder {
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
        seq_num: Some(frame_counter as u8),
        dst_pan_id: Some(pan_id),
        dst_addr: Addr::Short(0x0000),
        src_pan_id: None,
        src_addr: Addr::Short(src_short),
        aux_security: None,
        header_ies: &[],
        payload: &enc_nwk,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(&mac_builder, &mut psdu).unwrap();

    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: &psdu[..psdu_len],
    };
    let mut raw = vec![0u8; psdu_len + 16];
    let sp_len = encode_spinel_frame(&sp, &mut raw).unwrap();
    raw.truncate(sp_len);

    ncp.feed_spinel_frame(&raw, now_us).unwrap();
    decode_znp(&ncp.drain_znp_tx())
}

#[test]
fn remote_active_ep_rsp_emits_typed_areq_without_callback_registration() {
    let mut ncp = form_test_network();
    assert!(!ncp.server().has_zdo_callback(0x8005));

    // OTA Active_EP_rsp (0x8005): [TSN, Status, NwkAddrLo, NwkAddrHi, ActiveEPCount, EP0, EP1]
    let ota = [0x07, 0x00, 0x56, 0x34, 0x02, 0x01, 0xF2];
    let frames = inject_remote_zdo(&mut ncp, DEVICE_SHORT, 0x8005, &ota, 1, 10_000);

    let typed = frames
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::ACTIVE_EP_RSP
        })
        .expect("expected ZDO_ACTIVE_EP_RSP (0x4585)");

    // Expected MT payload: [SrcAddr(2), Status(1), NwkAddr(2), Count(1), EP0, EP1]
    assert_eq!(
        typed.payload,
        vec![0x56, 0x34, 0x00, 0x56, 0x34, 0x02, 0x01, 0xF2]
    );

    // Callback was NOT registered -> must NOT emit ZDO_MSG_CB_INCOMING (0x45FF).
    assert!(
        !frames
            .iter()
            .any(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::MSG_CB_INCOMING),
        "unexpected ZDO_MSG_CB_INCOMING when callback not registered"
    );
}

#[test]
fn remote_node_simple_bind_mgmt_lqi_rsps_emit_typed_areqs_with_src_addr_and_tsn_stripped() {
    let mut ncp = form_test_network();

    // 1. Node_Desc_rsp (0x8002 -> 0x4582)
    let node_desc_body = [
        0x00, // status
        0x56, 0x34, // nwkaddr
        0x01, // logicaltype = Router
        0x40, // freqband = 2.4GHz
        0x8E, // maccapflags
        0x7C, 0x11, // manufacturer code (IKEA 0x117C)
        0x52, // maxbuffersize
        0x52, 0x00, // maxintransfersize
        0x00, 0x2C, // servermask
        0x52, 0x00, // maxouttransfersize
        0x00, // descriptorcap
    ];
    let mut node_ota = vec![0x11]; // TSN
    node_ota.extend_from_slice(&node_desc_body);
    let frames = inject_remote_zdo(&mut ncp, DEVICE_SHORT, 0x8002, &node_ota, 1, 10_000);
    let node_rsp = frames
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::NODE_DESC_RSP
        })
        .expect("expected ZDO_NODE_DESC_RSP (0x4582)");
    let mut expected_node = DEVICE_SHORT.to_le_bytes().to_vec();
    expected_node.extend_from_slice(&node_desc_body);
    assert_eq!(node_rsp.payload, expected_node);

    // 2. Simple_Desc_rsp (0x8004 -> 0x4584)
    let simple_desc_body = [
        0x00, // status
        0x56, 0x34, // nwkaddr
        0x0C, // len = 12
        0x01, // endpoint 1
        0x04, 0x01, // profile HA (0x0104)
        0x00, 0x01, // device_id
        0x01, // dev_ver
        0x01, 0x06, 0x00, // 1 in cluster: On/Off (0x0006)
        0x01, 0x19, 0x00, // 1 out cluster: OTA (0x0019)
    ];
    let mut simple_ota = vec![0x12]; // TSN
    simple_ota.extend_from_slice(&simple_desc_body);
    let frames = inject_remote_zdo(&mut ncp, DEVICE_SHORT, 0x8004, &simple_ota, 2, 20_000);
    let simple_rsp = frames
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::SIMPLE_DESC_RSP
        })
        .expect("expected ZDO_SIMPLE_DESC_RSP (0x4584)");
    let mut expected_simple = DEVICE_SHORT.to_le_bytes().to_vec();
    expected_simple.extend_from_slice(&simple_desc_body);
    assert_eq!(simple_rsp.payload, expected_simple);

    // 3. Bind_rsp (0x8021 -> 0x45A1)
    let bind_ota = [0x13, 0x00]; // TSN=0x13, Status=SUCCESS
    let frames = inject_remote_zdo(&mut ncp, DEVICE_SHORT, 0x8021, &bind_ota, 3, 30_000);
    let bind_rsp = frames
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::BIND_RSP
        })
        .expect("expected ZDO_BIND_RSP (0x45A1)");
    assert_eq!(bind_rsp.payload, vec![0x56, 0x34, 0x00]);

    // 4. Mgmt_Lqi_rsp (0x8031 -> 0x45B1)
    // Status=0, NeighborTableEntries=1, StartIndex=0, NeighborTableListCount=0
    let lqi_body = [0x00, 0x01, 0x00, 0x00];
    let mut lqi_ota = vec![0x14];
    lqi_ota.extend_from_slice(&lqi_body);
    let frames = inject_remote_zdo(&mut ncp, DEVICE_SHORT, 0x8031, &lqi_ota, 4, 40_000);
    let lqi_rsp = frames
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::MGMT_LQI_RSP
        })
        .expect("expected ZDO_MGMT_LQI_RSP (0x45B1)");
    let mut expected_lqi = DEVICE_SHORT.to_le_bytes().to_vec();
    expected_lqi.extend_from_slice(&lqi_body);
    assert_eq!(lqi_rsp.payload, expected_lqi);
}

#[test]
fn remote_nwk_and_ieee_addr_rsp_omit_src_addr_and_swap_numassocdev_startindex() {
    let mut ncp = form_test_network();

    // Extended response (zdo_body.len() >= 13):
    // OTA body: [Status(1), IEEE(8), NwkAddr(2), NumAssocDev(1)=0x02, StartIndex(1)=0x05, Assoc0(2), Assoc1(2)]
    let mut ota_ext = vec![0x21, 0x00]; // TSN=0x21, Status=0x00
    ota_ext.extend_from_slice(&DEVICE_IEEE.to_le_bytes());
    ota_ext.extend_from_slice(&DEVICE_SHORT.to_le_bytes());
    ota_ext.push(0x02); // OTA byte 11: NumAssocDev
    ota_ext.push(0x05); // OTA byte 12: StartIndex
    ota_ext.extend_from_slice(&0x1111u16.to_le_bytes());
    ota_ext.extend_from_slice(&0x2222u16.to_le_bytes());

    let mut expected_mt_ext = vec![0x00]; // Status (NO leading SrcAddr!)
    expected_mt_ext.extend_from_slice(&DEVICE_IEEE.to_le_bytes());
    expected_mt_ext.extend_from_slice(&DEVICE_SHORT.to_le_bytes());
    expected_mt_ext.push(0x05); // MT byte 11: StartIndex (swapped!)
    expected_mt_ext.push(0x02); // MT byte 12: NumAssocDev (swapped!)
    expected_mt_ext.extend_from_slice(&0x1111u16.to_le_bytes());
    expected_mt_ext.extend_from_slice(&0x2222u16.to_le_bytes());

    // NWK_Addr_rsp (0x8000 -> 0x4580)
    let frames = inject_remote_zdo(&mut ncp, DEVICE_SHORT, 0x8000, &ota_ext, 1, 10_000);
    let nwk_rsp = frames
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::NWK_ADDR_RSP
        })
        .expect("expected ZDO_NWK_ADDR_RSP (0x4580)");
    assert_eq!(nwk_rsp.payload, expected_mt_ext);

    // IEEE_Addr_rsp (0x8001 -> 0x4581)
    let frames = inject_remote_zdo(&mut ncp, DEVICE_SHORT, 0x8001, &ota_ext, 2, 20_000);
    let ieee_rsp = frames
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::IEEE_ADDR_RSP
        })
        .expect("expected ZDO_IEEE_ADDR_RSP (0x4581)");
    assert_eq!(ieee_rsp.payload, expected_mt_ext);

    // Single-device response (zdo_body.len() == 11, no NumAssocDev/StartIndex):
    // SWRA198 §3.12.2.1 mandates a 13-byte minimum payload (padded with startindex=0, numassocdev=0).
    let mut ota_single = vec![0x22, 0x00]; // TSN=0x22, Status=0x00
    ota_single.extend_from_slice(&DEVICE_IEEE.to_le_bytes());
    ota_single.extend_from_slice(&DEVICE_SHORT.to_le_bytes());
    let frames = inject_remote_zdo(&mut ncp, DEVICE_SHORT, 0x8000, &ota_single, 3, 30_000);
    let nwk_single = frames
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::NWK_ADDR_RSP
        })
        .expect("expected single-device ZDO_NWK_ADDR_RSP (0x4580)");
    let mut expected_single = ota_single[1..].to_vec();
    expected_single.extend_from_slice(&[0x00, 0x00]);
    assert_eq!(nwk_single.payload, expected_single);
}

#[test]
fn dual_emission_when_zdo_callback_registered() {
    let mut ncp = form_test_network();

    // Register ZDO_MSG_CB_REGISTER for 0x8005 (Active_EP_rsp).
    let _ = send_znp(
        &mut ncp,
        &ZdoMsgCbRegisterReq { cluster_id: 0x8005 }.to_frame(),
        5_000,
    );
    assert!(ncp.server().has_zdo_callback(0x8005));

    let ota = [0x33, 0x00, 0x56, 0x34, 0x01, 0x01];
    let frames = inject_remote_zdo(&mut ncp, DEVICE_SHORT, 0x8005, &ota, 1, 10_000);

    // Must emit BOTH ZDO_ACTIVE_EP_RSP (0x4585) AND ZDO_MSG_CB_INCOMING (0x45FF).
    let typed = frames
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::ACTIVE_EP_RSP
        })
        .expect("expected ZDO_ACTIVE_EP_RSP (0x4585)");
    assert_eq!(
        typed.payload,
        vec![0x56, 0x34, 0x00, 0x56, 0x34, 0x01, 0x01]
    );

    let cb_frame = frames
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::MSG_CB_INCOMING
        })
        .expect("expected ZDO_MSG_CB_INCOMING (0x45FF)");
    let cb = ZdoMsgCbIncoming::decode(&cb_frame.payload).expect("valid ZdoMsgCbIncoming");
    assert_eq!(cb.src_addr, DEVICE_SHORT);
    assert_eq!(cb.cluster_id, 0x8005);
    assert_eq!(cb.seq_num, 0x33);
    assert_eq!(cb.data, vec![0x00, 0x56, 0x34, 0x01, 0x01]);
}

#[test]
fn unmapped_cluster_and_truncated_payload_do_not_emit_typed_areq() {
    let mut ncp = form_test_network();

    // Unmapped 0x80xx cluster (0x807F) -> no typed AREQ.
    let frames = inject_remote_zdo(&mut ncp, DEVICE_SHORT, 0x807F, &[0x01, 0x00], 1, 10_000);
    assert!(
        !frames.iter().any(|f| f.subsys == MtSubsys::Zdo),
        "unmapped cluster must not emit typed ZDO AREQ"
    );

    // Truncated Active_EP_rsp (len == 1, TSN only) -> no typed AREQ.
    let frames = inject_remote_zdo(&mut ncp, DEVICE_SHORT, 0x8005, &[0x01], 2, 20_000);
    assert!(
        !frames.iter().any(|f| f.subsys == MtSubsys::Zdo),
        "truncated ZDO payload (< 2 bytes) must not emit typed ZDO AREQ"
    );
}
