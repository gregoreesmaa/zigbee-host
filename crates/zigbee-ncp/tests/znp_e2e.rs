//! End-to-end integration tests for `zigbee-ncp` (`ZnpServer` ↔ `ZigbeeHost` + C FFI).

#[cfg(feature = "ffi")]
use core::ffi::c_void;
#[cfg(feature = "ffi")]
use std::collections::BTreeMap;

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    build_zcl_on_off, parse_transport_key_aps, parse_zcl_on_off, ZDO_DEVICE_ANNCE,
};
use zigbee_host::{
    decrypt_nwk_frame, encrypt_nwk_frame, ApsDeliveryMode, ApsHeader, DeviceAnnce, NwkAuxSecHeader,
    NwkFrameControl, NwkFrameType, NwkHeader, OnOffCmd, CLUSTER_ON_OFF,
    MAC_CMD_ASSOCIATION_REQUEST, NWK_CMD_ROUTE_RECORD, ZIGBEE_ALLIANCE_09_KEY,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    af_cmd, app_cnf_cmd, bdb_mode, mt_cap, sys_cmd, zdo_cmd, AfDataConfirm, AfDataRequestExt,
    AfIncomingMsg, AfRegisterReq, AppCnfBdbCommissioningNotification, AppCnfBdbSetChannelReq,
    AppCnfBdbStartCommissioningReq, InMemoryNvStore, MtCmdType, MtFrame, MtFrameDecoder, MtSubsys,
    SysOsalNvWriteReq, SysPingRsp, SysResetInd, SysResetReq, SysSetTxPowerReq, SysVersionRsp,
    ZdoDeviceState, ZdoEndDeviceAnnceInd, ZdoMgmtPermitJoinReq, ZdoPermitJoinInd, ZdoSrcRtgInd,
    ZdoStateChangeInd, ZdoTcDevInd, ZnpStatus, NV_PRECFGKEY,
};

const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const DEVICE_IEEE: u64 = 0x0015_8D00_0234_5678;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
];
const TEST_TCLK_SEED: [u8; 32] = [0x5A; 32];
const MAC_CMD_BEACON_REQUEST: u8 = 0x07;

fn decode_znp_frames(raw_frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in raw_frames {
        out.extend(dec.feed(raw));
    }
    out
}

fn wrap_spinel_rx_psdu(psdu: &[u8]) -> Vec<u8> {
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: psdu,
    };
    let mut raw = vec![0u8; psdu.len() + 16];
    let len = encode_spinel_frame(&sp, &mut raw).unwrap();
    raw.truncate(len);
    raw
}

fn build_beacon_request_spinel() -> Vec<u8> {
    let builder = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::MacCommand,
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
        payload: &[MAC_CMD_BEACON_REQUEST],
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&builder, &mut psdu).unwrap();
    wrap_spinel_rx_psdu(&psdu[..len])
}

fn build_assoc_request_spinel(pan_id: u16, device_ieee: u64, capability: u8) -> Vec<u8> {
    let builder = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::MacCommand,
            security_enabled: false,
            frame_pending: false,
            ack_request: true,
            pan_id_compression: false,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2003,
            src_addr_mode: AddrMode::Extended,
        },
        seq_num: Some(2),
        dst_pan_id: Some(pan_id),
        dst_addr: Addr::Short(0x0000),
        src_pan_id: Some(0xFFFF),
        src_addr: Addr::Extended(device_ieee),
        aux_security: None,
        header_ies: &[],
        payload: &[MAC_CMD_ASSOCIATION_REQUEST, capability],
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&builder, &mut psdu).unwrap();
    wrap_spinel_rx_psdu(&psdu[..len])
}

fn build_data_request_spinel(pan_id: u16, device_ieee: u64, seq: u8) -> Vec<u8> {
    let builder = FrameBuilder {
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
        seq_num: Some(seq),
        dst_pan_id: Some(pan_id),
        dst_addr: Addr::Short(0x0000),
        src_pan_id: None,
        src_addr: Addr::Extended(device_ieee),
        aux_security: None,
        header_ies: &[],
        payload: &[0x04], // MAC_CMD_DATA_REQUEST
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&builder, &mut psdu).unwrap();
    wrap_spinel_rx_psdu(&psdu[..len])
}

fn build_encrypted_device_spinel(
    pan_id: u16,
    src_short: u16,
    src_ieee: u64,
    nwk_key: &[u8; 16],
    frame_counter: u32,
    nwk_frame_type: NwkFrameType,
    payload: &[u8],
) -> Vec<u8> {
    let nwk_fcf = if nwk_frame_type == NwkFrameType::Command {
        NwkFrameControl::command_secured()
    } else {
        NwkFrameControl::data_secured()
    };
    let nwk_hdr = NwkHeader {
        frame_ctrl: nwk_fcf,
        dst_addr: 0x0000,
        src_addr: src_short,
        radius: 10,
        seq_num: 11,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(frame_counter, src_ieee, 0);
    let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, payload, nwk_key).unwrap();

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
        seq_num: Some(3),
        dst_pan_id: Some(pan_id),
        dst_addr: Addr::Short(0x0000),
        src_pan_id: None,
        src_addr: Addr::Short(src_short),
        aux_security: None,
        header_ies: &[],
        payload: &enc_nwk,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&mac_builder, &mut psdu).unwrap();
    wrap_spinel_rx_psdu(&psdu[..len])
}

/// Boot an NCP through the full Z2M `adapter: zstack` startup & commissioning sequence.
fn boot_and_form_network(ncp: &mut ZigbeeNcp<InMemoryNvStore>) -> (Vec<MtFrame>, Vec<Vec<u8>>) {
    let mut all_znp = Vec::new();
    let mut all_spinel = Vec::new();

    // 1. SYS_PING
    ncp.feed_znp_bytes(
        &MtFrame::sreq(MtSubsys::Sys, sys_cmd::PING, vec![]).encode(),
        1_000,
    );
    all_znp.extend(decode_znp_frames(&ncp.drain_znp_tx()));

    // 2. SYS_VERSION
    ncp.feed_znp_bytes(
        &MtFrame::sreq(MtSubsys::Sys, sys_cmd::VERSION, vec![]).encode(),
        2_000,
    );
    all_znp.extend(decode_znp_frames(&ncp.drain_znp_tx()));

    // 3. Write preconfigured network key
    ncp.feed_znp_bytes(
        &SysOsalNvWriteReq {
            id: NV_PRECFGKEY,
            offset: 0,
            value: TEST_NWK_KEY.to_vec(),
        }
        .to_frame()
        .encode(),
        3_000,
    );
    all_znp.extend(decode_znp_frames(&ncp.drain_znp_tx()));

    // 4. AF_REGISTER(ep=1)
    ncp.feed_znp_bytes(
        &AfRegisterReq {
            endpoint: 1,
            app_prof_id: 0x0104,
            app_device_id: 0x0005,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![0x0000, 0x0006],
            out_clusters: vec![0x0019],
        }
        .to_frame()
        .encode(),
        4_000,
    );
    all_znp.extend(decode_znp_frames(&ncp.drain_znp_tx()));

    // 5. APP_CNF_BDB_SET_CHANNEL(ch15)
    ncp.feed_znp_bytes(
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << 15,
        }
        .to_frame()
        .encode(),
        5_000,
    );
    all_znp.extend(decode_znp_frames(&ncp.drain_znp_tx()));

    // 6. APP_CNF_BDB_START_COMMISSIONING(Formation)
    ncp.feed_znp_bytes(
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame()
        .encode(),
        6_000,
    );
    all_znp.extend(decode_znp_frames(&ncp.drain_znp_tx()));
    all_spinel.extend(ncp.drain_spinel_tx());

    (all_znp, all_spinel)
}

#[test]
fn z2m_zstack_boot_and_commissioning_flow() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    let (znp_frames, spinel_frames) = boot_and_form_network(&mut ncp);

    // Verify SYS_PING & SYS_VERSION responses
    let ping = znp_frames
        .iter()
        .find(|f| f.subsys == MtSubsys::Sys && f.cmd1 == sys_cmd::PING)
        .expect("missing SYS_PING SRSP");
    assert_eq!(
        SysPingRsp::decode(&ping.payload).unwrap().capabilities,
        mt_cap::DEFAULT
    );

    let ver_frame = znp_frames
        .iter()
        .find(|f| f.subsys == MtSubsys::Sys && f.cmd1 == sys_cmd::VERSION)
        .expect("missing SYS_VERSION SRSP");
    let ver = SysVersionRsp::decode(&ver_frame.payload).unwrap();
    assert_eq!(
        (
            ver.transportrev,
            ver.product,
            ver.majorrel,
            ver.minorrel,
            ver.maintrel
        ),
        (2, 1, 2, 7, 1)
    );

    // Verify ZDO_STATE_CHANGE_IND(0x09 = ZbCoord) + APP_CNF_BDB_COMMISSIONING_NOTIFICATION(SUCCESS)
    let state_ind_frame = znp_frames
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::STATE_CHANGE_IND
        })
        .expect("missing ZDO_STATE_CHANGE_IND");
    let state_ind = ZdoStateChangeInd::decode(&state_ind_frame.payload).unwrap();
    assert_eq!(state_ind.state, ZdoDeviceState::ZbCoord.as_u8());

    let bdb_notif_frame = znp_frames
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::AppCnf
                && f.cmd1 == app_cnf_cmd::BDB_COMMISSIONING_NOTIFICATION
        })
        .expect("missing BDB_COMMISSIONING_NOTIFICATION");
    let bdb_notif = AppCnfBdbCommissioningNotification::decode(&bdb_notif_frame.payload).unwrap();
    assert_eq!(bdb_notif.status, ZnpStatus::Success.as_u8());
    assert_eq!(
        bdb_notif.commissioning_mode,
        zigbee_znp::bdb_notif_mode::FORMATION
    );

    // Verify Spinel IID 1 radio config frames emitted on FormNetwork
    let props: Vec<Option<SpinelProp>> = spinel_frames
        .iter()
        .map(|raw| {
            let sp = decode_spinel_frame(raw).unwrap();
            assert_eq!(sp.header.iid, Iid::Zigbee);
            assert_eq!(sp.cmd, SpinelCmd::PropValueSet);
            sp.prop
        })
        .collect();
    assert_eq!(
        props,
        vec![
            Some(SpinelProp::PhyChan),
            Some(SpinelProp::Mac154PanId),
            Some(SpinelProp::Mac154Saddr),
            Some(SpinelProp::Mac154Laddr),
            Some(SpinelProp::MaxChildren),
            Some(SpinelProp::MacSrcMatchEnabled),
            Some(SpinelProp::PhyEnabled),
            Some(SpinelProp::MacRawStreamEnabled),
        ]
    );
    assert_eq!(
        decode_spinel_frame(&spinel_frames[0]).unwrap().payload,
        &[15]
    );
    assert_eq!(
        decode_spinel_frame(&spinel_frames[5]).unwrap().payload,
        &[1]
    );
    assert_eq!(
        decode_spinel_frame(&spinel_frames[6]).unwrap().payload,
        &[1]
    );
}

#[test]
fn permit_join_and_simulated_device_join_emits_tc_dev_ind_and_end_device_annce() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    let _ = boot_and_form_network(&mut ncp);
    let pan_id = ncp.server().pan_id();

    // 1. ZDO_MGMT_PERMIT_JOIN_REQ(254)
    ncp.feed_znp_bytes(
        &ZdoMgmtPermitJoinReq {
            addr_mode: 0x0F,
            dst_addr: 0xFFFC,
            duration: 254,
            tc_significance: 0x01,
        }
        .to_frame()
        .encode(),
        10_000,
    );
    let pj_znp = decode_znp_frames(&ncp.drain_znp_tx());
    let pj_ind = pj_znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::PERMIT_JOIN_IND)
        .expect("missing ZDO_PERMIT_JOIN_IND");
    assert_eq!(
        ZdoPermitJoinInd::decode(&pj_ind.payload).unwrap().duration,
        254
    );
    let pj_spinel = ncp.drain_spinel_tx();
    assert_eq!(
        pj_spinel.len(),
        1,
        "expected Mgmt_Permit_Joining_req broadcast"
    );

    // 2. Device sends Beacon Request -> coordinator replies with Beacon
    //    (first host tick also emits the initial NWK Link Status broadcast).
    let beacon_req = build_beacon_request_spinel();
    ncp.feed_spinel_frame(&beacon_req, 20_000).unwrap();
    let beacon_rsp_frames = ncp.drain_spinel_tx();
    assert!(!beacon_rsp_frames.is_empty());
    let has_beacon = beacon_rsp_frames.iter().any(|raw| {
        let sp = decode_spinel_frame(raw).unwrap();
        sp.header.iid == Iid::Zigbee
            && sp.prop == Some(SpinelProp::StreamRaw)
            && parse_frame(sp.payload).unwrap().prefix.fcf.frame_type == FrameType::Beacon
    });
    assert!(
        has_beacon,
        "expected IEEE 802.15.4 Beacon response on Spinel IID 1"
    );

    // 3. Router device sends MAC Association Request (FFD capability = 0x8E)
    let assoc_req = build_assoc_request_spinel(pan_id, DEVICE_IEEE, 0x8E);
    ncp.feed_spinel_frame(&assoc_req, 30_000).unwrap();
    let _ = ncp.drain_spinel_tx();

    // Single Data Request from FFD router (0x8E): retrieves MAC Association Response AND
    // receives APS Transport-Key(NWK) directly right after it (`05-3474-23` §4.6.3.1).
    let poll1 = build_data_request_spinel(pan_id, DEVICE_IEEE, 3);
    ncp.feed_spinel_frame(&poll1, 35_000).unwrap();
    let poll1_spinel = ncp.drain_spinel_tx();
    assert!(
        poll1_spinel.iter().any(|raw| {
            let sp = decode_spinel_frame(raw).unwrap();
            sp.header.iid == Iid::Zigbee
                && sp.prop == Some(SpinelProp::StreamRaw)
                && parse_frame(sp.payload).unwrap().prefix.fcf.frame_type == FrameType::MacCommand
        }),
        "expected MAC Association Response on Data Request poll"
    );
    let tk_raw = poll1_spinel
        .iter()
        .find(|raw| {
            let sp = decode_spinel_frame(raw).unwrap();
            sp.header.iid == Iid::Zigbee
                && sp.prop == Some(SpinelProp::StreamRaw)
                && parse_frame(sp.payload).unwrap().prefix.fcf.frame_type == FrameType::Data
        })
        .expect("expected direct APS Transport-Key right after Association Response");

    // Verify Transport-Key decrypts with ZIGBEE_ALLIANCE_09_KEY and carries TEST_NWK_KEY
    let tk_sp = decode_spinel_frame(tk_raw).unwrap();
    assert_eq!(tk_sp.header.iid, Iid::Zigbee);
    assert_eq!(tk_sp.prop, Some(SpinelProp::StreamRaw));
    let tk_mac = parse_frame(tk_sp.payload).unwrap();
    let (nwk_hdr, nwk_hdr_len) = NwkHeader::parse(tk_mac.payload).unwrap();
    assert!(!nwk_hdr.frame_ctrl.security);
    let (_, _, tk_cmd) = parse_transport_key_aps(
        &tk_mac.payload[nwk_hdr_len..],
        &ZIGBEE_ALLIANCE_09_KEY,
        None,
    )
    .unwrap();
    assert_eq!(tk_cmd.network_key, TEST_NWK_KEY);
    assert_eq!(tk_cmd.dst_ieee, DEVICE_IEEE);
    assert_eq!(tk_cmd.src_ieee, COORD_IEEE);

    // Verify ZDO_TC_DEV_IND emitted on ZNP
    let assoc_znp = decode_znp_frames(&ncp.drain_znp_tx());
    let tc_ind_frame = assoc_znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::TC_DEV_IND)
        .expect("missing ZDO_TC_DEV_IND");
    let tc_ind = ZdoTcDevInd::decode(&tc_ind_frame.payload).unwrap();
    let assigned_short = tc_ind.src_nwk_addr;
    assert_ne!(assigned_short, 0x0000);
    assert_eq!(tc_ind.ext_addr, DEVICE_IEEE.to_le_bytes());

    // 4. Device sends encrypted ZDO Device_annce (0x0013)
    let annce = DeviceAnnce {
        tsn: 1,
        nwk_addr: assigned_short,
        ieee_addr: DEVICE_IEEE,
        capability: 0x8E,
    };
    let mut annce_aps =
        ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
    annce_aps.extend_from_slice(&annce.encode());
    let annce_spinel = build_encrypted_device_spinel(
        pan_id,
        assigned_short,
        DEVICE_IEEE,
        &TEST_NWK_KEY,
        1,
        NwkFrameType::Data,
        &annce_aps,
    );
    ncp.feed_spinel_frame(&annce_spinel, 40_000).unwrap();

    // Verify ZDO_END_DEVICE_ANNCE_IND emitted on ZNP
    let annce_znp = decode_znp_frames(&ncp.drain_znp_tx());
    let end_dev_frame = annce_znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::END_DEVICE_ANNCE_IND)
        .expect("missing ZDO_END_DEVICE_ANNCE_IND");
    let end_dev = ZdoEndDeviceAnnceInd::decode(&end_dev_frame.payload).unwrap();
    assert_eq!(end_dev.nwk_addr, assigned_short);
    assert_eq!(end_dev.ieee_addr, DEVICE_IEEE.to_le_bytes());
    assert_eq!(end_dev.capabilities, 0x8E);

    // 5. Permit-join expires after 254 s -> tick emits ZDO_PERMIT_JOIN_IND(0)
    ncp.tick(10_000 + 255_000_000);
    let exp_znp = decode_znp_frames(&ncp.drain_znp_tx());
    let closed = exp_znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::PERMIT_JOIN_IND)
        .expect("missing ZDO_PERMIT_JOIN_IND(0) on expiry");
    assert_eq!(
        ZdoPermitJoinInd::decode(&closed.payload).unwrap().duration,
        0
    );
}

#[test]
fn af_data_request_ext_on_off_emits_encrypted_spinel_and_confirm() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    let _ = boot_and_form_network(&mut ncp);

    let zcl_on = build_zcl_on_off(7, OnOffCmd::On);
    let mut dst_addr = [0u8; 8];
    dst_addr[0..2].copy_from_slice(&0x1234u16.to_le_bytes());

    let req = AfDataRequestExt {
        dst_addr_mode: 0x02,
        dst_addr,
        dst_endpoint: 1,
        dst_pan_id: 0x0000,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 42,
        options: 0x20, // discover route (no AF_ACK_REQUEST -> immediate confirm)
        radius: 30,
        data: zcl_on.clone(),
    };
    ncp.feed_znp_bytes(&req.to_frame().encode(), 50_000);

    // Verify AF_DATA_REQUEST_EXT SRSP + AF_DATA_CONFIRM(0x00)
    let znp_out = decode_znp_frames(&ncp.drain_znp_tx());
    let cnf_frame = znp_out
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::DATA_CONFIRM
        })
        .expect("missing AF_DATA_CONFIRM");
    let cnf = AfDataConfirm::decode(&cnf_frame.payload).unwrap();
    assert_eq!(cnf.status, ZnpStatus::Success.as_u8());
    assert_eq!(cnf.endpoint, 1);
    assert_eq!(cnf.trans_id, 42);

    // Verify encrypted Spinel IID 1 PROP_STREAM_RAW unicast frame emitted for 0x1234
    let spinel_out = ncp.drain_spinel_tx();
    let unicast_raw = spinel_out
        .iter()
        .find(|raw| {
            let sp = decode_spinel_frame(raw).unwrap();
            sp.header.iid == Iid::Zigbee
                && sp.cmd == SpinelCmd::PropValueSet
                && sp.prop == Some(SpinelProp::StreamRaw)
                && parse_frame(sp.payload)
                    .map(|m| m.prefix.dst_addr == Addr::Short(0x1234))
                    .unwrap_or(false)
        })
        .expect("missing encrypted Spinel IID 1 PROP_STREAM_RAW unicast to 0x1234");
    let sp = decode_spinel_frame(unicast_raw).unwrap();
    let mac = parse_frame(sp.payload).unwrap();
    assert_eq!(mac.prefix.dst_addr, Addr::Short(0x1234));
    let nwk = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None).unwrap();
    assert_eq!(nwk.header.dst_addr, 0x1234);
    let (aps, aps_len) = ApsHeader::parse(&nwk.payload).unwrap();
    assert_eq!(aps.cluster_id, Some(CLUSTER_ON_OFF));
    assert_eq!(aps.dst_endpoint, Some(1));
    let (_, cmd) = parse_zcl_on_off(&nwk.payload[aps_len..]).unwrap();
    assert_eq!(cmd, OnOffCmd::On);
}

#[test]
fn incoming_zcl_route_record_tx_power_soft_reset_and_disconnect() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    let _ = boot_and_form_network(&mut ncp);
    let pan_id = ncp.server().pan_id();

    // Incoming ZCL frame -> AF_INCOMING_MSG
    let mut aps = ApsHeader::unicast_ha(1, 2, CLUSTER_ON_OFF, 9, false).encode();
    aps.extend_from_slice(&[0x18, 0x05, 0x0B, 0x01, 0x00]); // ZCL DefaultResponse
    let rx_zcl = build_encrypted_device_spinel(
        pan_id,
        0x2222,
        DEVICE_IEEE,
        &TEST_NWK_KEY,
        1,
        NwkFrameType::Data,
        &aps,
    );
    ncp.feed_spinel_frame(&rx_zcl, 100_000).unwrap();
    let znp = decode_znp_frames(&ncp.drain_znp_tx());
    let af_in = znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
        .expect("missing AF_INCOMING_MSG");
    let decoded_in = AfIncomingMsg::decode(&af_in.payload).unwrap();
    assert_eq!(decoded_in.src_addr, 0x2222);
    assert_eq!(decoded_in.src_endpoint, 2);
    assert_eq!(decoded_in.cluster_id, CLUSTER_ON_OFF);
    assert_eq!(decoded_in.data, vec![0x18, 0x05, 0x0B, 0x01, 0x00]);

    // Incoming NWK Route Record -> ZDO_SRC_RTG_IND (relays: [0x1000, 0x2000], forwarded by 0x2000)
    if let Some(h) = ncp.host_mut() {
        h.import_backup_device(0x2222, DEVICE_IEEE, None);
        h.import_backup_device(0x1000, 0x0015_8D00_0000_1000, None);
        h.import_backup_device(0x2000, 0x0015_8D00_0000_2000, None);
    }
    let rr_payload = [NWK_CMD_ROUTE_RECORD, 2, 0x00, 0x10, 0x00, 0x20];
    let rr_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::command_secured(),
        dst_addr: 0x0000,
        src_addr: 0x2222,
        radius: 5,
        seq_num: 2,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let rr_aux = NwkAuxSecHeader::network_key(2, 0x0015_8D00_0000_2000, 0);
    let rr_nwk = encrypt_nwk_frame(&rr_hdr, &rr_aux, &rr_payload, &TEST_NWK_KEY).unwrap();
    let mut rr_psdu = [0u8; MAX_PSDU_LEN];
    let rr_psdu_len = build_frame(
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
            seq_num: Some(2),
            dst_pan_id: Some(pan_id),
            dst_addr: Addr::Short(0x0000),
            src_pan_id: None,
            src_addr: Addr::Short(0x2000),
            aux_security: None,
            header_ies: &[],
            payload: &rr_nwk,
        },
        &mut rr_psdu,
    )
    .unwrap();
    let rx_rr = {
        let sp = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &rr_psdu[..rr_psdu_len],
        };
        let mut out = vec![0u8; rr_psdu_len + 16];
        let n = encode_spinel_frame(&sp, &mut out).unwrap();
        out.truncate(n);
        out
    };
    ncp.feed_spinel_frame(&rx_rr, 110_000).unwrap();
    let rr_znp = decode_znp_frames(&ncp.drain_znp_tx());
    let rtg = rr_znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::SRC_RTG_IND)
        .expect("missing ZDO_SRC_RTG_IND");
    let decoded_rtg = ZdoSrcRtgInd::decode(&rtg.payload).unwrap();
    assert_eq!(decoded_rtg.dst_addr, 0x2222);
    assert_eq!(decoded_rtg.relay_list, vec![0x1000, 0x2000]);

    // SYS_SET_TX_POWER -> Spinel IID 1 PhyTxPower
    ncp.drain_spinel_tx();
    ncp.feed_znp_bytes(
        &SysSetTxPowerReq { tx_power: 10 }.to_frame().encode(),
        120_000,
    );
    let txp = ncp.drain_spinel_tx();
    assert_eq!(txp.len(), 1);
    let sp = decode_spinel_frame(&txp[0]).unwrap();
    assert_eq!(sp.header.iid, Iid::Zigbee);
    assert_eq!(sp.prop, Some(SpinelProp::PhyTxPower));
    assert_eq!(sp.payload, &[10]);

    // Host disconnect preserves ZigbeeHost & network state, drops partial decoder/TX queue
    ncp.feed_znp_bytes(&[0xFE, 0x05], 130_000); // partial truncated frame
    ncp.on_host_disconnect();
    assert!(ncp.host().is_some());
    assert!(ncp.drain_znp_tx().is_empty());

    // SYS_RESET_REQ -> drops ZigbeeHost + emits SoftResetIid + SYS_RESET_IND
    ncp.feed_znp_bytes(&SysResetReq { reset_type: 1 }.to_frame().encode(), 140_000);
    assert!(ncp.host().is_none());
    let rst_znp = decode_znp_frames(&ncp.drain_znp_tx());
    let rst_ind = rst_znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Sys && f.cmd1 == sys_cmd::RESET_IND)
        .expect("missing SYS_RESET_IND");
    assert_eq!(SysResetInd::decode(&rst_ind.payload).unwrap().product, 1);
    let rst_sp = ncp.drain_spinel_tx();
    assert_eq!(rst_sp.len(), 1);
    let sp = decode_spinel_frame(&rst_sp[0]).unwrap();
    assert_eq!(sp.header.iid, Iid::Zigbee);
    assert_eq!(sp.cmd, SpinelCmd::SoftResetIid);
}

#[cfg(feature = "ffi")]
#[test]
fn c_ffi_create_feed_tick_and_destroy_roundtrip() {
    use zigbee_ncp::ffi::{
        zigbee_ncp_create, zigbee_ncp_destroy, zigbee_ncp_feed_spinel_frame,
        zigbee_ncp_feed_znp_bytes, zigbee_ncp_on_host_disconnect, zigbee_ncp_tick,
        ZigbeeNcpNvVtable,
    };

    #[derive(Default)]
    struct TestNvCtx {
        map: BTreeMap<(u8, u16, u16), Vec<u8>>,
    }

    unsafe extern "C" fn nv_get(
        ctx: *mut c_void,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
        out_buf: *mut u8,
        buf_cap: usize,
    ) -> i32 {
        let store = unsafe { &*(ctx as *const TestNvCtx) };
        match store.map.get(&(sys_id, item_id, sub_id)) {
            Some(v) => {
                let n = v.len().min(buf_cap);
                unsafe { core::ptr::copy_nonoverlapping(v.as_ptr(), out_buf, n) };
                n as i32
            }
            None => -1,
        }
    }

    unsafe extern "C" fn nv_set(
        ctx: *mut c_void,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
        data: *const u8,
        len: usize,
    ) -> i32 {
        let store = unsafe { &mut *(ctx as *mut TestNvCtx) };
        let slice = if len == 0 {
            &[]
        } else {
            unsafe { core::slice::from_raw_parts(data, len) }
        };
        store.map.insert((sys_id, item_id, sub_id), slice.to_vec());
        0
    }

    unsafe extern "C" fn nv_del(ctx: *mut c_void, sys_id: u8, item_id: u16, sub_id: u16) -> i32 {
        let store = unsafe { &mut *(ctx as *mut TestNvCtx) };
        i32::from(store.map.remove(&(sys_id, item_id, sub_id)).is_some())
    }

    unsafe extern "C" fn nv_len(ctx: *mut c_void, sys_id: u8, item_id: u16, sub_id: u16) -> i32 {
        let store = unsafe { &*(ctx as *const TestNvCtx) };
        store
            .map
            .get(&(sys_id, item_id, sub_id))
            .map_or(-1, |v| v.len() as i32)
    }

    unsafe extern "C" fn capture_tx(data: *const u8, len: usize, ctx: *mut c_void) {
        let out = unsafe { &mut *(ctx as *mut Vec<Vec<u8>>) };
        let slice = unsafe { core::slice::from_raw_parts(data, len) };
        out.push(slice.to_vec());
    }

    let mut nv_ctx = TestNvCtx::default();
    let mut znp_out: Vec<Vec<u8>> = Vec::new();
    let mut spinel_out: Vec<Vec<u8>> = Vec::new();

    let nv_vtable = ZigbeeNcpNvVtable {
        ctx: (&mut nv_ctx as *mut TestNvCtx).cast::<c_void>(),
        get: Some(nv_get),
        set: Some(nv_set),
        del: Some(nv_del),
        len: Some(nv_len),
    };

    unsafe {
        let handle = zigbee_ncp_create(
            COORD_IEEE,
            TEST_TCLK_SEED.as_ptr(),
            nv_vtable,
            Some(capture_tx),
            (&mut znp_out as *mut Vec<Vec<u8>>).cast::<c_void>(),
            Some(capture_tx),
            (&mut spinel_out as *mut Vec<Vec<u8>>).cast::<c_void>(),
        );
        assert!(!handle.is_null());

        // 1. SYS_PING + FormNetwork via C FFI
        let ping_bytes = MtFrame::sreq(MtSubsys::Sys, sys_cmd::PING, vec![]).encode();
        zigbee_ncp_feed_znp_bytes(handle, ping_bytes.as_ptr(), ping_bytes.len(), 1_000);

        let form_bytes = AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame()
        .encode();
        zigbee_ncp_feed_znp_bytes(handle, form_bytes.as_ptr(), form_bytes.len(), 2_000);

        // 2. Feed a Beacon Request via Spinel FFI
        let beacon_req = build_beacon_request_spinel();
        zigbee_ncp_feed_spinel_frame(handle, beacon_req.as_ptr(), beacon_req.len(), 3_000);

        // 3. Tick + disconnect + destroy
        zigbee_ncp_tick(handle, 4_000);
        zigbee_ncp_on_host_disconnect(handle);
        zigbee_ncp_destroy(handle);

        // Verify NULL safety
        zigbee_ncp_tick(core::ptr::null_mut(), 5_000);
        zigbee_ncp_destroy(core::ptr::null_mut());
    }

    let decoded_znp = decode_znp_frames(&znp_out);
    assert!(decoded_znp
        .iter()
        .any(|f| f.subsys == MtSubsys::Sys && f.cmd1 == sys_cmd::PING));
    assert!(decoded_znp
        .iter()
        .any(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::STATE_CHANGE_IND));
    // 8 radio init frames + 1 beacon response + 1 initial Link Status broadcast
    assert_eq!(spinel_out.len(), 10);
    // NV vtable received persisted items (NV_EXTADDR, NV_PANID, NV_EXTENDED_PAN_ID, NV_BDBNODEISONANETWORK)
    assert!(!nv_ctx.map.is_empty());
}
