//! Edge-case & failure-mode integration test suite for `zigbee-ncp`.
//!
//! Covers:
//! 1. Host USB disconnect mid-session / mid-MT-frame (decoder reset + stale TX
//!    purge while preserving formed Zigbee network & Spinel `IID 1` state).
//! 2. `SYS_RESET_REQ` (`SoftReset`) -> Spinel `IID 1` `SoftResetIid` +
//!    `SYS_RESET_IND` + clean network re-formation.
//! 3. Install-code joining via `APP_CNF_BDB_ADD_INSTALLCODE` (both pre- and
//!    post-formation) with Transport-Key encrypted under the derived link key.
//! 4. Router-mediated `Update-Device` join + `RouteRecord` (`ZDO_SRC_RTG_IND`)
//!    + `NWK Leave` (`ZDO_LEAVE_IND`).
//! 5. C FFI defensive safety: null handles, null data pointers (`len == 0` and
//!    `len > 0`), null TX/NV callbacks, and NV vtable returning `-1`.

#[cfg(feature = "ffi")]
use core::ffi::c_void;

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::parse_transport_key_aps;
use zigbee_host::{
    build_leave_cmd, derive_install_code_link_key, encrypt_nwk_frame, zigbee_install_code_crc16,
    ApsHeader, HostEvent, LeaveCmd, NwkAuxSecHeader, NwkFrameControl, NwkFrameType, NwkHeader,
    UpdateDeviceCommand, UpdateDeviceStatus, MAC_CMD_ASSOCIATION_REQUEST, NWK_CMD_ROUTE_RECORD,
    ZIGBEE_ALLIANCE_09_KEY,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    app_cnf_cmd, bdb_mode, mt_cap, sys_cmd, util_cmd, zdo_cmd, AfRegisterReq,
    AppCnfBdbAddInstallCodeReq, AppCnfBdbCommissioningNotification, AppCnfBdbSetChannelReq,
    AppCnfBdbStartCommissioningReq, InMemoryNvStore, MtCmdType, MtFrame, MtFrameDecoder, MtSubsys,
    SysOsalNvWriteReq, SysPingRsp, SysResetInd, SysResetReq, UtilGetDeviceInfoRsp, ZdoDeviceState,
    ZdoLeaveInd, ZdoMgmtPermitJoinReq, ZdoSrcRtgInd, ZdoStateChangeInd, ZdoTcDevInd, ZnpStatus,
    NV_PRECFGKEY,
};
#[cfg(feature = "ffi")]
use zigbee_znp::{SysNvReadRsp, SysOsalNvDeleteReq, SysOsalNvLengthReq, SysOsalNvReadReq};

const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const ROUTER_IEEE: u64 = 0x0015_8D00_0100_1000;
const ROUTER_SHORT: u16 = 0x1000;
const CHILD_IEEE: u64 = 0x0015_8D00_0234_5678;
const CHILD_SHORT: u16 = 0x3456;
const INSTALL_CODE_IEEE: u64 = 0x0015_8D00_0999_8888;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
];
const TEST_TCLK_SEED: [u8; 32] = [0xA5; 32];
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
        seq_num: 17,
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
        seq_num: Some(5),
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

fn form_network(ncp: &mut ZigbeeNcp<InMemoryNvStore>, channel: u8, now_us: u64) {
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
        now_us + 1_000,
    );
    ncp.feed_znp_bytes(
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << channel,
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
}

fn make_install_code_with_crc(raw_16: &[u8; 16]) -> Vec<u8> {
    let crc = zigbee_install_code_crc16(raw_16);
    let mut code = Vec::with_capacity(18);
    code.extend_from_slice(raw_16);
    code.extend_from_slice(&crc.to_le_bytes());
    code
}

// ---------------------------------------------------------------------------
// 1. Host USB disconnect mid-session / mid-MT-frame
// ---------------------------------------------------------------------------

#[test]
fn host_disconnect_mid_mt_frame_resets_decoder_clears_znp_tx_and_preserves_network() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    form_network(&mut ncp, 15, 1_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    let pan_before = ncp.server().pan_id();
    let ch_before = ncp.server().channel();

    // Queue a valid SYS_PING response WITHOUT draining znp_tx (simulates
    // unread outbound bytes sitting in the USB TX queue when host drops).
    ncp.feed_znp_bytes(
        &MtFrame::sreq(MtSubsys::Sys, sys_cmd::PING, vec![]).encode(),
        10_000,
    );

    // Feed a truncated / mid-frame MT header + partial payload (SOF=0xFE, len=10,
    // cmd0=0x21, cmd1=0x01, only 3 payload bytes instead of 10 + FCS).
    ncp.feed_znp_bytes(&[0xFE, 0x0A, 0x21, 0x01, 0xDE, 0xAD, 0xBE], 11_000);

    // USB host disconnects abruptly.
    ncp.on_host_disconnect();

    // Stale outbound ZNP queue MUST be empty, while ZigbeeHost & IID 1 state
    // MUST remain intact.
    assert!(
        ncp.drain_znp_tx().is_empty(),
        "stale znp_tx must be cleared on host disconnect"
    );
    assert!(
        ncp.host().is_some(),
        "ZigbeeHost must stay alive across host USB disconnect"
    );
    assert_eq!(ncp.server().pan_id(), pan_before);
    assert_eq!(ncp.server().channel(), ch_before);
    assert_eq!(ncp.server().device_state(), ZdoDeviceState::ZbCoord);

    // Radio side (Spinel IID 1) continues serving the mesh even before host reconnects.
    let beacon_req = build_beacon_request_spinel();
    ncp.feed_spinel_frame(&beacon_req, 12_000).unwrap();
    let radio_tx = ncp.drain_spinel_tx();
    assert!(
        radio_tx.iter().any(|raw| {
            let sp = decode_spinel_frame(raw).unwrap();
            sp.header.iid == Iid::Zigbee
                && sp.prop == Some(SpinelProp::StreamRaw)
                && parse_frame(sp.payload).unwrap().prefix.fcf.frame_type == FrameType::Beacon
        }),
        "Spinel IID 1 must still answer Beacon Requests after host disconnect"
    );

    // Host reconnects and immediately sends SYS_PING + UTIL_GET_DEVICE_INFO.
    // Because the decoder was reset, these frames parse cleanly without getting
    // swallowed by the old truncated frame!
    let mut reconnect_bytes = MtFrame::sreq(MtSubsys::Sys, sys_cmd::PING, vec![]).encode();
    reconnect_bytes.extend_from_slice(
        &MtFrame::sreq(MtSubsys::Util, util_cmd::GET_DEVICE_INFO, vec![]).encode(),
    );
    ncp.feed_znp_bytes(&reconnect_bytes, 20_000);

    let responses = decode_znp_frames(&ncp.drain_znp_tx());
    assert_eq!(
        responses.len(),
        2,
        "expected SYS_PING + UTIL_GET_DEVICE_INFO SRSPs"
    );

    let ping = responses
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Srsp && f.subsys == MtSubsys::Sys && f.cmd1 == sys_cmd::PING
        })
        .expect("missing SYS_PING SRSP after reconnect");
    assert_eq!(
        SysPingRsp::decode(&ping.payload).unwrap().capabilities,
        mt_cap::DEFAULT
    );

    let dev_info_frame = responses
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Srsp
                && f.subsys == MtSubsys::Util
                && f.cmd1 == util_cmd::GET_DEVICE_INFO
        })
        .expect("missing UTIL_GET_DEVICE_INFO SRSP after reconnect");
    let dev_info = UtilGetDeviceInfoRsp::decode(&dev_info_frame.payload).unwrap();
    assert_eq!(dev_info.status, ZnpStatus::Success.as_u8());
    assert_eq!(dev_info.ieee_addr, COORD_IEEE.to_le_bytes());
    assert_eq!(dev_info.short_addr, 0x0000);
    assert_eq!(dev_info.device_state, ZdoDeviceState::ZbCoord.as_u8());
}

// ---------------------------------------------------------------------------
// 2. SYS_RESET_REQ (SoftReset) + clean network re-formation
// ---------------------------------------------------------------------------

#[test]
fn sys_reset_req_emits_soft_reset_iid_and_reset_ind_and_allows_clean_reformation() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    form_network(&mut ncp, 15, 1_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
    assert!(ncp.host().is_some());

    // Trigger SYS_RESET_REQ (SoftReset = 0x01).
    ncp.feed_znp_bytes(&SysResetReq { reset_type: 1 }.to_frame().encode(), 50_000);

    assert!(ncp.host().is_none(), "SoftReset must tear down ZigbeeHost");
    assert_eq!(ncp.server().device_state(), ZdoDeviceState::Hold);

    // Verify SYS_RESET_IND emitted on ZNP.
    let rst_znp = decode_znp_frames(&ncp.drain_znp_tx());
    let rst_ind_frame = rst_znp
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Sys
                && f.cmd1 == sys_cmd::RESET_IND
        })
        .expect("missing SYS_RESET_IND");
    let rst_ind = SysResetInd::decode(&rst_ind_frame.payload).unwrap();
    assert_eq!(rst_ind.transportrev, 2);
    assert_eq!(rst_ind.product, 1);
    assert_eq!(rst_ind.majorrel, 2);
    assert_eq!(rst_ind.minorrel, 7);
    assert_eq!(rst_ind.hwrev, 0);

    // Verify Spinel IID 1 SoftResetIid emitted to RCP.
    let rst_spinel = ncp.drain_spinel_tx();
    assert_eq!(rst_spinel.len(), 1);
    let sp = decode_spinel_frame(&rst_spinel[0]).unwrap();
    assert_eq!(sp.header.iid, Iid::Zigbee);
    assert_eq!(sp.cmd, SpinelCmd::SoftResetIid);

    // Feeding a Spinel frame while reset (host == None) is a safe no-op.
    assert_eq!(
        ncp.feed_spinel_frame(&build_beacon_request_spinel(), 55_000)
            .unwrap(),
        None
    );

    // Cleanly re-form the network on a new channel (ch 20).
    // Endpoint 1 was cleared by SoftReset, so AF_REGISTER(1) must succeed (not DuplicateEntry).
    form_network(&mut ncp, 20, 60_000);
    assert!(
        ncp.host().is_some(),
        "ZigbeeHost must be recreated on re-formation"
    );

    let reform_znp = decode_znp_frames(&ncp.drain_znp_tx());
    let af_reg_rsp = reform_znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == zigbee_znp::af_cmd::REGISTER)
        .expect("missing AF_REGISTER SRSP after reset");
    assert_eq!(af_reg_rsp.payload, vec![ZnpStatus::Success.as_u8()]);

    let state_ind = reform_znp
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::STATE_CHANGE_IND
        })
        .expect("missing ZDO_STATE_CHANGE_IND on re-formation");
    assert_eq!(
        ZdoStateChangeInd::decode(&state_ind.payload).unwrap().state,
        ZdoDeviceState::ZbCoord.as_u8()
    );

    let bdb_notif = reform_znp
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::AppCnf
                && f.cmd1 == app_cnf_cmd::BDB_COMMISSIONING_NOTIFICATION
        })
        .expect("missing BDB_COMMISSIONING_NOTIFICATION on re-formation");
    let decoded_bdb = AppCnfBdbCommissioningNotification::decode(&bdb_notif.payload).unwrap();
    assert_eq!(decoded_bdb.status, ZnpStatus::Success.as_u8());
    assert_eq!(
        decoded_bdb.commissioning_mode,
        zigbee_znp::bdb_notif_mode::FORMATION
    );

    // Verify Spinel IID 1 radio setup emitted with new channel 20.
    let reform_spinel = ncp.drain_spinel_tx();
    assert_eq!(reform_spinel.len(), 8);
    let ch_sp = decode_spinel_frame(&reform_spinel[0]).unwrap();
    assert_eq!(ch_sp.header.iid, Iid::Zigbee);
    assert_eq!(ch_sp.prop, Some(SpinelProp::PhyChan));
    assert_eq!(ch_sp.payload, &[20]);

    // UTIL_GET_DEVICE_INFO reports DEV_ZB_COORD on the re-formed network.
    ncp.feed_znp_bytes(
        &MtFrame::sreq(MtSubsys::Util, util_cmd::GET_DEVICE_INFO, vec![]).encode(),
        70_000,
    );
    let info_znp = decode_znp_frames(&ncp.drain_znp_tx());
    let dev_info = UtilGetDeviceInfoRsp::decode(&info_znp[0].payload).unwrap();
    assert_eq!(dev_info.device_state, ZdoDeviceState::ZbCoord.as_u8());
}

// ---------------------------------------------------------------------------
// 3. Install-code joining via APP_CNF_BDB_ADD_INSTALLCODE
// ---------------------------------------------------------------------------

#[test]
fn install_code_join_uses_derived_link_key_post_formation() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    form_network(&mut ncp, 15, 1_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
    let pan_id = ncp.server().pan_id();

    // Register 16-byte install code + 2-byte CRC16 via ZNP APP_CNF_BDB_ADD_INSTALLCODE.
    let raw_code: [u8; 16] = [
        0x83, 0xFE, 0xD3, 0x40, 0x7A, 0x93, 0x97, 0x23, 0xA5, 0xC6, 0x39, 0xB2, 0x69, 0x16, 0xD5,
        0x05,
    ];
    let code_with_crc = make_install_code_with_crc(&raw_code);
    let expected_link_key = derive_install_code_link_key(&code_with_crc).unwrap();
    assert_ne!(expected_link_key, ZIGBEE_ALLIANCE_09_KEY);

    ncp.feed_znp_bytes(
        &AppCnfBdbAddInstallCodeReq {
            install_code_format: 0x01,
            ieee_addr: INSTALL_CODE_IEEE.to_le_bytes(),
            install_code: code_with_crc.clone(),
        }
        .to_frame()
        .encode(),
        10_000,
    );
    let ic_znp = decode_znp_frames(&ncp.drain_znp_tx());
    let ic_rsp = ic_znp
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Srsp
                && f.subsys == MtSubsys::AppCnf
                && f.cmd1 == app_cnf_cmd::BDB_ADD_INSTALLCODE
        })
        .expect("missing APP_CNF_BDB_ADD_INSTALLCODE SRSP");
    assert_eq!(ic_rsp.payload, vec![ZnpStatus::Success.as_u8()]);

    // Open permit join.
    ncp.feed_znp_bytes(
        &ZdoMgmtPermitJoinReq {
            addr_mode: 0x0F,
            dst_addr: 0xFFFC,
            duration: 60,
            tc_significance: 0x01,
        }
        .to_frame()
        .encode(),
        20_000,
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // Device associates directly with coordinator.
    let assoc_req = build_assoc_request_spinel(pan_id, INSTALL_CODE_IEEE, 0x8E);
    ncp.feed_spinel_frame(&assoc_req, 30_000).unwrap();
    let _ = ncp.drain_spinel_tx();

    // Single Data Request from FFD router (0x8E): delivers MAC Association Response AND
    // flushes APS Transport-Key(NWK) directly right after it (`05-3474-23` §4.6.3.1).
    let poll1 = build_data_request_spinel(pan_id, INSTALL_CODE_IEEE, 3);
    ncp.feed_spinel_frame(&poll1, 35_000).unwrap();

    // Find the APS Transport-Key frame in Spinel TX (unicast MAC Data with
    // unencrypted NWK header, skipping any initial Link Status broadcast).
    let assoc_spinel = ncp.drain_spinel_tx();
    let tk_raw = assoc_spinel
        .iter()
        .find(|raw| {
            let sp = decode_spinel_frame(raw).unwrap();
            sp.header.iid == Iid::Zigbee
                && sp.prop == Some(SpinelProp::StreamRaw)
                && parse_frame(sp.payload)
                    .map(|m| {
                        m.prefix.fcf.frame_type == FrameType::Data
                            && m.prefix.dst_addr != Addr::Short(0xFFFF)
                    })
                    .unwrap_or(false)
        })
        .expect("missing APS Transport-Key Spinel frame");
    let tk_sp = decode_spinel_frame(tk_raw).unwrap();
    let tk_mac = parse_frame(tk_sp.payload).unwrap();
    let (nwk_hdr, nwk_hdr_len) = NwkHeader::parse(tk_mac.payload).unwrap();
    assert!(!nwk_hdr.frame_ctrl.security);
    let aps_slice = &tk_mac.payload[nwk_hdr_len..];

    // Must NOT decrypt with the well-known default ZIGBEE_ALLIANCE_09_KEY.
    assert!(
        parse_transport_key_aps(aps_slice, &ZIGBEE_ALLIANCE_09_KEY, None).is_err(),
        "Transport-Key for install-code device must NOT use default ZIGBEE_ALLIANCE_09_KEY"
    );

    // MUST decrypt with the install-code derived link key and carry TEST_NWK_KEY.
    let (_, _, tk_cmd) = parse_transport_key_aps(aps_slice, &expected_link_key, None)
        .expect("failed to decrypt with install-code link key");
    assert_eq!(tk_cmd.network_key, TEST_NWK_KEY);
    assert_eq!(tk_cmd.dst_ieee, INSTALL_CODE_IEEE);
    assert_eq!(tk_cmd.src_ieee, COORD_IEEE);

    // ZDO_TC_DEV_IND emitted on ZNP for the joining device.
    let znp_out = decode_znp_frames(&ncp.drain_znp_tx());
    let tc_ind = znp_out
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::TC_DEV_IND)
        .expect("missing ZDO_TC_DEV_IND");
    let decoded_tc = ZdoTcDevInd::decode(&tc_ind.payload).unwrap();
    assert_eq!(decoded_tc.ext_addr, INSTALL_CODE_IEEE.to_le_bytes());
    assert_ne!(decoded_tc.src_nwk_addr, 0x0000);
}

#[test]
fn install_code_registered_before_formation_is_applied_when_network_forms() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));

    let raw_code: [u8; 16] = [
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0,
        0x01,
    ];
    let code_with_crc = make_install_code_with_crc(&raw_code);
    let expected_link_key = derive_install_code_link_key(&code_with_crc).unwrap();

    // Register install code BEFORE FormNetwork (buffered in pending_install_codes).
    ncp.feed_znp_bytes(
        &AppCnfBdbAddInstallCodeReq {
            install_code_format: 0x01,
            ieee_addr: INSTALL_CODE_IEEE.to_le_bytes(),
            install_code: code_with_crc,
        }
        .to_frame()
        .encode(),
        1_000,
    );
    let _ = ncp.drain_znp_tx();

    // Now form the network.
    form_network(&mut ncp, 15, 2_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // Verify ZigbeeHost received the buffered install-code key.
    let host = ncp.host().expect("host must exist after formation");
    assert_eq!(host.device_link_key(INSTALL_CODE_IEEE), expected_link_key);
}

// ---------------------------------------------------------------------------
// 4. Router-mediated Update-Device join + RouteRecord + NWK Leave
// ---------------------------------------------------------------------------

#[test]
fn router_update_device_route_record_and_nwk_leave_emit_zdo_indications() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    form_network(&mut ncp, 15, 1_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
    let pan_id = ncp.server().pan_id();

    // Open permit join so Update-Device(StandardUnsecuredJoin) is accepted.
    ncp.feed_znp_bytes(
        &ZdoMgmtPermitJoinReq {
            addr_mode: 0x0F,
            dst_addr: 0xFFFC,
            duration: 120,
            tc_significance: 0x01,
        }
        .to_frame()
        .encode(),
        10_000,
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // 1. Router (0x1000) is an already-joined mesh router sending NWK-encrypted APS Update-Device for child 0x3456.
    ncp.host_mut()
        .expect("host active")
        .import_backup_device(ROUTER_SHORT, ROUTER_IEEE, None);
    let upd = UpdateDeviceCommand {
        device_ieee: CHILD_IEEE,
        device_short: CHILD_SHORT,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let mut upd_aps = ApsHeader::command(0x05, false, true).encode();
    upd_aps.extend_from_slice(&upd.encode());
    let upd_spinel = build_encrypted_device_spinel(
        pan_id,
        ROUTER_SHORT,
        ROUTER_IEEE,
        &TEST_NWK_KEY,
        1,
        NwkFrameType::Data,
        &upd_aps,
    );
    let ev = ncp.feed_spinel_frame(&upd_spinel, 20_000).unwrap();
    assert_eq!(
        ev,
        Some(HostEvent::UpdateDevice {
            parent_short: ROUTER_SHORT,
            cmd: upd,
        })
    );

    // Verify ZDO_TC_DEV_IND emitted on ZNP for the router-joined child with real parent_short.
    let upd_znp = decode_znp_frames(&ncp.drain_znp_tx());
    let tc_ind_frame = upd_znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::TC_DEV_IND)
        .expect("missing ZDO_TC_DEV_IND for router-mediated Update-Device");
    let tc_ind = ZdoTcDevInd::decode(&tc_ind_frame.payload).unwrap();
    assert_eq!(tc_ind.src_nwk_addr, CHILD_SHORT);
    assert_eq!(tc_ind.ext_addr, CHILD_IEEE.to_le_bytes());
    assert_eq!(tc_ind.parent_addr, ROUTER_SHORT);

    // Verify Spinel TX emitted a Tunnel-Data / Transport-Key frame routed to ROUTER_SHORT.
    let upd_spinel_tx = ncp.drain_spinel_tx();
    let has_router_tx = upd_spinel_tx.iter().any(|raw| {
        let sp = decode_spinel_frame(raw).unwrap();
        sp.header.iid == Iid::Zigbee
            && sp.prop == Some(SpinelProp::StreamRaw)
            && parse_frame(sp.payload)
                .map(|m| m.prefix.dst_addr == Addr::Short(ROUTER_SHORT))
                .unwrap_or(false)
    });
    assert!(
        has_router_tx,
        "expected Spinel TX frame addressed to parent router 0x1000"
    );

    // 2. Child sends NWK Route Record (relays: [0x1000, 0x2000]) forwarded by 0x2000 -> ZDO_SRC_RTG_IND.
    let relay2_short = 0x2000u16;
    let relay2_ieee = 0x0012_4B00_0000_2000u64;
    ncp.host_mut()
        .expect("host active")
        .import_backup_device(relay2_short, relay2_ieee, None);
    let rr_payload = [NWK_CMD_ROUTE_RECORD, 2, 0x00, 0x10, 0x00, 0x20];
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::command_secured(),
        dst_addr: 0x0000,
        src_addr: CHILD_SHORT,
        radius: 5,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(1, relay2_ieee, 0);
    let nwk_enc = encrypt_nwk_frame(&nwk_hdr, &aux, &rr_payload, &TEST_NWK_KEY).unwrap();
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
            dst_pan_id: Some(pan_id),
            dst_addr: Addr::Short(0x0000),
            src_pan_id: None,
            src_addr: Addr::Short(relay2_short),
            aux_security: None,
            header_ies: &[],
            payload: &nwk_enc,
        },
        &mut psdu,
    )
    .unwrap();
    let rr_spinel = {
        let sp = SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: &psdu[..psdu_len],
        };
        let mut out = vec![0u8; psdu_len + 16];
        let n = encode_spinel_frame(&sp, &mut out).unwrap();
        out.truncate(n);
        out
    };
    ncp.feed_spinel_frame(&rr_spinel, 30_000).unwrap();

    let rr_znp = decode_znp_frames(&ncp.drain_znp_tx());
    let rtg_frame = rr_znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::SRC_RTG_IND)
        .expect("missing ZDO_SRC_RTG_IND");
    let rtg = ZdoSrcRtgInd::decode(&rtg_frame.payload).unwrap();
    assert_eq!(rtg.dst_addr, CHILD_SHORT);
    assert_eq!(rtg.relay_list, vec![0x1000, 0x2000]);

    // 3. Child sends NWK Leave (rejoin=false) -> ZDO_LEAVE_IND + source route purged.
    let leave_payload = build_leave_cmd(&LeaveCmd {
        remove_children: false,
        request: false,
        rejoin: false,
    });
    let leave_spinel = build_encrypted_device_spinel(
        pan_id,
        CHILD_SHORT,
        CHILD_IEEE,
        &TEST_NWK_KEY,
        2,
        NwkFrameType::Command,
        &leave_payload,
    );
    let leave_ev = ncp.feed_spinel_frame(&leave_spinel, 40_000).unwrap();
    assert_eq!(
        leave_ev,
        Some(HostEvent::DeviceLeft {
            short_addr: CHILD_SHORT,
            ieee: CHILD_IEEE,
            rejoin: false,
        })
    );

    let leave_znp = decode_znp_frames(&ncp.drain_znp_tx());
    let leave_frame = leave_znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::LEAVE_IND)
        .expect("missing ZDO_LEAVE_IND");
    let leave_ind = ZdoLeaveInd::decode(&leave_frame.payload).unwrap();
    assert_eq!(leave_ind.src_addr, CHILD_SHORT);
    assert_eq!(leave_ind.ext_addr, CHILD_IEEE.to_le_bytes());
    assert_eq!(leave_ind.request, 0);
    assert_eq!(leave_ind.remove, 0);
    assert_eq!(leave_ind.rejoin, 0);

    // Verify source route for the departed child was purged from ZigbeeHost.
    assert!(
        ncp.host()
            .unwrap()
            .source_routes()
            .build_subframe(CHILD_SHORT)
            .is_none(),
        "source route should be purged after NWK Leave"
    );
}

// ---------------------------------------------------------------------------
// 5. C FFI defensive safety
// ---------------------------------------------------------------------------

#[cfg(feature = "ffi")]
#[test]
fn c_ffi_null_handles_null_buffers_and_null_callbacks_are_safe() {
    use zigbee_ncp::ffi::{
        zigbee_ncp_create, zigbee_ncp_destroy, zigbee_ncp_feed_spinel_frame,
        zigbee_ncp_feed_znp_bytes, zigbee_ncp_on_host_disconnect, zigbee_ncp_tick,
        ZigbeeNcpNvVtable,
    };

    let ping = MtFrame::sreq(MtSubsys::Sys, sys_cmd::PING, vec![]).encode();
    let beacon_req = build_beacon_request_spinel();

    // 1. All FFI functions with NULL handle -> zero panics, zero UB.
    unsafe {
        zigbee_ncp_destroy(core::ptr::null_mut());
        zigbee_ncp_feed_znp_bytes(core::ptr::null_mut(), ping.as_ptr(), ping.len(), 1_000);
        zigbee_ncp_feed_znp_bytes(core::ptr::null_mut(), core::ptr::null(), 0, 1_000);
        zigbee_ncp_feed_znp_bytes(core::ptr::null_mut(), core::ptr::null(), 64, 1_000);
        zigbee_ncp_feed_spinel_frame(
            core::ptr::null_mut(),
            beacon_req.as_ptr(),
            beacon_req.len(),
            1_000,
        );
        zigbee_ncp_feed_spinel_frame(core::ptr::null_mut(), core::ptr::null(), 0, 1_000);
        zigbee_ncp_feed_spinel_frame(core::ptr::null_mut(), core::ptr::null(), 64, 1_000);
        zigbee_ncp_tick(core::ptr::null_mut(), 1_000);
        zigbee_ncp_on_host_disconnect(core::ptr::null_mut());
    }

    // 2. Valid handle with NULL tclk_seed, NULL TX callbacks, and all-NULL NV vtable
    //    (falls back to InMemoryNvStore).
    let null_nv = ZigbeeNcpNvVtable {
        ctx: core::ptr::null_mut(),
        get: None,
        set: None,
        del: None,
        len: None,
    };

    unsafe {
        let handle = zigbee_ncp_create(
            COORD_IEEE,
            core::ptr::null(),
            null_nv,
            None,
            core::ptr::null_mut(),
            None,
            core::ptr::null_mut(),
        );
        assert!(!handle.is_null());

        // Null data/frame with len == 0 and len > 0 must be safely ignored.
        zigbee_ncp_feed_znp_bytes(handle, core::ptr::null(), 0, 2_000);
        zigbee_ncp_feed_znp_bytes(handle, core::ptr::null(), 32, 3_000);
        zigbee_ncp_feed_spinel_frame(handle, core::ptr::null(), 0, 4_000);
        zigbee_ncp_feed_spinel_frame(handle, core::ptr::null(), 32, 5_000);

        // Normal traffic with null TX callbacks must not panic.
        zigbee_ncp_feed_znp_bytes(handle, ping.as_ptr(), ping.len(), 6_000);
        let form = AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame()
        .encode();
        zigbee_ncp_feed_znp_bytes(handle, form.as_ptr(), form.len(), 7_000);
        zigbee_ncp_feed_spinel_frame(handle, beacon_req.as_ptr(), beacon_req.len(), 8_000);
        zigbee_ncp_tick(handle, 9_000);
        zigbee_ncp_on_host_disconnect(handle);
        zigbee_ncp_destroy(handle);
    }
}

#[cfg(feature = "ffi")]
#[test]
fn c_ffi_failing_nv_vtable_returning_neg_one_causes_zero_panics() {
    use zigbee_ncp::ffi::{
        zigbee_ncp_create, zigbee_ncp_destroy, zigbee_ncp_feed_znp_bytes, zigbee_ncp_tick,
        ZigbeeNcpNvVtable,
    };

    unsafe extern "C" fn failing_get(
        _ctx: *mut c_void,
        _sys_id: u8,
        _item_id: u16,
        _sub_id: u16,
        _out_buf: *mut u8,
        _buf_cap: usize,
    ) -> i32 {
        -1
    }

    unsafe extern "C" fn failing_set(
        _ctx: *mut c_void,
        _sys_id: u8,
        _item_id: u16,
        _sub_id: u16,
        _data: *const u8,
        _len: usize,
    ) -> i32 {
        -1
    }

    unsafe extern "C" fn failing_del(
        _ctx: *mut c_void,
        _sys_id: u8,
        _item_id: u16,
        _sub_id: u16,
    ) -> i32 {
        -1
    }

    unsafe extern "C" fn failing_len(
        _ctx: *mut c_void,
        _sys_id: u8,
        _item_id: u16,
        _sub_id: u16,
    ) -> i32 {
        -1
    }

    unsafe extern "C" fn capture_tx(data: *const u8, len: usize, ctx: *mut c_void) {
        let out = unsafe { &mut *(ctx as *mut Vec<Vec<u8>>) };
        let slice = unsafe { core::slice::from_raw_parts(data, len) };
        out.push(slice.to_vec());
    }

    // Exercise both full failing vtable AND partial vtable (len: None -> probes via get).
    for provide_len in [true, false] {
        let mut znp_out: Vec<Vec<u8>> = Vec::new();
        let failing_nv = ZigbeeNcpNvVtable {
            ctx: core::ptr::null_mut(),
            get: Some(failing_get),
            set: Some(failing_set),
            del: Some(failing_del),
            len: if provide_len { Some(failing_len) } else { None },
        };

        unsafe {
            let handle = zigbee_ncp_create(
                COORD_IEEE,
                TEST_TCLK_SEED.as_ptr(),
                failing_nv,
                Some(capture_tx),
                (&mut znp_out as *mut Vec<Vec<u8>>).cast::<c_void>(),
                None,
                core::ptr::null_mut(),
            );
            assert!(!handle.is_null());

            // Read, write, length, delete against failing NV vtable.
            let nv_read = SysOsalNvReadReq {
                id: NV_PRECFGKEY,
                offset: 0,
            }
            .to_frame()
            .encode();
            zigbee_ncp_feed_znp_bytes(handle, nv_read.as_ptr(), nv_read.len(), 1_000);

            let nv_write = SysOsalNvWriteReq {
                id: NV_PRECFGKEY,
                offset: 0,
                value: TEST_NWK_KEY.to_vec(),
            }
            .to_frame()
            .encode();
            zigbee_ncp_feed_znp_bytes(handle, nv_write.as_ptr(), nv_write.len(), 2_000);

            let nv_len = SysOsalNvLengthReq { id: NV_PRECFGKEY }.to_frame().encode();
            zigbee_ncp_feed_znp_bytes(handle, nv_len.as_ptr(), nv_len.len(), 3_000);

            let nv_del = SysOsalNvDeleteReq {
                id: NV_PRECFGKEY,
                item_len: 16,
            }
            .to_frame()
            .encode();
            zigbee_ncp_feed_znp_bytes(handle, nv_del.as_ptr(), nv_del.len(), 4_000);

            // Network formation + tick + soft reset still complete cleanly.
            let form = AppCnfBdbStartCommissioningReq {
                mode: bdb_mode::NETWORK_FORMATION,
            }
            .to_frame()
            .encode();
            zigbee_ncp_feed_znp_bytes(handle, form.as_ptr(), form.len(), 5_000);
            zigbee_ncp_tick(handle, 6_000);

            let reset = SysResetReq { reset_type: 1 }.to_frame().encode();
            zigbee_ncp_feed_znp_bytes(handle, reset.as_ptr(), reset.len(), 7_000);
            zigbee_ncp_destroy(handle);
        }

        let decoded = decode_znp_frames(&znp_out);
        let read_rsp = decoded
            .iter()
            .find(|f| f.subsys == MtSubsys::Sys && f.cmd1 == sys_cmd::OSAL_NV_READ)
            .expect("missing SYS_OSAL_NV_READ SRSP");
        assert_eq!(
            SysNvReadRsp::decode(&read_rsp.payload).unwrap().status,
            ZnpStatus::NvOperFailed.as_u8()
        );
        assert!(decoded
            .iter()
            .any(|f| f.subsys == MtSubsys::Sys && f.cmd1 == sys_cmd::RESET_IND));
    }
}
