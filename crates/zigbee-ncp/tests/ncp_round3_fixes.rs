//! Regression tests for Round 3 review findings in `zigbee-ncp`:
//!
//! 1. `ZigbeeNcp.tx_power_dbm` is `Option<i8>` (default `None`); `SpinelProp::PhyTxPower` is
//!    only emitted when the host explicitly calls `SYS_SET_TX_POWER`, and re-applied on form
//!    and radio recovery.
//! 2. `ZDO_MGMT_PERMIT_JOIN_REQ` with `duration = 0xFF` is clamped to `254` (`0xFE`) end-to-end.
//! 3. Green Power commissioning commands `0xE2` & `0xE3` and Maintenance GPDFs emit
//!    `GP Commissioning Notification` (`0x04`).
//! 4. `APP_CNF_BDB_ADD_INSTALLCODE` with `format == 0x02` (pre-derived 16-byte key) is accepted
//!    both before and after network formation.

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::{
    encode_gp_frame_into, GpAppId, GpDirection, GpFrame, GpFrameType, GpSecurityLevel,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    af_cmd, app_cnf_cmd, bdb_mode, sys_cmd, zdo_cmd, AfDataRequest, AfIncomingMsg,
    AppCnfBdbStartCommissioningReq, InMemoryNvStore, MtFrame, MtFrameDecoder, MtSubsys, NvStore,
    SysSetTxPowerReq, ZdoMgmtPermitJoinReq, ZdoPermitJoinInd, ZnpStatus, NV_PRECFGKEY,
};

const COORD_IEEE: u64 = 0x0012_4B00_24AA_BBCC;
const TEST_NWK_KEY: [u8; 16] = [
    0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE, 0x0F,
];

fn decode_znp(frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in frames {
        out.extend(dec.feed(raw));
    }
    out
}

fn form_network<N: NvStore>(ncp: &mut ZigbeeNcp<N>, now_us: u64) -> Vec<Vec<u8>> {
    let start = AppCnfBdbStartCommissioningReq {
        mode: bdb_mode::NETWORK_FORMATION,
    }
    .to_frame();
    ncp.feed_znp_bytes(&start.encode(), now_us);
    let _ = ncp.drain_znp_tx();
    ncp.drain_spinel_tx()
}

fn spinel_has_tx_power(frames: &[Vec<u8>]) -> Option<i8> {
    for raw in frames {
        if let Ok(sp) = decode_spinel_frame(raw) {
            if sp.cmd == SpinelCmd::PropValueSet && sp.prop == Some(SpinelProp::PhyTxPower) {
                return sp.payload.first().map(|&b| b as i8);
            }
        }
    }
    None
}

fn make_spinel_reset_ind() -> Vec<u8> {
    // SPINEL_STATUS_RESET_POWER_ON = 112 (0x70)
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::LastStatus),
        payload: &[112],
    };
    let mut out = [0u8; 32];
    let n = encode_spinel_frame(&sp, &mut out).unwrap();
    out[..n].to_vec()
}

fn wrap_gp_mac_spinel(gp_nwk: &[u8], seq_num: u8) -> Vec<u8> {
    let mac = FrameBuilder {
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
        seq_num: Some(seq_num),
        dst_pan_id: Some(0xFFFF),
        dst_addr: Addr::Short(0xFFFF),
        src_pan_id: None,
        src_addr: Addr::None,
        aux_security: None,
        header_ies: &[],
        payload: gp_nwk,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(&mac, &mut psdu).unwrap();
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: &psdu[..psdu_len],
    };
    let mut out = [0u8; MAX_PSDU_LEN + 16];
    let n = encode_spinel_frame(&sp, &mut out).unwrap();
    out[..n].to_vec()
}

#[test]
fn round3_tx_power_none_by_default_and_applied_only_when_set() {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, None);

    // Forming network without SYS_SET_TX_POWER must NOT emit PhyTxPower.
    let form_frames = form_network(&mut ncp, 1_000_000);
    assert_eq!(spinel_has_tx_power(&form_frames), None);

    // Radio reset recovery without prior SYS_SET_TX_POWER must NOT emit PhyTxPower.
    let reset = make_spinel_reset_ind();
    let _ = ncp.feed_spinel_frame(&reset, 2_000_000);
    let recovery_frames = ncp.drain_spinel_tx();
    assert_eq!(spinel_has_tx_power(&recovery_frames), None);

    // Explicit SYS_SET_TX_POWER(+8 dBm) emits PhyTxPower immediately.
    let set_pwr = SysSetTxPowerReq { tx_power: 8 }.to_frame();
    ncp.feed_znp_bytes(&set_pwr.encode(), 3_000_000);
    let znp_out = decode_znp(&ncp.drain_znp_tx());
    assert!(znp_out
        .iter()
        .any(|f| f.subsys == MtSubsys::Sys && f.cmd1 == sys_cmd::SET_TX_POWER));
    let pwr_frames = ncp.drain_spinel_tx();
    assert_eq!(spinel_has_tx_power(&pwr_frames), Some(8));

    // Subsequent radio reset recovery MUST re-apply PhyTxPower(+8 dBm).
    let _ = ncp.feed_spinel_frame(&reset, 4_000_000);
    let recovery_frames_2 = ncp.drain_spinel_tx();
    assert_eq!(spinel_has_tx_power(&recovery_frames_2), Some(8));
}

#[test]
fn round3_permit_join_0xff_clamped_to_254_end_to_end() {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, None);
    let _ = form_network(&mut ncp, 1_000_000);

    let req = ZdoMgmtPermitJoinReq {
        addr_mode: 0x0F,
        dst_addr: 0xFFFC,
        duration: 0xFF,
        tc_significance: 0x01,
    }
    .to_frame();
    ncp.feed_znp_bytes(&req.encode(), 2_000_000);
    let znp_out = decode_znp(&ncp.drain_znp_tx());
    let ind = znp_out
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::PERMIT_JOIN_IND)
        .expect("ZDO_PERMIT_JOIN_IND");
    let decoded = ZdoPermitJoinInd::decode(&ind.payload).unwrap();
    assert_eq!(decoded.duration, 254);
}

#[test]
fn round3_gp_commissioning_commands_e2_e3_and_maintenance_emit_0x04() {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, None);
    let _ = form_network(&mut ncp, 1_000_000);

    // Enable GP Proxy Commissioning Mode (14-0563-19 §A.3.3.5.3, cmd 0x02, Action=Enter).
    ncp.feed_znp_bytes(
        &AfDataRequest {
            dst_addr: 0xFFFD,
            dst_endpoint: 242,
            src_endpoint: 242,
            cluster_id: 0x0021,
            trans_id: 1,
            options: 0,
            radius: 30,
            data: vec![0x19, 0x01, 0x02, 0x01],
        }
        .to_frame()
        .encode(),
        1_500_000,
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    let cases = [
        (GpFrameType::Data, 0xE2u8, 10u8), // Channel Request / Success
        (GpFrameType::Data, 0xE3u8, 11u8), // Channel Request
        (GpFrameType::Maintenance, 0x20u8, 12u8), // Maintenance GPDF
    ];

    for (idx, (frame_type, cmd_id, seq)) in cases.into_iter().enumerate() {
        let gp = GpFrame {
            nwk_fcf: 0x0C | (frame_type as u8),
            frame_type,
            auto_commissioning: false,
            ext_nwk_fcf_present: false,
            app_id: GpAppId::SrcId,
            security_level: GpSecurityLevel::NoSecurity,
            security_key: false,
            rx_after_tx: false,
            direction: GpDirection::FromZgpd,
            src_id: Some(0x1122_3300 + idx as u32),
            src_ieee: None,
            endpoint: None,
            sec_frame_counter: None,
            command_id: cmd_id,
            command_payload: &[],
            mic: None,
            payload_offset: 0,
        };
        let mut gp_buf = [0u8; 64];
        let gp_len = encode_gp_frame_into(&gp, &mut gp_buf).unwrap();
        let sp = wrap_gp_mac_spinel(&gp_buf[..gp_len], seq);
        let _ = ncp.feed_spinel_frame(&sp, 2_000_000 + (idx as u64) * 100_000);

        let znp_out = decode_znp(&ncp.drain_znp_tx());
        let af_ind = znp_out
            .iter()
            .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
            .expect("AF_INCOMING_MSG for GP frame");
        let msg = AfIncomingMsg::decode(&af_ind.payload).unwrap();
        assert_eq!(msg.dst_endpoint, 242);
        assert_eq!(
            msg.data[2], 0x04,
            "expected GP Commissioning Notification (0x04) for frame_type={frame_type:?} cmd=0x{cmd_id:02X}"
        );
    }
}

#[test]
fn round3_install_code_format_02_pre_and_post_form() {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, None);

    // Register pre-derived 16-byte key BEFORE network formation (queued in pending_install_codes).
    let mut pre_payload = vec![0x02];
    pre_payload.extend_from_slice(&0x1111_2222_3333_4444u64.to_le_bytes());
    pre_payload.extend_from_slice(&[0xA5; 16]);
    let pre_req = MtFrame::sreq(
        MtSubsys::AppCnf,
        app_cnf_cmd::BDB_ADD_INSTALLCODE,
        pre_payload,
    );
    ncp.feed_znp_bytes(&pre_req.encode(), 1_000_000);
    let znp_out = decode_znp(&ncp.drain_znp_tx());
    assert_eq!(znp_out[0].payload, vec![ZnpStatus::Success.as_u8()]);

    // Form network — pending format-0x02 key is applied to ZigbeeHost.
    let _ = form_network(&mut ncp, 2_000_000);

    // Register pre-derived 16-byte key AFTER network formation (applied directly to ZigbeeHost).
    let mut post_payload = vec![0x02];
    post_payload.extend_from_slice(&0x5555_6666_7777_8888u64.to_le_bytes());
    post_payload.extend_from_slice(&[0x5A; 16]);
    let post_req = MtFrame::sreq(
        MtSubsys::AppCnf,
        app_cnf_cmd::BDB_ADD_INSTALLCODE,
        post_payload,
    );
    ncp.feed_znp_bytes(&post_req.encode(), 3_000_000);
    let znp_out = decode_znp(&ncp.drain_znp_tx());
    assert_eq!(znp_out[0].payload, vec![ZnpStatus::Success.as_u8()]);
}
