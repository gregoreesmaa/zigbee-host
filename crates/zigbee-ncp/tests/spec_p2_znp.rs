//! P2 Z-Stack MT (`SWRA198`) Spec Compliance TDD Tests:
//! 1. `ZDO_EXT_ROUTE_DISC (0x2545)` (§3.12.1.37 p. 167) & `ZDO_EXT_ROUTE_CHECK (0x2546)` (§3.12.1.38 p. 168)
//! 2. `APP_CNF_BDB_SET_TC_REQUIRE_KEY_EXCHANGE (0x2F09)` (§3.13.1.8 p. 210) propagation to `ZigbeeHost`
//! 3. `ZDO_MSG_CB_INCOMING (0x45FF)` (§3.12.2.31 p. 201) for coordinator-handled ZDO requests
//! 4. Real `node_relation` in `UTIL_ASSOC_FIND_DEVICE (0x2749)` & `UTIL_ASSOC_GET_WITH_ADDRESS (0x274A)` (pp. 128–129)

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps::{ApsDeliveryMode, ApsHeader};
use zigbee_host::aps_zcl::{DeviceAnnce, ZDO_DEVICE_ANNCE, ZDO_NODE_DESC_REQ};
use zigbee_host::nwk_layer::{NwkFrameControl, NwkFrameType, NwkHeader, NWK_CMD_ROUTE_REQUEST};
use zigbee_host::security::{decrypt_nwk_frame, encrypt_nwk_frame, NwkAuxSecHeader};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    app_cnf_cmd, bdb_mode, util_cmd, zdo_cmd, AppCnfBdbSetChannelReq,
    AppCnfBdbSetTcRequireKeyExchangeReq, AppCnfBdbStartCommissioningReq, InMemoryNvStore,
    MtCmdType, MtFrame, MtFrameDecoder, MtSubsys, UtilAssocFindDeviceReq, UtilAssocFindDeviceRsp,
    ZdoMsgCbIncoming, ZnpStatus,
};

const COORD_IEEE: u64 = 0x0012_4B00_0001_0001;

fn send_znp(ncp: &mut ZigbeeNcp<InMemoryNvStore>, frame: &MtFrame, now_us: u64) -> Vec<MtFrame> {
    ncp.feed_znp_bytes(&frame.encode(), now_us);
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in ncp.drain_znp_tx() {
        out.extend(dec.feed(&raw));
    }
    out
}

fn form_ncp() -> (ZigbeeNcp<InMemoryNvStore>, u16, [u8; 16]) {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, None);
    let _ = send_znp(
        &mut ncp,
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1 << 15,
        }
        .to_frame(),
        1_000,
    );
    let _ = send_znp(
        &mut ncp,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame(),
        2_000,
    );
    // Drain startup spinel frames
    let _ = ncp.drain_spinel_tx();
    let pan_id = ncp.host().unwrap().config().pan_id;
    let key = ncp.host().unwrap().config().network_key;
    (ncp, pan_id, key)
}

fn build_rf_nwk_spinel(
    pan_id: u16,
    nwk_key: &[u8; 16],
    src_short: u16,
    src_ieee: u64,
    nwk_dst: u16,
    mac_dst: u16,
    nwk_seq: u8,
    nwk_fc: u32,
    aps_payload: &[u8],
) -> Vec<u8> {
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: nwk_dst,
        src_addr: src_short,
        radius: 30,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: Some(src_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, 0);
    let nwk_bytes = encrypt_nwk_frame(&nwk_hdr, &aux, aps_payload, nwk_key).unwrap();
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: mac_dst != 0xFFFF,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(nwk_seq),
            dst_pan_id: Some(pan_id),
            dst_addr: Addr::Short(mac_dst),
            src_pan_id: None,
            src_addr: Addr::Short(src_short),
            aux_security: None,
            header_ies: &[],
            payload: &nwk_bytes,
        },
        &mut psdu,
    )
    .unwrap();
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

/// `SWRA198` §3.12.1.37–38 (pp. 167–168):
/// `ZDO_EXT_ROUTE_DISC (0x2545)` triggers MTORR route discovery and `ZDO_EXT_ROUTE_CHECK (0x2546)`
/// checks active neighbor / source-route state in `ZigbeeHost`.
#[test]
fn spec_p2_zdo_ext_route_disc_and_route_check() {
    let (mut ncp, pan_id, nwk_key) = form_ncp();

    // 1. ZDO_EXT_ROUTE_CHECK for unknown device 0x5555 -> Failure (0x01)
    let rsps = send_znp(
        &mut ncp,
        &MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::EXT_ROUTE_CHECK,
            vec![0x55, 0x55, 0x00, 0x00],
        ),
        10_000,
    );
    assert_eq!(rsps.len(), 1);
    assert_eq!(rsps[0].cmd1, zdo_cmd::EXT_ROUTE_CHECK);
    assert_eq!(rsps[0].payload, vec![ZnpStatus::Failure.as_u8()]);

    // Seed 1-hop router neighbor 0x5555 via Device_annce (with Permit-Join open per Z9-3)
    let _ = send_znp(
        &mut ncp,
        &MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::MGMT_PERMIT_JOIN_REQ,
            vec![0x02, 0x00, 0x00, 60, 0x00],
        ),
        15_000,
    );
    let r_ieee = 0x0015_8D00_0000_5555u64;
    let annce = DeviceAnnce {
        tsn: 1,
        nwk_addr: 0x5555,
        ieee_addr: r_ieee,
        capability: 0x8E, // FFD router, rx_on_when_idle
    };
    let mut aps = ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
    aps.extend_from_slice(&annce.encode());
    let rx = build_rf_nwk_spinel(pan_id, &nwk_key, 0x5555, r_ieee, 0xFFFD, 0xFFFF, 1, 1, &aps);
    ncp.feed_spinel_frame(&rx, 20_000).unwrap();
    ncp.tick(20_000);
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();

    // Now ZDO_EXT_ROUTE_CHECK for 0x5555 -> Success (0x00)
    let rsps = send_znp(
        &mut ncp,
        &MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::EXT_ROUTE_CHECK,
            vec![0x55, 0x55, 0x00, 0x00],
        ),
        30_000,
    );
    assert_eq!(rsps[0].payload, vec![ZnpStatus::Success.as_u8()]);

    // 2. ZDO_EXT_ROUTE_DISC (0x2545) -> Success SRSP + emits MTORR NWK Route Request RF frame!
    let rsps = send_znp(
        &mut ncp,
        &MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::EXT_ROUTE_DISC,
            vec![0xFC, 0xFF, 0x00, 0x1E],
        ),
        1_000_000,
    );
    assert_eq!(rsps[0].cmd1, zdo_cmd::EXT_ROUTE_DISC);
    assert_eq!(rsps[0].payload, vec![ZnpStatus::Success.as_u8()]);
    ncp.tick(1_000_000);

    let mut saw_mtorr = false;
    for sp_raw in ncp.drain_spinel_tx() {
        if let Ok(sp) = decode_spinel_frame(&sp_raw) {
            if sp.cmd == SpinelCmd::PropValueSet && sp.prop == Some(SpinelProp::StreamRaw) {
                if let Ok(mac) = parse_frame(sp.payload) {
                    if let Ok(dec) = decrypt_nwk_frame(mac.payload, &nwk_key, Some(COORD_IEEE)) {
                        if dec.header.frame_ctrl.frame_type == NwkFrameType::Command
                            && dec.payload.first() == Some(&NWK_CMD_ROUTE_REQUEST)
                        {
                            saw_mtorr = true;
                        }
                    }
                }
            }
        }
    }
    assert!(
        saw_mtorr,
        "ZDO_EXT_ROUTE_DISC MUST trigger MTORR Route Request"
    );
}

/// `SWRA198` §3.13.1.8 (p. 210):
/// `APP_CNF_BDB_SET_TC_REQUIRE_KEY_EXCHANGE (0x2F09)` propagates via `ZnpActionRef` to `ZigbeeHost`.
#[test]
fn spec_p2_bdb_set_tc_require_key_exchange_propagates_to_host() {
    let (mut ncp, _, _) = form_ncp();
    assert!(ncp.host().unwrap().tc_require_key_exchange());

    let rsps = send_znp(
        &mut ncp,
        &AppCnfBdbSetTcRequireKeyExchangeReq {
            require_key_exchange: false,
        }
        .to_frame(),
        10_000,
    );
    assert_eq!(rsps[0].cmd1, app_cnf_cmd::BDB_SET_TC_REQUIRE_KEY_EXCHANGE);
    assert_eq!(rsps[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert!(!ncp.host().unwrap().tc_require_key_exchange());

    let rsps = send_znp(
        &mut ncp,
        &AppCnfBdbSetTcRequireKeyExchangeReq {
            require_key_exchange: true,
        }
        .to_frame(),
        20_000,
    );
    assert_eq!(rsps[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert!(ncp.host().unwrap().tc_require_key_exchange());
}

/// `SWRA198` §3.12.2.31 (p. 201):
/// Coordinator-handled ZDO requests (`Node_Desc_req`, etc.) emit `ZDO_MSG_CB_INCOMING (0x45FF)`
/// when the cluster ID is registered via `ZDO_MSG_CB_REGISTER`.
#[test]
fn spec_p2_zdo_msg_cb_incoming_for_coordinator_handled_requests() {
    let (mut ncp, pan_id, nwk_key) = form_ncp();
    let dev_short = 0x3001u16;
    let dev_ieee = 0x0015_8D00_0000_3001u64;

    // 1. Before registering ZDO_NODE_DESC_REQ (0x0002), no ZDO_MSG_CB_INCOMING is emitted.
    let mut nd_aps = ApsHeader::zdo(ApsDeliveryMode::Unicast, ZDO_NODE_DESC_REQ, 1, true).encode();
    nd_aps.extend_from_slice(&[0x11, 0x00, 0x00]); // tsn=0x11, nwk_addr=0x0000
    let rx1 = build_rf_nwk_spinel(
        pan_id, &nwk_key, dev_short, dev_ieee, 0x0000, 0x0000, 1, 1, &nd_aps,
    );
    ncp.feed_spinel_frame(&rx1, 10_000).unwrap();
    let mut dec = MtFrameDecoder::new();
    let mut frames = Vec::new();
    for raw in ncp.drain_znp_tx() {
        frames.extend(dec.feed(&raw));
    }
    assert!(
        !frames
            .iter()
            .any(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::MSG_CB_INCOMING),
        "unregistered ZDO cluster must NOT emit ZDO_MSG_CB_INCOMING"
    );

    // 2. Register ZDO_NODE_DESC_REQ (0x0002) via ZDO_MSG_CB_REGISTER (0x253E)
    let reg_rsps = send_znp(
        &mut ncp,
        &MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::MSG_CB_REGISTER,
            ZDO_NODE_DESC_REQ.to_le_bytes().to_vec(),
        ),
        20_000,
    );
    assert_eq!(reg_rsps[0].payload, vec![ZnpStatus::Success.as_u8()]);

    // Send another Node_Desc_req (different APS counter=2, tsn=0x22)
    let mut nd_aps2 = ApsHeader::zdo(ApsDeliveryMode::Unicast, ZDO_NODE_DESC_REQ, 2, true).encode();
    nd_aps2.extend_from_slice(&[0x22, 0x00, 0x00]);
    let rx2 = build_rf_nwk_spinel(
        pan_id, &nwk_key, dev_short, dev_ieee, 0x0000, 0x0000, 2, 2, &nd_aps2,
    );
    ncp.feed_spinel_frame(&rx2, 30_000).unwrap();

    let mut cb_frames = Vec::new();
    for raw in ncp.drain_znp_tx() {
        for f in dec.feed(&raw) {
            if f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::MSG_CB_INCOMING
            {
                cb_frames.push(f);
            }
        }
    }
    assert_eq!(
        cb_frames.len(),
        1,
        "registered ZDO_NODE_DESC_REQ MUST emit ZDO_MSG_CB_INCOMING"
    );
    let parsed = ZdoMsgCbIncoming::decode(&cb_frames[0].payload).unwrap();
    assert_eq!(parsed.src_addr, dev_short);
    assert_eq!(parsed.cluster_id, ZDO_NODE_DESC_REQ);
    assert_eq!(parsed.seq_num, 0x22);
    assert_eq!(parsed.data, vec![0x00, 0x00]);
}

/// `SWRA198` pp. 128–129:
/// `UTIL_ASSOC_FIND_DEVICE (0x2749)` and `UTIL_ASSOC_GET_WITH_ADDRESS (0x274A)` report real
/// `node_relation` (`0x01`=child_rfd, `0x02`=child_rfd_rx_idle, `0x05`=neighbor router).
#[test]
fn spec_p2_util_assoc_reports_real_node_relation() {
    let (mut ncp, pan_id, nwk_key) = form_ncp();
    let _ = send_znp(
        &mut ncp,
        &zigbee_znp::ZdoMgmtPermitJoinReq {
            addr_mode: 0x0F,
            dst_addr: 0xFFFC,
            duration: 60,
            tc_significance: 0x01,
        }
        .to_frame(),
        5_000,
    );
    let _ = ncp.drain_spinel_tx();

    // 1. Router neighbor (FFD, cap 0x8E) announces -> node_relation = 0x05 (neighbor)
    let router_short = 0x6001u16;
    let router_ieee = 0x0015_8D00_0000_6001u64;
    let r_annce = DeviceAnnce {
        tsn: 1,
        nwk_addr: router_short,
        ieee_addr: router_ieee,
        capability: 0x8E,
    };
    let mut r_aps = ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
    r_aps.extend_from_slice(&r_annce.encode());
    let rx_r = build_rf_nwk_spinel(
        pan_id,
        &nwk_key,
        router_short,
        router_ieee,
        0xFFFD,
        0xFFFF,
        1,
        1,
        &r_aps,
    );
    ncp.feed_spinel_frame(&rx_r, 10_000).unwrap();

    // 2. Sleepy End Device (RFD, rx_on_when_idle=false, cap 0x80) announces -> node_relation = 0x01
    let sed_short = 0x6002u16;
    let sed_ieee = 0x0015_8D00_0000_6002u64;
    let s_annce = DeviceAnnce {
        tsn: 2,
        nwk_addr: sed_short,
        ieee_addr: sed_ieee,
        capability: 0x80,
    };
    let mut s_aps = ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 2, false).encode();
    s_aps.extend_from_slice(&s_annce.encode());
    let rx_s = build_rf_nwk_spinel(
        pan_id, &nwk_key, sed_short, sed_ieee, 0xFFFD, 0xFFFF, 2, 1, &s_aps,
    );
    ncp.feed_spinel_frame(&rx_s, 20_000).unwrap();

    // 3. Rx-on-idle RFD (cap 0x88) announces -> node_relation = 0x02
    let rfd_short = 0x6003u16;
    let rfd_ieee = 0x0015_8D00_0000_6003u64;
    let f_annce = DeviceAnnce {
        tsn: 3,
        nwk_addr: rfd_short,
        ieee_addr: rfd_ieee,
        capability: 0x88,
    };
    let mut f_aps = ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 3, false).encode();
    f_aps.extend_from_slice(&f_annce.encode());
    let rx_f = build_rf_nwk_spinel(
        pan_id, &nwk_key, rfd_short, rfd_ieee, 0xFFFD, 0xFFFF, 3, 1, &f_aps,
    );
    ncp.feed_spinel_frame(&rx_f, 30_000).unwrap();

    // Drain indications
    let _ = ncp.drain_znp_tx();

    // Query UTIL_ASSOC_FIND_DEVICE for indices 0, 1, 2
    for (idx, (exp_short, exp_rel)) in [
        (router_short, 0x05u8),
        (sed_short, 0x01u8),
        (rfd_short, 0x02u8),
    ]
    .into_iter()
    .enumerate()
    {
        let rsps = send_znp(
            &mut ncp,
            &UtilAssocFindDeviceReq { number: idx as u8 }.to_frame(),
            40_000 + idx as u64,
        );
        let parsed = UtilAssocFindDeviceRsp::decode(&rsps[0].payload).unwrap();
        assert_eq!(parsed.short_addr, exp_short);
        assert_eq!(
            parsed.node_relation, exp_rel,
            "UTIL_ASSOC_FIND_DEVICE relation mismatch for {exp_short:#06x}"
        );
    }

    // Query UTIL_ASSOC_GET_WITH_ADDRESS for router_ieee
    let mut req_payload = Vec::with_capacity(10);
    req_payload.extend_from_slice(&router_ieee.to_le_bytes());
    req_payload.extend_from_slice(&router_short.to_le_bytes());
    let rsps = send_znp(
        &mut ncp,
        &MtFrame::sreq(
            MtSubsys::Util,
            util_cmd::ASSOC_GET_WITH_ADDRESS,
            req_payload,
        ),
        50_000,
    );
    let parsed = UtilAssocFindDeviceRsp::decode(&rsps[0].payload).unwrap();
    assert_eq!(parsed.short_addr, router_short);
    assert_eq!(parsed.node_relation, 0x05);
}
