//! Targeted regression tests for Round 10 consolidated audit fixes in `zigbee-znp` and `zigbee-ncp`
//! (`J9-1`, `J9-3`, `S11-2`, `S12-1`, `S12-4`).

#![forbid(unsafe_code)]

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::nwk::NWK_CMD_ROUTE_RECORD;
use zigbee_host::{
    encode_gp_frame_into, encrypt_gp_frame_into, encrypt_nwk_frame, DeviceSnapshotEntry, GpAppId,
    GpDirection, GpFrame, GpFrameType, GpSecurityLevel, NwkAuxSecHeader, NwkFrameControl,
    NwkHeader, CLUSTER_GREEN_POWER, ENDPOINT_GREEN_POWER,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    af_cmd, bdb_mode, rpc_err, zdo_cmd, AfIncomingMsg, AppCnfBdbSetChannelReq,
    AppCnfBdbStartCommissioningReq, InMemoryNvStore, MtCmdType, MtFrame, MtFrameDecoder, MtSubsys,
    NvStore, SysOsalNvWriteReq, ZnpServer, NV_CHANLIST, NV_PANID, NV_PRECFGKEY,
};

const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 20;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
];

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
    ncp.tick(base_us + 4_000);
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();
    assert!(ncp.host().is_some());
}

fn wrap_psdu_spinel(psdu: &[u8]) -> Vec<u8> {
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: psdu,
    };
    let mut out = vec![0u8; psdu.len() + 16];
    let n = encode_spinel_frame(&sp, &mut out).unwrap();
    out.truncate(n);
    out
}

fn wrap_gp_mac_spinel(gp_nwk: &[u8], mac_seq: u8, src_ieee: u64) -> Vec<u8> {
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(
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
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(mac_seq),
            dst_pan_id: Some(0xFFFF),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: Some(0xFFFF),
            src_addr: Addr::Extended(src_ieee),
            aux_security: None,
            header_ies: &[],
            payload: gp_nwk,
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_spinel(&psdu[..len])
}

fn drain_gp_af_incoming(ncp: &mut ZigbeeNcp<InMemoryNvStore>) -> Vec<AfIncomingMsg> {
    decode_znp(&ncp.drain_znp_tx())
        .into_iter()
        .filter(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::INCOMING_MSG
        })
        .map(|f| AfIncomingMsg::decode(&f.payload).unwrap())
        .filter(|m| m.dst_endpoint == ENDPOINT_GREEN_POWER && m.cluster_id == CLUSTER_GREEN_POWER)
        .collect()
}

// ===========================================================================
// J9-1 & J9-3: set_network_formed updates NV_CHANLIST; rpc_err constants
// ===========================================================================

#[test]
fn j9_1_j9_3_set_network_formed_updates_chanlist_and_rpc_err_codes() {
    assert_eq!(rpc_err::INVALID_PARAMETER, 0x03);
    assert_eq!(rpc_err::INVALID_LENGTH, 0x04);

    let mut srv = ZnpServer::new(InMemoryNvStore::new(), COORD_IEEE.to_le_bytes());
    let _ = srv.set_network_formed(TEST_PAN_ID, COORD_IEEE.to_le_bytes(), TEST_CHANNEL);

    let expected_mask = (1u32 << TEST_CHANNEL).to_le_bytes();
    let stored = srv
        .nv()
        .get_osal(NV_CHANLIST)
        .expect("NV_CHANLIST should be persisted by set_network_formed");
    assert_eq!(stored.as_slice(), &expected_mask);
}

// ===========================================================================
// S11-2: Unsecured IEEE GPDF on specific EP dropped when wildcard EP replay exists
// ===========================================================================

#[test]
fn s11_2_gp_unsecured_specific_ep_blocked_by_wildcard_ep_replay() {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some([0x5A; 32]));
    form_network(&mut ncp, 1_000_000);

    let gpd_ieee = 0x0015_8D00_DEAD_BEEFu64;

    // 1. Send a valid NWK-key-secured (`security_key = false`) IEEE GPDF on wildcard endpoint 0xFF.
    let mut sec_buf = [0u8; 64];
    let sec_len = encrypt_gp_frame_into(
        &GpFrame {
            nwk_fcf: 0x8C,
            frame_type: GpFrameType::Data,
            auto_commissioning: false,
            ext_nwk_fcf_present: true,
            app_id: GpAppId::Ieee,
            security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
            security_key: false, // shared Zigbee NWK key
            rx_after_tx: false,
            direction: GpDirection::FromZgpd,
            src_id: None,
            src_ieee: Some(gpd_ieee),
            endpoint: Some(0xFF),
            sec_frame_counter: Some(42),
            command_id: 0x20,
            command_payload: &[],
            mic: None,
            payload_offset: 0,
        },
        &TEST_NWK_KEY,
        &mut sec_buf,
    )
    .unwrap();
    let sec_sp = wrap_gp_mac_spinel(&sec_buf[..sec_len], 1, gpd_ieee);
    ncp.feed_spinel_frame(&sec_sp, 2_000_000).unwrap();
    let notifs1 = drain_gp_af_incoming(&mut ncp);
    assert_eq!(
        notifs1.len(),
        1,
        "secured wildcard-EP GPDF should be forwarded"
    );

    // 2. Now attempt a downgrade attack: unsecured (`NoSecurity`) GPDF from the same IEEE
    //    on specific endpoint `0x01`. MUST be silently dropped because `0xFF` replay exists!
    let mut unsec_buf = [0u8; 64];
    let unsec_len = encode_gp_frame_into(
        &GpFrame {
            nwk_fcf: 0x8C,
            frame_type: GpFrameType::Data,
            auto_commissioning: false,
            ext_nwk_fcf_present: true,
            app_id: GpAppId::Ieee,
            security_level: GpSecurityLevel::NoSecurity,
            security_key: false,
            rx_after_tx: false,
            direction: GpDirection::FromZgpd,
            src_id: None,
            src_ieee: Some(gpd_ieee),
            endpoint: Some(0x01),
            sec_frame_counter: None,
            command_id: 0x20,
            command_payload: &[],
            mic: None,
            payload_offset: 0,
        },
        &mut unsec_buf,
    )
    .unwrap();
    let unsec_sp = wrap_gp_mac_spinel(&unsec_buf[..unsec_len], 2, gpd_ieee);
    ncp.feed_spinel_frame(&unsec_sp, 2_100_000).unwrap();
    let notifs2 = drain_gp_af_incoming(&mut ncp);
    assert!(
        notifs2.is_empty(),
        "unsecured GPDF on ep=0x01 must be dropped when wildcard ep=0xFF replay entry exists"
    );
}

// ===========================================================================
// S12-1 (NCP) & S12-4: Sorted ZDO_IEEE_ADDR_RSP and zero-alloc ZDO_SRC_RTG_IND
// ===========================================================================

#[test]
fn s12_1_s12_4_zdo_ieee_addr_sorted_and_src_rtg_ind_zero_alloc() {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some([0x5A; 32]));
    form_network(&mut ncp, 1_000_000);

    // Populate neighbors in unsorted order and verify ZDO_IEEE_ADDR_RSP returns them sorted.
    {
        let host = ncp.host_mut().unwrap();
        let mut snap = host.export_snapshot();
        for &(s, ieee) in &[
            (0x4004u16, 0x0015_8D00_4004_0001u64),
            (0x1001u16, 0x0015_8D00_1001_0001u64),
            (0x2002u16, 0x0015_8D00_2002_0001u64),
        ] {
            snap.devices.push(DeviceSnapshotEntry {
                short_addr: s,
                ieee_addr: ieee,
                incoming_nwk_fc: 0,
                has_nwk_fc: false,
                incoming_aps_fc: 0,
                has_aps_fc: false,
                link_key: None,
                is_end_device: true,
                rx_on_when_idle: true,
                end_device_timeout_idx: None,
            });
        }
        host.restore_snapshot(&snap);
    }

    // ZDO_IEEE_ADDR_REQ (0x2501): [short_addr(2), req_type(1), start_index(1)]
    let zdo_req = MtFrame::sreq(
        MtSubsys::Zdo,
        zdo_cmd::IEEE_ADDR_REQ,
        vec![0x00, 0x00, 0x01, 0x00],
    );
    let rsp_frames = send_znp(&mut ncp, &zdo_req, 2_000_000);
    let ieee_rsp = rsp_frames
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::IEEE_ADDR_RSP
        })
        .expect("expected ZDO_IEEE_ADDR_RSP AREQ");
    // Payload: [status(1), ieee(8), nwk(2), start_idx(1), num_assoc(1), shorts...]
    assert_eq!(ieee_rsp.payload[0], 0x00);
    assert_eq!(ieee_rsp.payload[12], 3);
    let assoc: Vec<u16> = ieee_rsp.payload[13..19]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    assert_eq!(assoc, vec![0x1001, 0x2002, 0x4004]);

    // S12-4: Inject a NWK Route Record from 0x4004 via relays [0x2002, 0x1001] and verify ZDO_SRC_RTG_IND.
    let mut rr_payload = vec![NWK_CMD_ROUTE_RECORD, 2];
    rr_payload.extend_from_slice(&0x2002u16.to_le_bytes());
    rr_payload.extend_from_slice(&0x1001u16.to_le_bytes());
    let mut fcf = NwkFrameControl::command_secured();
    fcf.src_ieee = true;
    let nwk_hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: 0x0000,
        src_addr: 0x4004,
        radius: 10,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: Some(0x0015_8D00_4004_0001),
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(10, 0x0015_8D00_1001_0001, 0);
    let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, &rr_payload, &TEST_NWK_KEY).unwrap();
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(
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
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(0x0000),
            src_pan_id: None,
            src_addr: Addr::Short(0x1001),
            aux_security: None,
            header_ies: &[],
            payload: &enc_nwk,
        },
        &mut psdu,
    )
    .unwrap();

    ncp.feed_spinel_frame(&wrap_psdu_spinel(&psdu[..len]), 2_500_000)
        .unwrap();
    let ind_frames = decode_znp(&ncp.drain_znp_tx());
    let src_rtg = ind_frames
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::SRC_RTG_IND
        })
        .expect("expected ZDO_SRC_RTG_IND AREQ");
    // Payload: [dst_addr(2), relay_count(1), relays...]
    assert_eq!(
        u16::from_le_bytes([src_rtg.payload[0], src_rtg.payload[1]]),
        0x4004
    );
    assert_eq!(src_rtg.payload[2], 2);
    let relays: Vec<u16> = src_rtg.payload[3..7]
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    assert_eq!(relays, vec![0x2002, 0x1001]);
}
