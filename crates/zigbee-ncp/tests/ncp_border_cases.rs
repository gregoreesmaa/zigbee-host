//! Border-case & numerical-boundary torture test suite across
//! `zigbee-ncp`, `zigbee-znp`, and `zigbee-host`.

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::persist::{
    decode_snapshot, encode_snapshot, encode_snapshot_into, snapshot_encoded_len,
    CoordinatorSnapshot, MemNvStore, NvError, NvStore as HostNvStore,
};
use zigbee_host::{
    encrypt_nwk_frame, ApsHeader, NwkAuxSecHeader, NwkFrameControl, NwkHeader, CLUSTER_ON_OFF,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    af_cmd, sys_cmd, zdo_cmd, AfDataConfirm, AfDataRequest, AfDataRequestExt, AfIncomingMsg,
    AfRegisterReq, AppCnfBdbSetChannelReq, AppCnfBdbStartCommissioningReq, FrameError,
    InMemoryNvStore, MtCmdType, MtFrame, MtFrameDecoder, MtSubsys, NvStore as ZnpNvStore,
    SysNvReadRsp, SysOsalNvDeleteReq, SysOsalNvLengthReq, SysOsalNvReadReq, SysOsalNvWriteReq,
    ZdoMgmtPermitJoinReq, ZdoPermitJoinInd, ZnpStatus, MAX_PAYLOAD_LEN, NV_PANID, NV_PRECFGKEY,
    NV_SYS_ID_OSAL,
};

const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const DEVICE_IEEE: u64 = 0x0015_8D00_0234_5678;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
];
const TEST_TC_KEY: [u8; 16] = *b"ZigBeeAlliance09";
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

fn build_encrypted_zcl_spinel(
    pan_id: u16,
    src_short: u16,
    src_ieee: u64,
    frame_counter: u32,
    aps_counter: u8,
    zcl_payload: &[u8],
) -> Vec<u8> {
    let mut aps_bytes = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, aps_counter, false).encode();
    aps_bytes.extend_from_slice(zcl_payload);

    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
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
    let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, &aps_bytes, &TEST_NWK_KEY).unwrap();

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
        seq_num: Some(7),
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

/// Form a Zigbee network at `now_us` on the requested `channel` and optional `pan_id`.
fn form_network_at(
    ncp: &mut ZigbeeNcp<InMemoryNvStore>,
    channel: u8,
    pan_id: Option<u16>,
    now_us: u64,
) -> (Vec<MtFrame>, Vec<Vec<u8>>) {
    let mut all_znp = Vec::new();

    if let Some(pid) = pan_id {
        ncp.feed_znp_bytes(
            &SysOsalNvWriteReq {
                id: NV_PANID,
                offset: 0,
                value: pid.to_le_bytes().to_vec(),
            }
            .to_frame()
            .encode(),
            now_us,
        );
        all_znp.extend(decode_znp_frames(&ncp.drain_znp_tx()));
    }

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
    all_znp.extend(decode_znp_frames(&ncp.drain_znp_tx()));

    ncp.feed_znp_bytes(
        &AfRegisterReq {
            endpoint: 1,
            app_prof_id: 0x0104,
            app_device_id: 0x0005,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![0x0000, CLUSTER_ON_OFF],
            out_clusters: vec![CLUSTER_ON_OFF],
        }
        .to_frame()
        .encode(),
        now_us,
    );
    all_znp.extend(decode_znp_frames(&ncp.drain_znp_tx()));

    ncp.feed_znp_bytes(
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << channel,
        }
        .to_frame()
        .encode(),
        now_us,
    );
    all_znp.extend(decode_znp_frames(&ncp.drain_znp_tx()));

    ncp.feed_znp_bytes(
        &AppCnfBdbStartCommissioningReq {
            mode: zigbee_znp::bdb_mode::NETWORK_FORMATION,
        }
        .to_frame()
        .encode(),
        now_us,
    );
    all_znp.extend(decode_znp_frames(&ncp.drain_znp_tx()));
    let all_spinel = ncp.drain_spinel_tx();
    (all_znp, all_spinel)
}

fn send_permit_join(
    ncp: &mut ZigbeeNcp<InMemoryNvStore>,
    duration: u8,
    now_us: u64,
) -> (Vec<MtFrame>, Vec<Vec<u8>>) {
    ncp.feed_znp_bytes(
        &ZdoMgmtPermitJoinReq {
            addr_mode: 0x0F,
            dst_addr: 0xFFFC,
            duration,
            tc_significance: 0x01,
        }
        .to_frame()
        .encode(),
        now_us,
    );
    (
        decode_znp_frames(&ncp.drain_znp_tx()),
        ncp.drain_spinel_tx(),
    )
}

// ===========================================================================
// 1. Timestamp boundaries: 0, u64::MAX - 10_000, u64::MAX
// ===========================================================================

#[test]
fn timestamp_boundary_zero_feed_znp_spinel_and_tick() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    let (_znp, spinel) = form_network_at(&mut ncp, 15, None, 0);
    assert_eq!(spinel.len(), 8);

    let (pj_znp, pj_sp) = send_permit_join(&mut ncp, 60, 0);
    assert!(pj_znp
        .iter()
        .any(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::PERMIT_JOIN_IND));
    assert_eq!(pj_sp.len(), 1);
    assert!(ncp.host().unwrap().is_permit_join_open(0));

    let beacon = build_beacon_request_spinel();
    ncp.feed_spinel_frame(&beacon, 0).unwrap();
    assert!(!ncp.drain_spinel_tx().is_empty());

    ncp.feed_znp_bytes(
        &AfDataRequest {
            dst_addr: 0x1234,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 1,
            options: 0,
            radius: 30,
            data: vec![0x01, 0x01, 0x02],
        }
        .to_frame()
        .encode(),
        0,
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // Repeated ticks at 0 must never panic or prematurely expire permit-join.
    ncp.tick(0);
    ncp.tick(0);
    assert!(ncp.host().unwrap().is_permit_join_open(0));
    assert!(ncp.drain_znp_tx().is_empty());
}

#[test]
fn timestamp_boundary_near_and_at_u64_max_no_overflow() {
    let near_max = u64::MAX - 10_000;
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    let _ = form_network_at(&mut ncp, 15, None, near_max);
    let pan_id = ncp.server().pan_id();

    // Timed permit-join near u64::MAX must saturate cleanly without overflow.
    let _ = send_permit_join(&mut ncp, 60, near_max);
    assert!(ncp.host().unwrap().is_permit_join_open(near_max));

    // Beacon request + tick at u64::MAX - 10_000 and u64::MAX.
    let beacon = build_beacon_request_spinel();
    ncp.feed_spinel_frame(&beacon, near_max).unwrap();
    let _ = ncp.drain_spinel_tx();
    ncp.tick(near_max);
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();

    // Incoming encrypted ZCL frame at u64::MAX (tests timestamp truncation safety).
    let zcl_rx = build_encrypted_zcl_spinel(pan_id, 0x2001, DEVICE_IEEE, 1, 1, &[0x01, 0x05, 0x01]);
    ncp.feed_spinel_frame(&zcl_rx, u64::MAX).unwrap();
    let znp_rx = decode_znp_frames(&ncp.drain_znp_tx());
    let af_in = znp_rx
        .iter()
        .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
        .expect("expected AF_INCOMING_MSG at u64::MAX");
    let decoded = AfIncomingMsg::decode(&af_in.payload).unwrap();
    assert_eq!(decoded.timestamp, (u64::MAX / 1_000) as u32);

    // Outbound AF_DATA_REQUEST and tick at u64::MAX.
    ncp.feed_znp_bytes(
        &AfDataRequest {
            dst_addr: 0x2001,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 2,
            options: 0,
            radius: 30,
            data: vec![0x01, 0x02, 0x00],
        }
        .to_frame()
        .encode(),
        u64::MAX,
    );
    let cnf_frames = decode_znp_frames(&ncp.drain_znp_tx());
    assert!(cnf_frames
        .iter()
        .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM));

    ncp.tick(u64::MAX);
    // Backwards tick to 0 must also never underflow or panic.
    ncp.tick(0);
}

// ===========================================================================
// 2. Permit-join duration boundaries: 0, 1, 254, 255
// ===========================================================================

#[test]
fn permit_join_duration_zero_closes_immediately() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    let _ = form_network_at(&mut ncp, 15, None, 1_000);

    let _ = send_permit_join(&mut ncp, 60, 10_000);
    assert!(ncp.host().unwrap().is_permit_join_open(10_000));

    let (znp, _sp) = send_permit_join(&mut ncp, 0, 20_000);
    let ind = znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::PERMIT_JOIN_IND)
        .expect("expected ZDO_PERMIT_JOIN_IND(0)");
    assert_eq!(ZdoPermitJoinInd::decode(&ind.payload).unwrap().duration, 0);
    assert!(!ncp.host().unwrap().is_permit_join_open(20_000));

    // Subsequent tick must not emit a duplicate expiry indication.
    ncp.tick(100_000_000);
    let later = decode_znp_frames(&ncp.drain_znp_tx());
    assert!(later
        .iter()
        .all(|f| !(f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::PERMIT_JOIN_IND)));
}

#[test]
fn permit_join_duration_one_second_exact_expiry_boundary() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    let _ = form_network_at(&mut ncp, 15, None, 0);

    let t0 = 1_000_000u64;
    let (znp, _) = send_permit_join(&mut ncp, 1, t0);
    let open_ind = znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::PERMIT_JOIN_IND)
        .unwrap();
    assert_eq!(
        ZdoPermitJoinInd::decode(&open_ind.payload)
            .unwrap()
            .duration,
        1
    );

    // 1 microsecond before expiry: still open, no expiry indication.
    assert!(ncp.host().unwrap().is_permit_join_open(t0 + 999_999));
    ncp.tick(t0 + 999_999);
    assert!(decode_znp_frames(&ncp.drain_znp_tx()).is_empty());

    // Exact expiry instant: closed and ZDO_PERMIT_JOIN_IND(0) emitted.
    assert!(!ncp.host().unwrap().is_permit_join_open(t0 + 1_000_000));
    ncp.tick(t0 + 1_000_000);
    let exp_znp = decode_znp_frames(&ncp.drain_znp_tx());
    let exp_ind = exp_znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::PERMIT_JOIN_IND)
        .expect("expected ZDO_PERMIT_JOIN_IND(0) at exact 1s boundary");
    assert_eq!(
        ZdoPermitJoinInd::decode(&exp_ind.payload).unwrap().duration,
        0
    );
}

#[test]
fn permit_join_duration_254_max_timed_boundary() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    let _ = form_network_at(&mut ncp, 15, None, 0);

    let t0 = 5_000_000u64;
    let _ = send_permit_join(&mut ncp, 254, t0);

    let before_expiry = t0 + 254 * 1_000_000 - 1;
    assert!(ncp.host().unwrap().is_permit_join_open(before_expiry));
    ncp.tick(before_expiry);
    assert!(decode_znp_frames(&ncp.drain_znp_tx()).is_empty());

    let at_expiry = t0 + 254 * 1_000_000;
    assert!(!ncp.host().unwrap().is_permit_join_open(at_expiry));
    ncp.tick(at_expiry);
    let exp_znp = decode_znp_frames(&ncp.drain_znp_tx());
    let exp_ind = exp_znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::PERMIT_JOIN_IND)
        .expect("expected ZDO_PERMIT_JOIN_IND(0) at 254s boundary");
    assert_eq!(
        ZdoPermitJoinInd::decode(&exp_ind.payload).unwrap().duration,
        0
    );
}

#[test]
fn permit_join_duration_255_clamped_to_254_and_expires() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    let _ = form_network_at(&mut ncp, 15, None, 0);

    // Zigbee 3.0 (BDB 3.0.1 §8.2/§9.5) caps permit-join at 254 s (0xFE) and
    // forbids permanent open joining (0xFF is clamped to 254).
    let t0 = 1_000_000u64;
    let (znp, _) = send_permit_join(&mut ncp, 255, t0);
    let ind = znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::PERMIT_JOIN_IND)
        .unwrap();
    assert_eq!(
        ZdoPermitJoinInd::decode(&ind.payload).unwrap().duration,
        254
    );

    // Still open just before 254 s.
    assert!(ncp
        .host()
        .unwrap()
        .is_permit_join_open(t0 + 254_000_000 - 1));

    // Expires cleanly at 254 s and emits ZDO_PERMIT_JOIN_IND(0).
    let t_exp = t0 + 254_000_000;
    assert!(!ncp.host().unwrap().is_permit_join_open(t_exp));
    ncp.tick(t_exp);
    let exp_znp = decode_znp_frames(&ncp.drain_znp_tx());
    let exp_ind = exp_znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::PERMIT_JOIN_IND)
        .expect("expected ZDO_PERMIT_JOIN_IND(0) at clamped 254s boundary");
    assert_eq!(
        ZdoPermitJoinInd::decode(&exp_ind.payload).unwrap().duration,
        0
    );
}

// ===========================================================================
// 3. Channel (11, 26), PAN ID (0x0001, 0xFFFE), and short address boundaries
// ===========================================================================

#[test]
fn channel_and_pan_id_boundaries_11_26_0x0001_0xfffe() {
    for &(channel, pan_id) in &[(11u8, 0x0001u16), (26u8, 0xFFFEu16)] {
        let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
        let (_znp, spinel) = form_network_at(&mut ncp, channel, Some(pan_id), 1_000);

        assert_eq!(ncp.server().channel(), channel);
        assert_eq!(ncp.server().pan_id(), pan_id);

        let chan_frame = spinel
            .iter()
            .map(|raw| decode_spinel_frame(raw).unwrap())
            .find(|sp| sp.prop == Some(SpinelProp::PhyChan))
            .expect("missing PhyChan Spinel frame");
        assert_eq!(chan_frame.payload, &[channel]);

        let pan_frame = spinel
            .iter()
            .map(|raw| decode_spinel_frame(raw).unwrap())
            .find(|sp| sp.prop == Some(SpinelProp::Mac154PanId))
            .expect("missing Mac154PanId Spinel frame");
        assert_eq!(pan_frame.payload, pan_id.to_le_bytes());
    }
}

#[test]
fn short_address_boundaries_unicast_and_broadcast() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    let _ = form_network_at(&mut ncp, 15, Some(0x0001), 1_000);
    // Flush the initial periodic NWK Link Status broadcast emitted on first tick.
    ncp.tick(2_000);
    let _ = ncp.drain_spinel_tx();

    let addrs: &[(u16, bool)] = &[
        (0x0000, false),
        (0x0001, false),
        (0xFFF7, false),
        (0xFFFC, true),
        (0xFFFD, true),
        (0xFFFF, true),
    ];

    let mut now = 100_000u64;
    for (idx, &(dst_addr, expect_mac_bcast)) in addrs.iter().enumerate() {
        now += if expect_mac_bcast { 2_500_000 } else { 50_000 };
        let trans_id = (idx + 1) as u8;
        ncp.feed_znp_bytes(
            &AfDataRequest {
                dst_addr,
                dst_endpoint: 1,
                src_endpoint: 1,
                cluster_id: CLUSTER_ON_OFF,
                trans_id,
                options: 0,
                radius: 30,
                data: vec![0x01, trans_id, 0x02],
            }
            .to_frame()
            .encode(),
            now,
        );

        let znp = decode_znp_frames(&ncp.drain_znp_tx());
        let cnf_frame = znp
            .iter()
            .find(|f| {
                f.cmd_type == MtCmdType::Areq
                    && f.subsys == MtSubsys::Af
                    && f.cmd1 == af_cmd::DATA_CONFIRM
            })
            .expect("missing AF_DATA_CONFIRM");
        let cnf = AfDataConfirm::decode(&cnf_frame.payload).unwrap();
        assert_eq!(cnf.status, ZnpStatus::Success.as_u8());
        assert_eq!(cnf.trans_id, trans_id);

        // Advance tick slightly so paced unicast frames also flush out.
        ncp.tick(now + 20_000);
        let spinel = ncp.drain_spinel_tx();
        let data_mac_dsts: Vec<Addr> = spinel
            .iter()
            .filter_map(|raw| decode_spinel_frame(raw).ok())
            .filter(|sp| sp.prop == Some(SpinelProp::StreamRaw))
            .filter_map(|sp| parse_frame(sp.payload).ok())
            .filter(|f| f.prefix.fcf.frame_type == FrameType::Data)
            .map(|f| f.prefix.dst_addr)
            .collect();

        if expect_mac_bcast {
            assert!(
                data_mac_dsts.contains(&Addr::Short(0xFFFF)),
                "broadcast short addr 0x{dst_addr:04X} must use MAC broadcast 0xFFFF, got {data_mac_dsts:?}"
            );
        } else {
            assert!(
                data_mac_dsts.contains(&Addr::Short(dst_addr)),
                "unicast short addr 0x{dst_addr:04X} must preserve MAC dst, got {data_mac_dsts:?}"
            );
        }
    }

    // Also verify AF_DATA_REQUEST_EXT with broadcast addr_mode 0x0F for 0xFFFC/0xFFFD/0xFFFF.
    for (idx, &dst_addr) in [0xFFFCu16, 0xFFFD, 0xFFFF].iter().enumerate() {
        now += 2_500_000;
        let mut dst_ext = [0u8; 8];
        dst_ext[..2].copy_from_slice(&dst_addr.to_le_bytes());
        ncp.feed_znp_bytes(
            &AfDataRequestExt {
                dst_addr_mode: 0x0F,
                dst_addr: dst_ext,
                dst_endpoint: 0xFF,
                dst_pan_id: 0,
                src_endpoint: 1,
                cluster_id: CLUSTER_ON_OFF,
                trans_id: 50 + idx as u8,
                options: 0,
                radius: 30,
                data: vec![0x01, 0x00, 0x02],
            }
            .to_frame()
            .encode(),
            now,
        );
        let znp = decode_znp_frames(&ncp.drain_znp_tx());
        let cnf = znp
            .iter()
            .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM)
            .expect("missing AF_DATA_CONFIRM for AF_DATA_REQUEST_EXT");
        assert_eq!(
            AfDataConfirm::decode(&cnf.payload).unwrap().status,
            ZnpStatus::Success.as_u8()
        );
        assert!(!ncp.drain_spinel_tx().is_empty());
    }
}

// ===========================================================================
// 4. Payload size boundaries, malformed Spinel, and 0-device TLV snapshot
// ===========================================================================

#[test]
fn payload_boundary_zero_and_one_byte_af_tx_and_rx() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    let _ = form_network_at(&mut ncp, 15, None, 1_000);
    let pan_id = ncp.server().pan_id();

    // Outbound 0-byte and 1-byte AF_DATA_REQUEST.
    for (idx, payload) in [vec![], vec![0x42]].into_iter().enumerate() {
        let now = 50_000 + (idx as u64) * 50_000;
        ncp.feed_znp_bytes(
            &AfDataRequest {
                dst_addr: 0x1234,
                dst_endpoint: 1,
                src_endpoint: 1,
                cluster_id: CLUSTER_ON_OFF,
                trans_id: (idx + 1) as u8,
                options: 0,
                radius: 30,
                data: payload,
            }
            .to_frame()
            .encode(),
            now,
        );
        let znp = decode_znp_frames(&ncp.drain_znp_tx());
        let cnf = znp
            .iter()
            .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM)
            .expect("missing AF_DATA_CONFIRM");
        assert_eq!(
            AfDataConfirm::decode(&cnf.payload).unwrap().status,
            ZnpStatus::Success.as_u8()
        );
        ncp.tick(now + 20_000);
        assert!(!ncp.drain_spinel_tx().is_empty());
    }

    // Inbound 0-byte and 1-byte encrypted ZCL payloads via Spinel.
    for (idx, payload) in [&[][..], &[0xAB][..]].iter().enumerate() {
        let rx = build_encrypted_zcl_spinel(
            pan_id,
            0x2222,
            DEVICE_IEEE,
            (idx + 1) as u32,
            (idx + 1) as u8,
            payload,
        );
        ncp.feed_spinel_frame(&rx, 200_000 + (idx as u64) * 10_000)
            .unwrap();
        let znp = decode_znp_frames(&ncp.drain_znp_tx());
        let af_in = znp
            .iter()
            .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
            .expect("expected AF_INCOMING_MSG");
        let msg = AfIncomingMsg::decode(&af_in.payload).unwrap();
        assert_eq!(msg.data.as_slice(), *payload);
        let _ = ncp.drain_spinel_tx();
    }
}

#[test]
fn payload_boundary_max_znp_mt_and_ieee802154_psdu_limits() {
    // ZNP MT wire limit: 250 B payload succeeds, 251 B fails with PayloadTooLong.
    let max_mt = MtFrame::sreq(MtSubsys::Sys, sys_cmd::PING, vec![0xAA; MAX_PAYLOAD_LEN]);
    let mut buf = [0u8; 300];
    let encoded_len = max_mt.encode_into(&mut buf).unwrap();
    assert_eq!(encoded_len, MAX_PAYLOAD_LEN + 5);

    let over_mt = MtFrame::sreq(
        MtSubsys::Sys,
        sys_cmd::PING,
        vec![0xAA; MAX_PAYLOAD_LEN + 1],
    );
    assert_eq!(
        over_mt.encode_into(&mut buf),
        Err(FrameError::PayloadTooLong(MAX_PAYLOAD_LEN + 1))
    );

    // IEEE 802.15.4 PSDU limit (127 B) through NCP AF_DATA_REQUEST broadcast path:
    // MAC(9) + NWK(8) + AuxSec(14) + APS(8) + MIC(4) + FCS(2) = 45 B overhead ->
    // 60 B fits cleanly inside 127 B PSDU; 120 B exceeds 127 B and returns BufferFull.
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    let _ = form_network_at(&mut ncp, 15, None, 1_000);

    ncp.feed_znp_bytes(
        &AfDataRequest {
            dst_addr: 0xFFFD,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 10,
            options: 0,
            radius: 30,
            data: vec![0x55; 60],
        }
        .to_frame()
        .encode(),
        10_000,
    );
    let ok_znp = decode_znp_frames(&ncp.drain_znp_tx());
    let ok_cnf = ok_znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM)
        .unwrap();
    assert_eq!(
        AfDataConfirm::decode(&ok_cnf.payload).unwrap().status,
        ZnpStatus::Success.as_u8()
    );
    let ok_sp = ncp.drain_spinel_tx();
    assert_eq!(ok_sp.len(), 1);
    let ok_psdu = decode_spinel_frame(&ok_sp[0]).unwrap().payload;
    assert!(ok_psdu.len() <= MAX_PSDU_LEN);

    // Oversized AF payload (120 B -> exceeds 127 B PHY PSDU, still well under 250 B MT):
    // must not panic and must report BufferFull.
    ncp.feed_znp_bytes(
        &AfDataRequest {
            dst_addr: 0xFFFD,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 11,
            options: 0,
            radius: 30,
            data: vec![0x66; 120],
        }
        .to_frame()
        .encode(),
        20_000,
    );
    let over_znp = decode_znp_frames(&ncp.drain_znp_tx());
    let over_cnf = over_znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM)
        .unwrap();
    assert_eq!(
        AfDataConfirm::decode(&over_cnf.payload).unwrap().status,
        ZnpStatus::InvalidParam.as_u8()
    );
    assert!(ncp.drain_spinel_tx().is_empty());

    // Maximum ZNP MT AF_DATA_REQUEST payload (10 B fixed AF header + 240 B data = 250 B MT):
    // must decode cleanly and reject gracefully without panic.
    let max_af_frame = AfDataRequest {
        dst_addr: 0xFFFD,
        dst_endpoint: 1,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 12,
        options: 0,
        radius: 30,
        data: vec![0x77; 240],
    }
    .to_frame();
    assert_eq!(max_af_frame.payload.len(), MAX_PAYLOAD_LEN);
    ncp.feed_znp_bytes(&max_af_frame.encode(), 30_000);
    let max_znp = decode_znp_frames(&ncp.drain_znp_tx());
    let max_cnf = max_znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM)
        .unwrap();
    assert_eq!(
        AfDataConfirm::decode(&max_cnf.payload).unwrap().status,
        ZnpStatus::InvalidParam.as_u8()
    );
}

#[test]
fn spinel_boundary_empty_and_one_byte_malformed_frames() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));

    // Before network formation, feed_spinel_frame returns Ok(None) even on empty input.
    assert_eq!(ncp.feed_spinel_frame(&[], 0).unwrap(), None);

    let _ = form_network_at(&mut ncp, 15, None, 1_000);

    // Empty Spinel frame must return Err without panicking.
    assert!(ncp.feed_spinel_frame(&[], 2_000).is_err());

    // 1-byte malformed Spinel frames across boundary header values must return Err.
    for &byte in &[0x00u8, 0x01, 0x80, 0x81, 0xA1, 0xFE, 0xFF] {
        assert!(
            ncp.feed_spinel_frame(&[byte], 3_000).is_err(),
            "1-byte Spinel frame [0x{byte:02X}] should fail cleanly"
        );
    }

    // NCP remains completely healthy after malformed Spinel frames.
    let beacon = build_beacon_request_spinel();
    ncp.feed_spinel_frame(&beacon, 10_000).unwrap();
    assert!(!ncp.drain_spinel_tx().is_empty());
}

#[test]
fn tlv_snapshot_zero_device_encode_decode_and_truncation() {
    let snap = CoordinatorSnapshot {
        pan_id: 0x0001,
        extended_pan_id: 0x0012_4B00_0000_0001,
        ext_addr: COORD_IEEE,
        channel: 11,
        nwk_update_id: 0,
        network_key: TEST_NWK_KEY,
        network_key_seq_num: 0,
        outgoing_nwk_fc: 1,
        tc_link_key: TEST_TC_KEY,
        outgoing_aps_fc: 1,
        devices: Vec::new(),
        gp_keys: Vec::new(),
        gp_replay: Vec::new(),
    };

    let expected_len = snapshot_encoded_len(&snap);
    let encoded = encode_snapshot(&snap);
    assert_eq!(encoded.len(), expected_len);

    // Buffer 1 byte too small must return BufferTooSmall without panicking.
    let mut small = vec![0u8; expected_len - 1];
    assert_eq!(
        encode_snapshot_into(&snap, &mut small),
        Err(NvError::BufferTooSmall {
            needed: expected_len,
            available: expected_len - 1,
        })
    );

    // Exact round-trip with 0 devices.
    let decoded = decode_snapshot(&encoded).unwrap();
    assert_eq!(decoded, snap);
    assert!(decoded.devices.is_empty());

    // Empty and truncated blobs must return BackendError.
    assert_eq!(decode_snapshot(&[]), Err(NvError::BackendError));
    assert_eq!(decode_snapshot(b"Z"), Err(NvError::BackendError));
    assert_eq!(
        decode_snapshot(&encoded[..encoded.len() - 1]),
        Err(NvError::BackendError)
    );
}

// ===========================================================================
// 5. NV boundary cases (ZNP OSAL wire commands + ZNP & Host NV stores)
// ===========================================================================

#[test]
fn nv_boundary_znp_osal_wire_commands() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    const TEST_NV_ID: u16 = 0x0401;

    // 1. Read nonexistent NV item -> NvOperFailed with empty value.
    ncp.feed_znp_bytes(
        &SysOsalNvReadReq {
            id: TEST_NV_ID,
            offset: 0,
        }
        .to_frame()
        .encode(),
        1_000,
    );
    let rsp = decode_znp_frames(&ncp.drain_znp_tx());
    let read_rsp = SysNvReadRsp::decode(&rsp[0].payload).unwrap();
    assert_eq!(read_rsp.status, ZnpStatus::NvOperFailed.as_u8());
    assert!(read_rsp.value.is_empty());

    // 2. Length of nonexistent NV item -> 0.
    ncp.feed_znp_bytes(
        &SysOsalNvLengthReq { id: TEST_NV_ID }.to_frame().encode(),
        2_000,
    );
    let rsp = decode_znp_frames(&ncp.drain_znp_tx());
    assert_eq!(
        u16::from_le_bytes([rsp[0].payload[0], rsp[0].payload[1]]),
        0
    );

    // 3. Delete nonexistent NV item -> NvItemUninit (SWRA198 §3.8.1.25).
    ncp.feed_znp_bytes(
        &SysOsalNvDeleteReq {
            id: TEST_NV_ID,
            item_len: 0,
        }
        .to_frame()
        .encode(),
        3_000,
    );
    let rsp = decode_znp_frames(&ncp.drain_znp_tx());
    assert_eq!(rsp[0].payload, &[ZnpStatus::NvItemUninit.as_u8()]);

    // 4. Write 0-byte NV value -> Success; read back -> Success + empty value; length -> 0.
    ncp.feed_znp_bytes(
        &SysOsalNvWriteReq {
            id: TEST_NV_ID,
            offset: 0,
            value: Vec::new(),
        }
        .to_frame()
        .encode(),
        4_000,
    );
    assert_eq!(
        decode_znp_frames(&ncp.drain_znp_tx())[0].payload,
        &[ZnpStatus::Success.as_u8()]
    );

    ncp.feed_znp_bytes(
        &SysOsalNvReadReq {
            id: TEST_NV_ID,
            offset: 0,
        }
        .to_frame()
        .encode(),
        5_000,
    );
    let read_zero =
        SysNvReadRsp::decode(&decode_znp_frames(&ncp.drain_znp_tx())[0].payload).unwrap();
    assert_eq!(read_zero.status, ZnpStatus::Success.as_u8());
    assert!(read_zero.value.is_empty());

    // Out-of-bounds read offset on 0-byte item -> InvalidParam.
    ncp.feed_znp_bytes(
        &SysOsalNvReadReq {
            id: TEST_NV_ID,
            offset: 1,
        }
        .to_frame()
        .encode(),
        5_500,
    );
    let read_oob =
        SysNvReadRsp::decode(&decode_znp_frames(&ncp.drain_znp_tx())[0].payload).unwrap();
    assert_eq!(read_oob.status, ZnpStatus::InvalidParam.as_u8());

    // 5. Overwrite 0-byte item with longer payload (6 bytes).
    ncp.feed_znp_bytes(
        &SysOsalNvWriteReq {
            id: TEST_NV_ID,
            offset: 0,
            value: vec![1, 2, 3, 4, 5, 6],
        }
        .to_frame()
        .encode(),
        6_000,
    );
    assert_eq!(
        decode_znp_frames(&ncp.drain_znp_tx())[0].payload,
        &[ZnpStatus::Success.as_u8()]
    );

    ncp.feed_znp_bytes(
        &SysOsalNvReadReq {
            id: TEST_NV_ID,
            offset: 0,
        }
        .to_frame()
        .encode(),
        7_000,
    );
    let read_long =
        SysNvReadRsp::decode(&decode_znp_frames(&ncp.drain_znp_tx())[0].payload).unwrap();
    assert_eq!(read_long.status, ZnpStatus::Success.as_u8());
    assert_eq!(read_long.value, vec![1, 2, 3, 4, 5, 6]);

    // 6. Partial shorter write at offset 0 updates prefix while preserving tail bytes.
    ncp.feed_znp_bytes(
        &SysOsalNvWriteReq {
            id: TEST_NV_ID,
            offset: 0,
            value: vec![0xAA, 0xBB],
        }
        .to_frame()
        .encode(),
        8_000,
    );
    let _ = ncp.drain_znp_tx();
    ncp.feed_znp_bytes(
        &SysOsalNvReadReq {
            id: TEST_NV_ID,
            offset: 0,
        }
        .to_frame()
        .encode(),
        9_000,
    );
    let read_patched =
        SysNvReadRsp::decode(&decode_znp_frames(&ncp.drain_znp_tx())[0].payload).unwrap();
    assert_eq!(read_patched.value, vec![0xAA, 0xBB, 3, 4, 5, 6]);

    // 7. Delete and rewrite with shorter payload (2 bytes).
    ncp.feed_znp_bytes(
        &SysOsalNvDeleteReq {
            id: TEST_NV_ID,
            item_len: 6,
        }
        .to_frame()
        .encode(),
        10_000,
    );
    assert_eq!(
        decode_znp_frames(&ncp.drain_znp_tx())[0].payload,
        &[ZnpStatus::Success.as_u8()]
    );

    ncp.feed_znp_bytes(
        &SysOsalNvWriteReq {
            id: TEST_NV_ID,
            offset: 0,
            value: vec![0xDE, 0xAD],
        }
        .to_frame()
        .encode(),
        11_000,
    );
    let _ = ncp.drain_znp_tx();
    ncp.feed_znp_bytes(
        &SysOsalNvReadReq {
            id: TEST_NV_ID,
            offset: 0,
        }
        .to_frame()
        .encode(),
        12_000,
    );
    let read_short =
        SysNvReadRsp::decode(&decode_znp_frames(&ncp.drain_znp_tx())[0].payload).unwrap();
    assert_eq!(read_short.value, vec![0xDE, 0xAD]);
}

#[test]
fn nv_boundary_znp_and_host_in_memory_stores() {
    // zigbee-znp InMemoryNvStore
    let mut znp_nv = InMemoryNvStore::new();
    assert_eq!(znp_nv.get_osal(0x0999), None);
    assert!(!znp_nv.delete_osal(0x0999));

    // 0-byte value write/read
    znp_nv.set_osal(0x0999, &[]);
    assert!(znp_nv.exists(NV_SYS_ID_OSAL, 0x0999, 0));
    assert_eq!(znp_nv.len_osal(0x0999), Some(0));
    assert_eq!(znp_nv.get_osal(0x0999), Some(Vec::new()));

    // Overwrite with longer payload, then shorter payload
    znp_nv.set_osal(0x0999, &[1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(znp_nv.len_osal(0x0999), Some(8));
    znp_nv.set_osal(0x0999, &[9, 10]);
    assert_eq!(znp_nv.len_osal(0x0999), Some(2));
    assert_eq!(znp_nv.get_osal(0x0999), Some(vec![9, 10]));
    assert!(znp_nv.delete_osal(0x0999));
    assert!(!znp_nv.delete_osal(0x0999));

    // zigbee-host MemNvStore
    let mut host_nv = MemNvStore::new();
    let mut buf = [0u8; 16];
    assert_eq!(host_nv.read("missing", &mut buf), Err(NvError::NotFound));
    assert_eq!(host_nv.delete("missing"), Ok(false));
    assert_eq!(host_nv.write("", &[1]), Err(NvError::InvalidKey));
    assert_eq!(host_nv.read("", &mut buf), Err(NvError::InvalidKey));
    assert_eq!(host_nv.delete(""), Err(NvError::InvalidKey));

    // 0-byte value write/read
    host_nv.write("empty_key", &[]).unwrap();
    assert_eq!(host_nv.len("empty_key"), Ok(Some(0)));
    assert_eq!(host_nv.is_empty("empty_key"), Ok(true));
    assert_eq!(host_nv.read("empty_key", &mut []), Ok(0));

    // Overwrite with longer payload -> BufferTooSmall check -> exact read -> shorter overwrite
    host_nv.write("empty_key", &[0x11; 12]).unwrap();
    assert_eq!(
        host_nv.read("empty_key", &mut buf[..11]),
        Err(NvError::BufferTooSmall {
            needed: 12,
            available: 11,
        })
    );
    assert_eq!(host_nv.read("empty_key", &mut buf), Ok(12));
    assert_eq!(&buf[..12], &[0x11; 12]);

    host_nv.write("empty_key", &[0x22, 0x33]).unwrap();
    assert_eq!(host_nv.len("empty_key"), Ok(Some(2)));
    assert_eq!(host_nv.read_vec("empty_key"), Ok(vec![0x22, 0x33]));

    host_nv.write("empty_key", &[]).unwrap();
    assert_eq!(host_nv.read_vec("empty_key"), Ok(Vec::new()));
    assert_eq!(host_nv.delete("empty_key"), Ok(true));
    assert_eq!(host_nv.delete("empty_key"), Ok(false));
}
