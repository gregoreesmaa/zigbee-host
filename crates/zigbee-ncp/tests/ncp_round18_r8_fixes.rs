//! Round 8 consolidated regression tests for `zigbee-ncp` and `zigbee-znp`.
//!
//! Covers:
//! - H9-1: `AF_DATA_REQUEST` sets `dst_addr_mode = 0x0F` for broadcast addresses (`>= 0xFFF8`)
//! - H10-1: Batched ZNP bytes execute per-frame deferred actions in strict frame order
//! - S11-2: Unsecured IEEE-mode GPDFs with wildcard EP (`0x00`/`0xFF`) are dropped when any
//!          endpoint key or replay entry exists for that IEEE

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{CLUSTER_ON_OFF, ENDPOINT_GREEN_POWER, PROFILE_HA};
use zigbee_host::green_power::{
    encode_gp_frame_into, encrypt_gp_frame_into, GpAppId, GpDirection, GpFrame, GpFrameType,
    GpSecurityLevel,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::nv::{NV_PANID, NV_PRECFGKEY};
use zigbee_znp::{
    af_cmd, bdb_mode, AfDataRequestRef, AfRegisterReq, AppCnfBdbStartCommissioningReq,
    InMemoryNvStore, MtCmdType, MtFrame, MtFrameDecoder, MtSubsys, NvStore, ZnpAction, ZnpServer,
};

const COORD_IEEE: u64 = 0x0012_4B00_26B4_8889;
const TEST_NWK_KEY: [u8; 16] = [
    0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B, 0x4C, 0x4D, 0x4E, 0x4F, 0x08,
];
const TEST_TCLK_SEED: [u8; 32] = [0x9Au8; 32];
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

fn wrap_gp_spinel_rx(src_ieee: u64, gp_mpdu: &[u8], mac_seq: u8) -> Vec<u8> {
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let mac_len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(mac_seq),
            dst_pan_id: Some(0xFFFF),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: None,
            src_addr: Addr::Extended(src_ieee),
            aux_security: None,
            header_ies: &[],
            payload: gp_mpdu,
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
fn h9_1_af_data_request_broadcast_sets_addr_mode_0x0f() {
    let mut server = ZnpServer::new(InMemoryNvStore::new(), COORD_IEEE.to_le_bytes());

    for (dst_addr, expected_mode) in [
        (0xFFFCu16, 0x0Fu8),
        (0xFFFFu16, 0x0Fu8),
        (0x1234u16, 0x02u8),
    ] {
        let mut req_payload = Vec::new();
        req_payload.extend_from_slice(&dst_addr.to_le_bytes());
        req_payload.push(1); // dst_ep
        req_payload.push(1); // src_ep
        req_payload.extend_from_slice(&CLUSTER_ON_OFF.to_le_bytes());
        req_payload.push(1); // trans_id
        req_payload.push(0); // options
        req_payload.push(30); // radius
        req_payload.push(3); // len
        req_payload.extend_from_slice(&[0x11, 1, 0x01]);
        assert!(AfDataRequestRef::decode(&req_payload).is_ok());

        let frame = MtFrame::sreq(MtSubsys::Af, af_cmd::DATA_REQUEST, req_payload);
        let out = server.handle_frame(&frame);
        let got_mode = out.actions.iter().find_map(|act| match act {
            ZnpAction::SendAfData(send) => Some(send.dst_addr_mode),
            _ => None,
        });
        assert_eq!(
            got_mode,
            Some(expected_mode),
            "dst_addr=0x{dst_addr:04X} must use dst_addr_mode=0x{expected_mode:02X}"
        );
    }
}

#[test]
fn h10_1_batched_znp_chunk_executes_form_network_before_following_frame() {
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
    let form = AppCnfBdbStartCommissioningReq {
        mode: bdb_mode::NETWORK_FORMATION,
    };
    // Build an AF_DATA_REQUEST that follows `FormNetwork` in the SAME serial chunk.
    let mut af_req_payload = Vec::new();
    af_req_payload.extend_from_slice(&0xFFFCu16.to_le_bytes());
    af_req_payload.push(1);
    af_req_payload.push(1);
    af_req_payload.extend_from_slice(&CLUSTER_ON_OFF.to_le_bytes());
    af_req_payload.push(7); // trans_id
    af_req_payload.push(0);
    af_req_payload.push(30);
    af_req_payload.push(3);
    af_req_payload.extend_from_slice(&[0x11, 1, 0x01]);
    let af_req = MtFrame::sreq(MtSubsys::Af, af_cmd::DATA_REQUEST, af_req_payload);

    let mut chunk = Vec::new();
    chunk.extend_from_slice(&ep1.to_frame().encode());
    chunk.extend_from_slice(&form.to_frame().encode());
    chunk.extend_from_slice(&af_req.encode());

    ncp.feed_znp_bytes(&chunk, 1_000);
    let znp_out = decode_znp(&ncp.drain_znp_tx());

    // Because `FormNetwork` executed immediately when frame 2 completed (before frame 3),
    // the AF_DATA_REQUEST saw `self.host.is_some()` and succeeded (AF_DATA_CONFIRM status 0x00, not 0x02/failure).
    let confirm = znp_out
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::DATA_CONFIRM
        })
        .expect("expected AF_DATA_CONFIRM for batched AF_DATA_REQUEST");
    assert_eq!(
        confirm.payload.first().copied(),
        Some(0x00),
        "AF_DATA_REQUEST immediately following FormNetwork in same USB chunk must succeed"
    );
}

#[test]
fn s11_2_gp_ieee_wildcard_ep_unsecured_dropped_after_specific_ep_secured_gpdf() {
    let mut ncp = new_formed_ncp(1_000);
    let gpd_ieee = 0x0015_8D00_AABB_CCDDu64;

    // 1. Send a valid secured IEEE-mode GPDF on endpoint 0x01 encrypted with shared NWK key
    //    (SecurityKey = false, Full4ByteFc4ByteMic) so `gp_replay` records `(Ieee, gpd_ieee, ep=1)`.
    let secured_frame = GpFrame {
        nwk_fcf: 0x8C,
        frame_type: GpFrameType::Data,
        auto_commissioning: false,
        ext_nwk_fcf_present: true,
        rx_after_tx: false,
        app_id: GpAppId::Ieee,
        security_level: GpSecurityLevel::Full4ByteFc4ByteMic,
        security_key: false,
        direction: GpDirection::FromZgpd,
        src_id: None,
        src_ieee: Some(gpd_ieee),
        endpoint: Some(0x01),
        sec_frame_counter: Some(10),
        command_id: 0x20, // Off
        command_payload: &[],
        mic: None,
        payload_offset: 0,
    };
    let mut sec_buf = [0u8; 64];
    let sec_len = encrypt_gp_frame_into(&secured_frame, &TEST_NWK_KEY, &mut sec_buf).unwrap();
    let sec_rx = wrap_gp_spinel_rx(gpd_ieee, &sec_buf[..sec_len], 1);
    ncp.feed_spinel_frame(&sec_rx, 2_000).unwrap();
    let znp1 = decode_znp(&ncp.drain_znp_tx());
    assert!(
        znp1.iter().any(|f| {
            f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::INCOMING_MSG
                && f.payload.get(7).copied() == Some(ENDPOINT_GREEN_POWER)
        }),
        "valid secured GPDF on EP 0x01 should be forwarded"
    );

    // 2. Now send unsecured (SecurityLevel::NoSecurity) IEEE-mode GPDFs with wildcard EP 0x00 and 0xFF.
    //    Both MUST be silently dropped because `gp_replay.has_any_ep(Ieee, gpd_ieee)` is true!
    for (idx, wildcard_ep) in [0x00u8, 0xFFu8].into_iter().enumerate() {
        let unsec_frame = GpFrame {
            nwk_fcf: 0x8C,
            frame_type: GpFrameType::Data,
            auto_commissioning: false,
            ext_nwk_fcf_present: true,
            rx_after_tx: false,
            app_id: GpAppId::Ieee,
            security_level: GpSecurityLevel::NoSecurity,
            security_key: false,
            direction: GpDirection::FromZgpd,
            src_id: None,
            src_ieee: Some(gpd_ieee),
            endpoint: Some(wildcard_ep),
            sec_frame_counter: None,
            command_id: 0x21, // On
            command_payload: &[],
            mic: None,
            payload_offset: 0,
        };
        let mut unsec_buf = [0u8; 64];
        let unsec_len = encode_gp_frame_into(&unsec_frame, &mut unsec_buf).unwrap();
        let unsec_rx = wrap_gp_spinel_rx(gpd_ieee, &unsec_buf[..unsec_len], 2 + idx as u8);
        ncp.feed_spinel_frame(&unsec_rx, 3_000 + idx as u64 * 1_000)
            .unwrap();
        let znp_out = decode_znp(&ncp.drain_znp_tx());
        assert!(
            !znp_out
                .iter()
                .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG),
            "unsecured wildcard EP 0x{wildcard_ep:02X} GPDF must be silently dropped"
        );
    }
}
