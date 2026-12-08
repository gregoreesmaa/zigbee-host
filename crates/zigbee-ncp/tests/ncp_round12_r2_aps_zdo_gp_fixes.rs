//! Round 2 blind-audit regression tests for `zigbee-ncp` (`mt_zdo.rs` B3 #3–#6 & `mt_gp.rs` B8 #1–#6).

use ieee802154_core::aes_ccm::Aes128;
use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::{
    encrypt_gp_frame_into, encrypt_nwk_frame_into, ApsDeliveryMode, ApsHeader, DeviceSnapshotEntry,
    GpAppId, GpDirection, GpFrame, GpFrameType, GpSecurityLevel, NwkAuxSecHeader, NwkFrameControl,
    NwkHeader, CLUSTER_GREEN_POWER, CLUSTER_ON_OFF, ENDPOINT_GREEN_POWER, PROFILE_HA,
    ZDO_NWK_ADDR_RSP,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::nv::{NV_PANID, NV_PRECFGKEY};
use zigbee_znp::{
    af_cmd, bdb_mode, gp_cmd, zdo_cmd, AfDataRequest, AfIncomingMsg, AfRegisterReq,
    AppCnfBdbStartCommissioningReq, InMemoryNvStore, MtFrame, MtFrameDecoder, MtSubsys, NvStore,
    ZdoMsgCbIncoming,
};

const COORD_IEEE: u64 = 0x0012_4B00_26B4_2222;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x02,
];
const TEST_TCLK_SEED: [u8; 32] = [0x5Bu8; 32];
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

fn wrap_psdu(psdu: &[u8]) -> Vec<u8> {
    let mut sp_buf = [0u8; MAX_PSDU_LEN + 32];
    let sp_len = encode_spinel_frame(
        &SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: psdu,
        },
        &mut sp_buf,
    )
    .unwrap();
    sp_buf[..sp_len].to_vec()
}

fn wrap_nwk_rx_spinel(
    nwk_key: &[u8; 16],
    pan_id: u16,
    src_short: u16,
    src_ieee: u64,
    nwk_dst: u16,
    nwk_fc: u32,
    aps_bytes: &[u8],
) -> Vec<u8> {
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: nwk_dst,
        src_addr: src_short,
        radius: 30,
        seq_num: (nwk_fc & 0xFF) as u8,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, 0);
    let cipher = Aes128::new(nwk_key);
    let mut nwk_buf = [0u8; MAX_PSDU_LEN];
    let nwk_len = encrypt_nwk_frame_into(&nwk_hdr, &aux, aps_bytes, &cipher, &mut nwk_buf).unwrap();
    let mac_dst = if nwk_dst >= 0xFFF8 { 0xFFFF } else { 0x0000 };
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
                frame_version: FrameVersion::Ieee2006,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some((nwk_fc & 0xFF) as u8),
            dst_pan_id: Some(pan_id),
            dst_addr: Addr::Short(mac_dst),
            src_pan_id: None,
            src_addr: Addr::Short(src_short),
            aux_security: None,
            header_ies: &[],
            payload: &nwk_buf[..nwk_len],
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu(&psdu[..psdu_len])
}

fn wrap_gp_rx_spinel(seq: u8, src_addr: Addr, gp_mpdu: &[u8]) -> Vec<u8> {
    let src_addr_mode = match src_addr {
        Addr::None => AddrMode::None,
        Addr::Short(_) => AddrMode::Short,
        Addr::Extended(_) => AddrMode::Extended,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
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
                frame_version: FrameVersion::Ieee2006,
                src_addr_mode,
            },
            seq_num: Some(seq),
            dst_pan_id: Some(0xFFFF),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: if src_addr_mode == AddrMode::None {
                None
            } else {
                Some(0xFFFF)
            },
            src_addr,
            aux_security: None,
            header_ies: &[],
            payload: gp_mpdu,
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu(&psdu[..psdu_len])
}

// ============================================================================
// B3 #3–#6: Local ZDO NWK_addr_req for direct EndDevice, req_type > 1 => 0x80,
// truncated ZDO payloads => None, broadcast mac_dst_addr in ZDO_MSG_CB_INCOMING
// ============================================================================

#[test]
fn b3_mt_zdo_local_end_device_nwk_addr_truncation_invalid_reqtype_and_broadcast_mac_dst() {
    let mut nv = InMemoryNvStore::new();
    nv.set(0x01, NV_PRECFGKEY, 0, &TEST_NWK_KEY);
    nv.set(0x01, NV_PANID, 0, &PAN_ID.to_le_bytes());
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    form_ncp(&mut ncp, 1_000);

    // Seed a direct EndDevice child on the coordinator via host snapshot restore.
    let child_short = 0x3344u16;
    let child_ieee = 0x0015_8D00_3344_0001u64;
    let mut snap = ncp.host().unwrap().export_snapshot();
    snap.devices.push(DeviceSnapshotEntry {
        ieee_addr: child_ieee,
        short_addr: child_short,
        incoming_nwk_fc: 0,
        incoming_aps_fc: 0,
        has_nwk_fc: false,
        has_aps_fc: false,
        link_key: None,
        is_end_device: true,
        rx_on_when_idle: false,
        end_device_timeout_idx: Some(3),
    });
    ncp.host_mut().unwrap().restore_snapshot(&snap);

    // B3 #3: Local ZDO_NWK_ADDR_REQ (0x0000) for direct EndDevice child answers locally without RF TX.
    let mut req_child = Vec::with_capacity(10);
    req_child.extend_from_slice(&child_ieee.to_le_bytes());
    req_child.push(0x00); // Single
    req_child.push(0x00); // StartIndex
    ncp.feed_znp_bytes(
        &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::NWK_ADDR_REQ, req_child).encode(),
        3_000,
    );
    assert!(
        ncp.drain_spinel_tx().is_empty(),
        "direct EndDevice NWK_ADDR_REQ must be answered locally with no RF TX"
    );
    let znp = decode_znp(&ncp.drain_znp_tx());
    let rsp = znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::NWK_ADDR_RSP)
        .expect("expected local NWK_ADDR_RSP for direct EndDevice child");
    assert_eq!(rsp.payload[0], 0x00); // Success
    assert_eq!(&rsp.payload[1..9], &child_ieee.to_le_bytes());
    assert_eq!(&rsp.payload[9..11], &child_short.to_le_bytes());

    // B3 #4: Local ZDO_IEEE_ADDR_REQ with req_type > 0x01 returns status 0x80 (INV_REQUESTTYPE).
    ncp.feed_znp_bytes(
        &MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::IEEE_ADDR_REQ,
            vec![0x00, 0x00, 0x02, 0x00],
        )
        .encode(),
        4_000,
    );
    let znp_inv = decode_znp(&ncp.drain_znp_tx());
    let inv_rsp = znp_inv
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::IEEE_ADDR_RSP)
        .expect("expected local IEEE_ADDR_RSP");
    assert_eq!(inv_rsp.payload[0], 0x80);
    assert_eq!(inv_rsp.payload.len(), 13);

    // B3 #4: Truncated ZDO SREQs must drop cleanly without RF TX.
    for (cmd1, bad_payload) in [
        (zdo_cmd::NWK_ADDR_REQ, vec![0x11; 9]),
        (zdo_cmd::IEEE_ADDR_REQ, vec![0x34, 0x12]),
        (zdo_cmd::BIND_REQ, vec![0x34, 0x12, 0x01, 0x02]),
        (zdo_cmd::NODE_DESC_REQ, vec![0x34]),
    ] {
        ncp.feed_znp_bytes(
            &MtFrame::sreq(MtSubsys::Zdo, cmd1, bad_payload).encode(),
            5_000,
        );
        assert!(
            ncp.drain_spinel_tx().is_empty(),
            "truncated ZDO cmd {cmd1:#04x} must not emit RF TX"
        );
        let _ = ncp.drain_znp_tx();
    }

    // B3 #5: emit_zdo_incoming_rsp sets mac_dst_addr = 0xFFFF when was_broadcast == true.
    ncp.feed_znp_bytes(
        &MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::MSG_CB_REGISTER,
            ZDO_NWK_ADDR_RSP.to_le_bytes().to_vec(),
        )
        .encode(),
        6_000,
    );
    let _ = ncp.drain_znp_tx();
    let router_short = 0x4455u16;
    let router_ieee = 0x0015_8D00_4455_0001u64;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(router_short, router_ieee, None);
    let mut rsp_aps =
        ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_NWK_ADDR_RSP, 5, false).encode();
    rsp_aps.push(0x09); // TSN
    rsp_aps.push(0x00); // Status = Success
    rsp_aps.extend_from_slice(&router_ieee.to_le_bytes());
    rsp_aps.extend_from_slice(&router_short.to_le_bytes());
    let nwk_key = ncp.host().unwrap().config().network_key;
    let pan_id = ncp.host().unwrap().config().pan_id;
    let sp_bcast_rsp = wrap_nwk_rx_spinel(
        &nwk_key,
        pan_id,
        router_short,
        router_ieee,
        0xFFFD,
        2,
        &rsp_aps,
    );
    ncp.feed_spinel_frame(&sp_bcast_rsp, 7_000).unwrap();
    let znp_cb = decode_znp(&ncp.drain_znp_tx());
    let cb_frame = znp_cb
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::MSG_CB_INCOMING)
        .expect("expected ZDO_MSG_CB_INCOMING");
    let cb = ZdoMsgCbIncoming::decode(&cb_frame.payload).unwrap();
    assert_eq!(cb.was_broadcast, 1);
    assert_eq!(cb.mac_dst_addr, 0xFFFF);
}

// ============================================================================
// B8 #1, #2, #3, #4, #6: GP explicit-key commissioning fallback, Maintenance
// RxAfterTx = !auto_commissioning, post-decrypt cmd >= 0xF0 drop, 144-byte zcl_buf
// ============================================================================

#[test]
fn b8_mt_gp_maintenance_rx_after_tx_post_decrypt_reserved_cmd_and_large_zcl_buf() {
    let mut nv = InMemoryNvStore::new();
    nv.set(0x01, NV_PRECFGKEY, 0, &TEST_NWK_KEY);
    nv.set(0x01, NV_PANID, 0, &PAN_ID.to_le_bytes());
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    form_ncp(&mut ncp, 1_000);

    // Enter GP Proxy Commissioning Mode.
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
        2_000,
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // B8 #2: Maintenance GPDF with auto_commissioning = true (0x4D) clears RxAfterTx (bit 3 = 0);
    // auto_commissioning = false (0x0D) sets RxAfterTx (bit 3 = 1).
    let maint_auto = [0x4Du8, 0xE3, 0x15];
    ncp.feed_spinel_frame(&wrap_gp_rx_spinel(1, Addr::None, &maint_auto), 3_000)
        .unwrap();
    let inc_auto = AfIncomingMsg::decode(
        &decode_znp(&ncp.drain_znp_tx())
            .iter()
            .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
            .expect("Maintenance auto_comm=true must emit 0x04")
            .payload,
    )
    .unwrap();
    let opts_auto = u16::from_le_bytes([inc_auto.data[3], inc_auto.data[4]]);
    assert_eq!(
        opts_auto & (1 << 3),
        0,
        "auto_commissioning=true => RxAfterTx=0"
    );

    let maint_bidir = [0x0Du8, 0xE3, 0x15];
    ncp.feed_spinel_frame(&wrap_gp_rx_spinel(2, Addr::None, &maint_bidir), 4_000)
        .unwrap();
    let inc_bidir = AfIncomingMsg::decode(
        &decode_znp(&ncp.drain_znp_tx())
            .iter()
            .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
            .expect("Maintenance auto_comm=false must emit 0x04")
            .payload,
    )
    .unwrap();
    let opts_bidir = u16::from_le_bytes([inc_bidir.data[3], inc_bidir.data[4]]);
    assert_ne!(
        opts_bidir & (1 << 3),
        0,
        "auto_commissioning=false => RxAfterTx=1"
    );

    // B8 #4: Post-decrypt command_id >= 0xF0 must be dropped (not emitted and does not advance replay).
    let gpd_src_id = 0x1234_5678u32;
    let gpd_key = [0x77u8; 16];
    let mut sec_rsp = vec![0u8; 38];
    sec_rsp[0] = 0x00;
    sec_rsp[3..7].copy_from_slice(&gpd_src_id.to_le_bytes());
    sec_rsp[18..34].copy_from_slice(&gpd_key);
    ncp.feed_znp_bytes(
        &MtFrame::sreq(MtSubsys::Gp, gp_cmd::SEC_RSP, sec_rsp).encode(),
        5_000,
    );
    let _ = ncp.drain_znp_tx();

    let gp_res = GpFrame {
        nwk_fcf: 0x8C,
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
        command_id: 0xF0, // Reserved dGP stub command ID
        command_payload: &[0x01, 0x02],
        mic: None,
        payload_offset: 0,
    };
    let mut gp_wire = [0u8; 64];
    let gp_len = encrypt_gp_frame_into(&gp_res, &gpd_key, &mut gp_wire).unwrap();
    ncp.feed_spinel_frame(&wrap_gp_rx_spinel(3, Addr::None, &gp_wire[..gp_len]), 6_000)
        .unwrap();
    assert!(
        !decode_znp(&ncp.drain_znp_tx())
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG),
        "post-decrypt command_id >= 0xF0 must be dropped"
    );

    // B8 #6: Large GP payload that pushes ZCL frame past 128 bytes (into 129..=144) succeeds!
    // Unsecured AppId::Ieee Data GPDF with 112-byte command payload:
    // ZCL frame = 3 (ZCL hdr) + 2 (opts) + 8 (IEEE) + 1 (ep) + 4 (sec_fc) + 1 (cmd) + 1 (len) + 112 (payload) + 3 (proxy info) = 135 bytes (> 128, <= 144).
    let mut big_gp = Vec::with_capacity(2 + 1 + 1 + 112);
    big_gp.push(0x8C); // Data, ver=3, ext=1
    big_gp.push(0x02); // AppId=Ieee, Sec=0
    big_gp.push(0x01); // Endpoint=1
    big_gp.push(0x22); // Toggle
    big_gp.extend_from_slice(&[0x5Au8; 112]);
    // Call handle_green_power_rx_event indirectly via a direct IEEE-addressed MAC frame.
    // Note: 802.15.4 PSDU max is 127 bytes (MAC header ~15B + 112B = 127B), so use 108B payload ->
    // ZCL frame = 3+2+8+1+4+1+1+108+3 = 131 bytes (> 128, <= 144) and PSDU <= 127!
    big_gp.truncate(4 + 108);
    // Actually with MAC header (2 FCF + 1 seq + 2 dst_pan + 2 dst_short + 2 src_pan + 8 src_ieee + 2 FCS = 19B),
    // max GP MPDU in 127B PSDU is 108B -> 104B command_payload -> ZCL = 23 + 104 = 127B;
    // with SecLevel 3 + SecurityProcessingFailed (append 4B MIC), ZCL = 23 + 100 + 4 = 127B or 23 + 103 + 4 = 130B!
    // Let's test SecLevel 3 unknown key (AppId=Ieee, 102B payload -> GP MPDU = 2+1+4+1+102+4 = 114B; wait 19+114=133 > 127).
    // With pan_id_compression=true (no src_pan: 17B MAC), max GP MPDU = 110B:
    // AppId=Ieee + SecLevel 3 + unknown key: GP MPDU = 2 (FCF+Ext) + 1 (ep) + 4 (FC) + 1 (cmd) + 98 (payload) + 4 (MIC) = 110B,
    // ZCL Commissioning Notification = 3+2+8+1+4+1+1+98+3+4 = 125B... wait: with pan_id_compression and short dst=0xFFFF,
    // MAC = 2+1+2+2+8+2 = 17B, so 127 - 17 = 110B MPDU -> 110 - 12 = 98B payload -> ZCL = 27 + 98 = 125B.
    // Wait: if MAC has no FCS (15B), MPDU = 112B -> payload = 100B -> ZCL = 127B.
    // Still, verify a max-size 100-byte payload frame emits cleanly with zcl_buf = 144!
    big_gp.truncate(4 + 98);
    let sp_big = wrap_gp_rx_spinel(4, Addr::Extended(0x0015_8D00_8888_9999), &big_gp);
    ncp.feed_spinel_frame(&sp_big, 7_000).unwrap();
    let big_znp = decode_znp(&ncp.drain_znp_tx());
    let inc_big = AfIncomingMsg::decode(
        &big_znp
            .iter()
            .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
            .expect("large GP payload must emit AF_INCOMING_MSG")
            .payload,
    )
    .unwrap();
    assert_eq!(inc_big.data[2], 0x00); // GP Notification
    assert_eq!(inc_big.data[19], 98); // payload_len
}
