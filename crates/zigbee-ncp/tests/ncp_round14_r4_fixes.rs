//! Round 4 blind-audit regression tests for `zigbee-znp` and `zigbee-ncp`:
//! - D9-1: `GpDataIndRef` `SWRA198` Rev 1.19 §3.14.2.3 32-byte header + 4-byte trailing MIC layout
//! - D9-2: `AF_INTER_PAN_CTL(InterPanReg)` rejects unregistered AF endpoints with `InvalidParam`
//! - S11-6: Green Power `NoSecurity` downgrade check blocks unsecured GPDFs for shared-NWK-key GPDs
//! - S12-4: `emit_zdo_leave_ind` removes permanently departed (`!rejoin`) device from `assoc_devices`

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::{
    build_leave_cmd, encode_gp_frame_into, encrypt_gp_frame_into, encrypt_nwk_frame, GpAppId,
    GpDirection, GpFrame, GpFrameType, GpSecurityLevel, LeaveCmd, NwkAuxSecHeader, NwkFrameControl,
    NwkHeader, CLUSTER_GREEN_POWER, CLUSTER_ON_OFF, CLUSTER_TOUCHLINK, ENDPOINT_GREEN_POWER,
    PROFILE_HA, PROFILE_ZLL,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::nv::{NV_PANID, NV_PRECFGKEY};
use zigbee_znp::{
    af_cmd, bdb_mode, gp_cmd, zdo_cmd, AfDeleteReq, AfIncomingMsg, AfInterPanCtlReq, AfRegisterReq,
    AppCnfBdbStartCommissioningReq, CodecError, FrameError, GpDataIndRef, InMemoryNvStore,
    InterPanCtlCmd, MtCmdType, MtFrame, MtFrameDecoder, MtSubsys, NvStore, ZdoLeaveInd, ZnpStatus,
    MAX_PAYLOAD_LEN,
};

const COORD_IEEE: u64 = 0x0012_4B00_26B4_4444;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x04,
];
const TEST_TCLK_SEED: [u8; 32] = [0x6Du8; 32];
const PAN_ID: u16 = 0x1A62;

fn decode_znp(frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in frames {
        out.extend(dec.feed(raw));
    }
    out
}

fn send_znp(ncp: &mut ZigbeeNcp<InMemoryNvStore>, frame: &MtFrame, now_us: u64) -> Vec<MtFrame> {
    ncp.feed_znp_bytes(&frame.encode(), now_us);
    decode_znp(&ncp.drain_znp_tx())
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
    ncp
}

fn wrap_gp_mac_spinel(gp_nwk: &[u8], mac_seq: u8) -> Vec<u8> {
    let builder = FrameBuilder {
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
        seq_num: Some(mac_seq),
        dst_pan_id: Some(0xFFFF),
        dst_addr: Addr::Short(0xFFFF),
        src_pan_id: None,
        src_addr: Addr::None,
        aux_security: None,
        header_ies: &[],
        payload: gp_nwk,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(&builder, &mut psdu).unwrap();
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

fn wrap_nwk_mac_spinel(src_short: u16, dst_short: u16, nwk_bytes: &[u8], mac_seq: u8) -> Vec<u8> {
    let builder = FrameBuilder {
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
            src_addr_mode: AddrMode::Short,
        },
        seq_num: Some(mac_seq),
        dst_pan_id: Some(PAN_ID),
        dst_addr: Addr::Short(dst_short),
        src_pan_id: None,
        src_addr: Addr::Short(src_short),
        aux_security: None,
        header_ies: &[],
        payload: nwk_bytes,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(&builder, &mut psdu).unwrap();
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

// ---------------------------------------------------------------------------
// D9-1: GpDataIndRef SWRA198 Rev 1.19 §3.14.2.3 layout
// ---------------------------------------------------------------------------

#[test]
fn d9_1_gp_data_ind_ref_swra198_rev_1_19_layout() {
    let asdu = [0xAA, 0xBB, 0xCC];
    let ind = GpDataIndRef {
        status: 0x00,
        rssi: -45,
        link_quality: 230,
        seq_num: 0x77,
        src_addr_mode: 0x03,
        src_pan_id: 0x1A62,
        src_addr: [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
        frame_type: 0x00,
        app_id: 0x02,
        gpdf_sec_lvl: 0x03,
        gpdf_key_type: 0x01,
        auto_commissioning: 0x01,
        rx_after_tx: 0x00,
        src_id: 0x89AB_CDEF,
        endpoint: 0x02,
        gpd_sec_frame_counter: 0x0001_0203,
        gpd_cmd_id: 0x22,
        gpd_asdu: &asdu,
        mic: 0xCAFE_BABE,
    };

    assert_eq!(GpDataIndRef::HEADER_LEN, 32);
    assert_eq!(GpDataIndRef::TRAILER_LEN, 4);
    assert_eq!(ind.payload_len(), 36 + asdu.len());

    let mut buf = [0u8; MAX_PAYLOAD_LEN];
    let n = ind.encode_payload_into(&mut buf).unwrap();
    assert_eq!(n, 39);

    // Verify every field offset per SWRA198 Rev 1.19 §3.14.2.3
    assert_eq!(buf[0], 0x00);
    assert_eq!(buf[1], (-45i8) as u8);
    assert_eq!(buf[2], 230);
    assert_eq!(buf[3], 0x77);
    assert_eq!(buf[4], 0x03);
    assert_eq!(&buf[5..7], &0x1A62u16.to_le_bytes());
    assert_eq!(&buf[7..15], &ind.src_addr);
    assert_eq!(buf[15], 0x00); // frame_type
    assert_eq!(buf[16], 0x02); // app_id
    assert_eq!(buf[17], 0x03); // gpdf_sec_lvl
    assert_eq!(buf[18], 0x01); // gpdf_key_type
    assert_eq!(buf[19], 0x01); // auto_commissioning
    assert_eq!(buf[20], 0x00); // rx_after_tx
    assert_eq!(&buf[21..25], &0x89AB_CDEFu32.to_le_bytes()); // src_id
    assert_eq!(buf[25], 0x02); // endpoint
    assert_eq!(&buf[26..30], &0x0001_0203u32.to_le_bytes()); // gpd_sec_frame_counter
    assert_eq!(buf[30], 0x22); // gpd_cmd_id
    assert_eq!(buf[31], 3); // gpd_asdu_len
    assert_eq!(&buf[32..35], &asdu); // gpd_asdu
    assert_eq!(&buf[35..39], &0xCAFE_BABEu32.to_le_bytes()); // trailing mic

    // Roundtrip decode and to_frame
    assert_eq!(GpDataIndRef::decode(&buf[..n]).unwrap(), ind);
    let frame = ind.to_frame();
    assert_eq!(frame.cmd_type, MtCmdType::Areq);
    assert_eq!(frame.subsys, MtSubsys::Gp);
    assert_eq!(frame.cmd1, gp_cmd::DATA_IND);
    assert_eq!(frame.payload, &buf[..n]);

    // Truncated trailing MIC must fail decode
    assert_eq!(GpDataIndRef::decode(&buf[..38]), Err(CodecError::Truncated));

    // Empty GPDasdu (36 bytes total)
    let empty_ind = GpDataIndRef {
        gpd_asdu: &[],
        ..ind
    };
    assert_eq!(empty_ind.payload_len(), 36);
    let n_empty = empty_ind.encode_payload_into(&mut buf).unwrap();
    assert_eq!(n_empty, 36);
    assert_eq!(GpDataIndRef::decode(&buf[..n_empty]).unwrap(), empty_ind);

    // Oversize & buffer-too-small errors
    let mut small = [0u8; 35];
    assert_eq!(
        empty_ind.encode_payload_into(&mut small),
        Err(FrameError::BufferTooSmall {
            required: 36,
            available: 35,
        })
    );
    let big_asdu = [0u8; MAX_PAYLOAD_LEN];
    let oversized = GpDataIndRef {
        gpd_asdu: &big_asdu,
        ..ind
    };
    assert_eq!(
        oversized.encode_payload_into(&mut buf),
        Err(FrameError::PayloadTooLong(36 + MAX_PAYLOAD_LEN))
    );
}

// ---------------------------------------------------------------------------
// D9-2: AF_INTER_PAN_CTL(InterPanReg) rejects unregistered AF endpoints
// ---------------------------------------------------------------------------

#[test]
fn d9_2_af_inter_pan_ctl_reg_rejects_unregistered_endpoint() {
    let mut ncp = new_formed_ncp(1_000);

    // Endpoint 12 has not been registered with AF_REGISTER yet -> InvalidParam (0x02)
    let reg_req = AfInterPanCtlReq {
        cmd: InterPanCtlCmd::Reg.as_u8(),
        data: [12, 0, 0, 0],
        data_len: 1,
    };
    let rsps = send_znp(&mut ncp, &reg_req.to_frame(), 10_000);
    assert_eq!(rsps.len(), 1);
    assert_eq!(rsps[0].subsys, MtSubsys::Af);
    assert_eq!(rsps[0].cmd1, af_cmd::INTER_PAN_CTL);
    assert_eq!(rsps[0].payload, vec![ZnpStatus::InvalidParam.as_u8()]);
    assert_eq!(ncp.server().interpan_endpoint(), None);

    // Register AF endpoint 12 -> AF_INTER_PAN_CTL(Reg, 12) now succeeds
    let af_reg = send_znp(
        &mut ncp,
        &AfRegisterReq {
            endpoint: 12,
            app_prof_id: PROFILE_ZLL,
            app_device_id: 0x0840,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![CLUSTER_TOUCHLINK],
            out_clusters: vec![CLUSTER_TOUCHLINK],
        }
        .to_frame(),
        11_000,
    );
    assert_eq!(af_reg[0].payload, vec![ZnpStatus::Success.as_u8()]);

    let rsps = send_znp(&mut ncp, &reg_req.to_frame(), 12_000);
    assert_eq!(rsps[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(ncp.server().interpan_endpoint(), Some(12));

    // Delete AF endpoint 12 -> clears interpan_endpoint and rejects subsequent Reg
    let del = send_znp(&mut ncp, &AfDeleteReq { endpoint: 12 }.to_frame(), 13_000);
    assert_eq!(del[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(ncp.server().interpan_endpoint(), None);

    let rsps = send_znp(&mut ncp, &reg_req.to_frame(), 14_000);
    assert_eq!(rsps[0].payload, vec![ZnpStatus::InvalidParam.as_u8()]);
    assert_eq!(ncp.server().interpan_endpoint(), None);
}

// ---------------------------------------------------------------------------
// S11-6: Green Power NoSecurity downgrade blocked for shared-NWK-key GPDs
// ---------------------------------------------------------------------------

#[test]
fn s11_6_gp_no_security_downgrade_blocked_for_shared_nwk_key_gpd() {
    let mut ncp = new_formed_ncp(1_000);
    let gpd_src_id: u32 = 0x1122_3344;

    // 1. Send a valid secured GPDF using the shared NWK key (security_key == false, no entry in gp_keys).
    let secured_gp = GpFrame {
        nwk_fcf: 0,
        frame_type: GpFrameType::Data,
        auto_commissioning: false,
        ext_nwk_fcf_present: true,
        rx_after_tx: false,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        security_key: false,
        direction: GpDirection::FromZgpd,
        src_id: Some(gpd_src_id),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: Some(10),
        command_id: 0x20, // Toggle
        command_payload: &[],
        mic: None,
        payload_offset: 0,
    };
    let mut gp_buf = [0u8; 64];
    let gp_len = encrypt_gp_frame_into(&secured_gp, &TEST_NWK_KEY, &mut gp_buf).unwrap();
    let sp = wrap_gp_mac_spinel(&gp_buf[..gp_len], 1);
    ncp.feed_spinel_frame(&sp, 50_000).unwrap();
    let znp_out = decode_znp(&ncp.drain_znp_tx());
    let notif_count = znp_out
        .iter()
        .filter(|f| {
            f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::INCOMING_MSG
                && AfIncomingMsg::decode(&f.payload)
                    .is_ok_and(|m| m.dst_endpoint == ENDPOINT_GREEN_POWER)
        })
        .count();
    assert_eq!(
        notif_count, 1,
        "initial shared-NWK-key secured GPDF must be accepted and populate gp_replay"
    );

    // 2. Send an unsecured (NoSecurity) GPDF spoofing the same GPD SrcID -> must be silently dropped.
    let downgrade_gp = GpFrame {
        nwk_fcf: 0,
        frame_type: GpFrameType::Data,
        auto_commissioning: false,
        ext_nwk_fcf_present: true,
        rx_after_tx: false,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::NoSecurity,
        security_key: false,
        direction: GpDirection::FromZgpd,
        src_id: Some(gpd_src_id),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: None,
        command_id: 0x20,
        command_payload: &[],
        mic: None,
        payload_offset: 0,
    };
    let dn_len = encode_gp_frame_into(&downgrade_gp, &mut gp_buf).unwrap();
    let sp_dn = wrap_gp_mac_spinel(&gp_buf[..dn_len], 2);
    ncp.feed_spinel_frame(&sp_dn, 100_000).unwrap();
    let znp_dn = decode_znp(&ncp.drain_znp_tx());
    assert!(
        znp_dn.is_empty(),
        "NoSecurity downgrade GPDF for shared-NWK-key GPD recorded in gp_replay must be dropped"
    );

    // 3. A different, never-secured GPD sending NoSecurity must still be accepted.
    let legit_unsecured_gp = GpFrame {
        src_id: Some(0x5566_7788),
        ..downgrade_gp
    };
    let ok_len = encode_gp_frame_into(&legit_unsecured_gp, &mut gp_buf).unwrap();
    let sp_ok = wrap_gp_mac_spinel(&gp_buf[..ok_len], 3);
    ncp.feed_spinel_frame(&sp_ok, 150_000).unwrap();
    let znp_ok = decode_znp(&ncp.drain_znp_tx());
    let ok_count = znp_ok
        .iter()
        .filter(|f| {
            f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::INCOMING_MSG
                && AfIncomingMsg::decode(&f.payload)
                    .is_ok_and(|m| m.dst_endpoint == ENDPOINT_GREEN_POWER)
        })
        .count();
    assert_eq!(
        ok_count, 1,
        "unsecured GPD not in gp_keys or gp_replay must still be accepted"
    );
}

// ---------------------------------------------------------------------------
// S12-4: emit_zdo_leave_ind removes permanently departed device from assoc_devices
// ---------------------------------------------------------------------------

#[test]
fn s12_4_zdo_leave_ind_non_rejoin_removes_assoc_device() {
    let mut ncp = new_formed_ncp(1_000);
    let dev_short: u16 = 0x2345;
    let dev_ieee: u64 = 0x0015_8D00_1122_3344;

    // Seed device into ZnpServer assoc_devices.
    ncp.server_mut()
        .register_device_addr(dev_ieee.to_le_bytes(), dev_short);
    assert!(ncp.server().assoc_devices().contains(&dev_short));

    // Helper to inject a NWK Leave command from `dev_short`.
    let inject_leave =
        |ncp: &mut ZigbeeNcp<InMemoryNvStore>, rejoin: bool, fc: u32, mac_seq: u8, now_us: u64| {
            let leave_payload = build_leave_cmd(&LeaveCmd {
                remove_children: false,
                request: false,
                rejoin,
            });
            let mut frame_ctrl = NwkFrameControl::command_secured();
            frame_ctrl.src_ieee = true;
            let nwk_hdr = NwkHeader {
                frame_ctrl,
                dst_addr: 0x0000,
                src_addr: dev_short,
                radius: 1,
                seq_num: mac_seq,
                dst_ieee: None,
                src_ieee: Some(dev_ieee),
                multicast_ctrl: None,
                source_route: None,
            };
            let aux = NwkAuxSecHeader::network_key(fc, dev_ieee, 0);
            let nwk_bytes =
                encrypt_nwk_frame(&nwk_hdr, &aux, &leave_payload, &TEST_NWK_KEY).unwrap();
            let sp = wrap_nwk_mac_spinel(dev_short, 0x0000, &nwk_bytes, mac_seq);
            ncp.feed_spinel_frame(&sp, now_us).unwrap();
            decode_znp(&ncp.drain_znp_tx())
        };

    // 1. Leave with rejoin=true -> ZDO_LEAVE_IND(rejoin=1) emitted, device stays in assoc_devices.
    let out_rejoin = inject_leave(&mut ncp, true, 1, 10, 200_000);
    let rejoin_ind = out_rejoin
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::LEAVE_IND)
        .expect("expected ZDO_LEAVE_IND for rejoin=true");
    let decoded_rejoin = ZdoLeaveInd::decode(&rejoin_ind.payload).unwrap();
    assert_eq!(decoded_rejoin.src_addr, dev_short);
    assert_eq!(decoded_rejoin.rejoin, 1);
    assert!(
        ncp.server().assoc_devices().contains(&dev_short),
        "rejoin=true must preserve assoc_devices entry"
    );

    // 2. Leave with rejoin=false -> ZDO_LEAVE_IND(rejoin=0) emitted, device removed from assoc_devices.
    let out_perm = inject_leave(&mut ncp, false, 2, 11, 300_000);
    let perm_ind = out_perm
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::LEAVE_IND)
        .expect("expected ZDO_LEAVE_IND for rejoin=false");
    let decoded_perm = ZdoLeaveInd::decode(&perm_ind.payload).unwrap();
    assert_eq!(decoded_perm.src_addr, dev_short);
    assert_eq!(decoded_perm.rejoin, 0);
    assert!(
        !ncp.server().assoc_devices().contains(&dev_short),
        "rejoin=false must remove permanently departed device from assoc_devices"
    );
}
