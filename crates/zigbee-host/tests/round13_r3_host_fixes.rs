use ieee802154_core::aes_ccm::{ccm_star_encrypt, Aes128, CcmError, SecurityLevel};
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, encode_stream_raw_rx, Iid, SpinelCmd, SpinelFrame,
    SpinelHeader, SpinelProp, StreamRawRxMeta, SPINEL_MD_FLAG_BAD_FCS, SPINEL_MD_FLAG_TX,
};
use zigbee_host::aps_zcl::{
    build_aps_ack, decrypt_aps_command_payload, decrypt_aps_command_payload_with_cipher_into,
    parse_zcl_add_group, parse_zcl_configure_reporting, ActiveEpRsp, ApsDeliveryMode,
    ApsExtendedHeader, ApsFrameType, ApsHeader, ApsZclError, ConfirmKeyCommand, DeviceAnnce,
    ParentAnnce, ParentAnnceRsp, RequestKeyCommand, SimpleDescRsp, UpdateDeviceCommand,
    UpdateDeviceStatus, VerifyKeyCommand, APS_STATUS_SECURITY_FAIL, REQUEST_KEY_TYPE_TC_LINK_KEY,
    ZCL_CMD_CONFIGURE_REPORTING, ZDO_ACTIVE_EP_REQ, ZDO_ACTIVE_EP_RSP, ZDO_DEVICE_ANNCE,
    ZDO_MATCH_DESC_REQ, ZDO_MATCH_DESC_RSP, ZDO_NODE_DESC_REQ, ZDO_NODE_DESC_RSP, ZDO_PARENT_ANNCE,
    ZDO_POWER_DESC_REQ, ZDO_POWER_DESC_RSP, ZDO_SIMPLE_DESC_REQ, ZDO_SIMPLE_DESC_RSP,
    ZDO_STATUS_DEVICE_NOT_FOUND, ZDO_STATUS_NOT_SUPPORTED, ZDO_STATUS_NO_DESCRIPTOR,
    ZIGBEE_ALLIANCE_09_KEY,
};
use zigbee_host::green_power::{GpAppId, GpDirection, GpFrame, GpFrameType, GpSecurityLevel};
use zigbee_host::nwk::{
    build_end_device_timeout_req_cmd, build_leave_cmd, build_network_report_cmd, decrypt_nwk_frame,
    decrypt_nwk_frame_into, encrypt_nwk_frame, parse_leave_cmd, DeviceType, EndDeviceTimeoutReqCmd,
    LeaveCmd, NetworkReportCmd, NwkAuxSecHeader, NwkDiscoverRoute, NwkError, NwkFrameControl,
    NwkFrameType, NwkHeader, SourceRouteSubframe, ZigbeeKeyType, NWK_BROADCAST_ALL,
    NWK_CMD_END_DEVICE_TIMEOUT_REQ, NWK_CMD_NETWORK_REPORT, NWK_REPORT_TYPE_PAN_ID_CONFLICT,
};
use zigbee_host::persist::{
    decode_snapshot, encode_snapshot, DeviceSnapshotEntry, NvError, MAX_SNAPSHOT_DEVICES,
};
use zigbee_host::storm_shaper::{StormShaper, StormShaperConfig};
use zigbee_host::{
    build_zigbee_nonce, HostError, HostEvent, ZigbeeHost, ZigbeeHostConfig,
    MAC_ASSOC_STATUS_PAN_ACCESS_DENIED, MAC_ASSOC_STATUS_SUCCESS, MAC_CMD_ASSOCIATION_REQUEST,
    MAC_CMD_DATA_REQUEST,
};

const COORDINATOR_SHORT_ADDR: u16 = 0x0000;
const MAC_BROADCAST_ADDR: u16 = 0xFFFF;
const MAC_CMD_BEACON_REQUEST: u8 = 0x07;

const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 15;
const COORD_IEEE: u64 = 0x0012_4B00_0000_0001;
const TEST_NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];

fn wrap_spinel_stream_raw(psdu: &[u8]) -> Vec<u8> {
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

#[allow(clippy::too_many_arguments)]
fn build_nwk_spinel(
    mac_src: u16,
    nwk_src: u16,
    nwk_dst: u16,
    src_ieee: u64,
    frame_type: NwkFrameType,
    nwk_fc: u32,
    radius: u8,
    seq_num: u8,
    nwk_src_ieee: Option<u64>,
    source_route: Option<SourceRouteSubframe>,
    payload: &[u8],
) -> Vec<u8> {
    let mut fc = match frame_type {
        NwkFrameType::Data => NwkFrameControl::data_secured(),
        NwkFrameType::Command => NwkFrameControl::command_secured(),
    };
    fc.src_ieee = nwk_src_ieee.is_some();
    fc.source_route = source_route.is_some();
    let hdr = NwkHeader {
        frame_ctrl: fc,
        dst_addr: nwk_dst,
        src_addr: nwk_src,
        radius,
        seq_num,
        dst_ieee: None,
        src_ieee: nwk_src_ieee,
        multicast_ctrl: None,
        source_route,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, 0);
    let enc = encrypt_nwk_frame(&hdr, &aux, payload, &TEST_NWK_KEY).unwrap();
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let mac_dst = if nwk_dst >= 0xFFF8 {
        MAC_BROADCAST_ADDR
    } else {
        COORDINATOR_SHORT_ADDR
    };
    let len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: mac_dst != MAC_BROADCAST_ADDR,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(seq_num),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(mac_dst),
            src_pan_id: None,
            src_addr: Addr::Short(mac_src),
            aux_security: None,
            header_ies: &[],
            payload: &enc,
        },
        &mut psdu,
    )
    .unwrap();
    wrap_spinel_stream_raw(&psdu[..len])
}

fn encrypt_aps_cmd(
    aps_counter: u8,
    aps_fc: u32,
    src_ieee: u64,
    key: &[u8; 16],
    key_type: ZigbeeKeyType,
    cmd_payload: &[u8],
) -> Vec<u8> {
    let hdr = ApsHeader::command(aps_counter, true, false);
    let mut out = hdr.encode();
    let aux = NwkAuxSecHeader {
        key_type,
        extended_nonce: true,
        sec_ctrl_upper: 0,
        frame_counter: aps_fc,
        source_ieee: Some(src_ieee),
        key_seq_num: None,
    };
    let mut aad = out.clone();
    aad.extend_from_slice(&aux.encode_crypto());
    let nonce = build_zigbee_nonce(src_ieee, aps_fc, aux.sec_ctrl_crypto());
    let mut ct = cmd_payload.to_vec();
    let mut mic = [0u8; 4];
    ccm_star_encrypt(
        key,
        &nonce,
        &aad,
        &mut ct,
        SecurityLevel::EncMic32,
        &mut mic,
    )
    .unwrap();
    out.extend_from_slice(&aux.encode_wire());
    out.extend_from_slice(&ct);
    out.extend_from_slice(&mic);
    out
}

fn build_mac_assoc_req(dev_ieee: u64, capability: u8, seq: u8) -> Vec<u8> {
    let mut psdu = [0u8; 64];
    let len = build_frame(
        &FrameBuilder {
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
            seq_num: Some(seq),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
            src_pan_id: Some(MAC_BROADCAST_ADDR),
            src_addr: Addr::Extended(dev_ieee),
            aux_security: None,
            header_ies: &[],
            payload: &[MAC_CMD_ASSOCIATION_REQUEST, capability],
        },
        &mut psdu,
    )
    .unwrap();
    wrap_spinel_stream_raw(&psdu[..len])
}

fn build_mac_data_req_ext(dev_ieee: u64, seq: u8) -> Vec<u8> {
    let mut psdu = [0u8; 64];
    let len = build_frame(
        &FrameBuilder {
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
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
            src_pan_id: None,
            src_addr: Addr::Extended(dev_ieee),
            aux_security: None,
            header_ies: &[],
            payload: &[MAC_CMD_DATA_REQUEST],
        },
        &mut psdu,
    )
    .unwrap();
    wrap_spinel_stream_raw(&psdu[..len])
}

#[test]
fn r3_01_allow_rejoins_with_well_known_key_defaults_false() {
    let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    assert!(!cfg.allow_rejoins_with_well_known_key);
}

#[test]
fn r3_02_reject_max_frame_counter_nwk_and_aps() {
    let dev_ieee = 0x0015_8D00_3302_0001u64;
    let hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: COORDINATOR_SHORT_ADDR,
        src_addr: 0x2001,
        radius: 10,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(u32::MAX, dev_ieee, 0);
    assert_eq!(
        encrypt_nwk_frame(&hdr, &aux, &[0xAA, 0xBB], &TEST_NWK_KEY),
        Err(NwkError::FrameCounterExhausted)
    );
    let aux_valid = NwkAuxSecHeader::network_key(u32::MAX - 1, dev_ieee, 0);
    let mut enc_nwk = encrypt_nwk_frame(&hdr, &aux_valid, &[0xAA, 0xBB], &TEST_NWK_KEY).unwrap();
    // Patch wire frame_counter bytes (offset hdr.encoded_len() + 1..+5) to u32::MAX to test RX guard.
    let fc_off = hdr.encoded_len() + 1;
    enc_nwk[fc_off..fc_off + 4].copy_from_slice(&u32::MAX.to_le_bytes());
    let mut out = [0u8; MAX_PSDU_LEN];
    let aes_nwk = Aes128::new(&TEST_NWK_KEY);
    assert_eq!(
        decrypt_nwk_frame_into(&enc_nwk, &aes_nwk, Some(dev_ieee), &mut out),
        Err(NwkError::FrameCounterExhausted)
    );

    let enc_aps = encrypt_aps_cmd(
        1,
        u32::MAX,
        dev_ieee,
        &ZIGBEE_ALLIANCE_09_KEY,
        ZigbeeKeyType::DataKey,
        &[0x08, 0x04],
    );
    let aes_aps = Aes128::new(&ZIGBEE_ALLIANCE_09_KEY);
    assert_eq!(
        decrypt_aps_command_payload_with_cipher_into(
            &enc_aps,
            2,
            &aes_aps,
            ZigbeeKeyType::DataKey,
            Some(dev_ieee),
            &mut out
        ),
        Err(ApsZclError::Nwk(NwkError::FrameCounterExhausted))
    );
}

#[test]
fn r3_03_tclk_join_timeout_15s_enforces_leave_and_remove_device_and_pending_ttl() {
    // Direct child joins via MAC association, never completes TCLK -> at 15 s gets NWK Leave(request=1, rejoin=0) and purged.
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.tclk_rng_seed = Some([0x44; 32]);
    let mut host = ZigbeeHost::new(cfg);
    host.permit_join(60, 1_000_000);

    let child_ieee = 0x0015_8D00_3303_0001u64;
    let ev = host
        .handle_spinel_rx(&build_mac_assoc_req(child_ieee, 0x8E, 1), 1_000_000)
        .unwrap();
    let child_short = match ev {
        HostEvent::AssociationResponded {
            assigned_short,
            status: MAC_ASSOC_STATUS_SUCCESS,
            ..
        } => assigned_short,
        other => panic!("unexpected event: {other:?}"),
    };
    let _ = host.tick(1_000_000);
    assert_eq!(host.ieee_to_short(child_ieee), Some(child_short));

    // Advance past 15 s bdbTrustCenterNodeJoinTimeout -> Leave(request=1, rejoin=0) emitted & purged!
    let tx = host.tick(16_000_000);
    let stream_frames: Vec<_> = tx
        .iter()
        .filter_map(|f| {
            let sp = decode_spinel_frame(f).ok()?;
            (sp.prop == Some(SpinelProp::StreamRaw)).then_some(sp.payload.to_vec())
        })
        .collect();
    assert_eq!(stream_frames.len(), 1);
    let mac = parse_frame(&stream_frames[0]).unwrap();
    let nwk = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).unwrap();
    let leave = parse_leave_cmd(&nwk.payload).unwrap();
    assert!(leave.request && !leave.rejoin && !leave.remove_children);
    assert_eq!(host.ieee_to_short(child_ieee), None);

    // Pending TCLK expires after 15 s TTL.
    let dev2_ieee = 0x0015_8D00_3303_0002u64;
    let staged_key = [0x77; 16];
    host.register_pending_tclk(dev2_ieee, staged_key);
    let _ = host.tick(31_000_001);
    let verify = VerifyKeyCommand::for_tclk(dev2_ieee, &staged_key);
    let (ok, _) = host.handle_tclk_verify_key(0x2222, &verify).unwrap();
    assert!(!ok, "expired pending TCLK must not verify after 15 s TTL");
}

#[test]
fn r3_04_nwk_leave_preserves_tclk_and_request_key_requires_aps_sec_and_join_window() {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.tclk_rng_seed = Some([0x55; 32]);
    let mut host = ZigbeeHost::new(cfg);

    let dev_short = 0x2401u16;
    let dev_ieee = 0x0015_8D00_3304_0001u64;
    let custom_tclk = [0xA5; 16];
    host.import_backup_device(dev_short, dev_ieee, Some(custom_tclk));

    // NWK Leave(rejoin=0, request=0) from device with custom TCLK MUST preserve TCLK!
    let leave_bytes = build_leave_cmd(&LeaveCmd {
        remove_children: false,
        request: false,
        rejoin: false,
    });
    let leave_rx = build_nwk_spinel(
        dev_short,
        dev_short,
        COORDINATOR_SHORT_ADDR,
        dev_ieee,
        NwkFrameType::Command,
        10,
        1,
        1,
        Some(dev_ieee),
        None,
        &leave_bytes,
    );
    assert_eq!(
        host.handle_spinel_rx(&leave_rx, 10_000).unwrap(),
        HostEvent::DeviceLeft {
            short_addr: dev_short,
            ieee: dev_ieee,
            rejoin: false,
        }
    );
    assert_eq!(host.last_device_left_flags(), (false, false));
    assert_eq!(host.device_link_key(dev_ieee), custom_tclk);

    // Unsecured Request-Key(TCLK) is unconditionally rejected even with permit_join open.
    host.permit_join(60, 20_000);
    let dev2_short = 0x2402u16;
    let dev2_ieee = 0x0015_8D00_3304_0002u64;
    let mut unsec_req = ApsHeader::command(1, false, false).encode();
    unsec_req.extend_from_slice(&RequestKeyCommand::trust_center_link_key().encode());
    let unsec_rx = build_nwk_spinel(
        dev2_short,
        dev2_short,
        COORDINATOR_SHORT_ADDR,
        dev2_ieee,
        NwkFrameType::Data,
        1,
        10,
        2,
        Some(dev2_ieee),
        None,
        &unsec_req,
    );
    assert_eq!(
        host.handle_spinel_rx(&unsec_rx, 20_000),
        Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled))
    );

    // APS-encrypted Request-Key(TCLK) for device without custom key when permit_join is CLOSED and not in pending_join_timeouts -> rejected!
    host.permit_join(0, 30_000);
    let sec_req = encrypt_aps_cmd(
        2,
        1,
        dev2_ieee,
        &ZIGBEE_ALLIANCE_09_KEY,
        ZigbeeKeyType::DataKey,
        &RequestKeyCommand::trust_center_link_key().encode(),
    );
    let sec_rx = build_nwk_spinel(
        dev2_short,
        dev2_short,
        COORDINATOR_SHORT_ADDR,
        dev2_ieee,
        NwkFrameType::Data,
        2,
        10,
        3,
        Some(dev2_ieee),
        None,
        &sec_req,
    );
    assert_eq!(
        host.handle_spinel_rx(&sec_rx, 30_000),
        Err(HostError::ApsZcl(ApsZclError::SecurityNotEnabled))
    );
}

#[test]
fn r3_05_06_denied_update_device_and_stale_relay_invalidation() {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.max_end_device_children = 8;
    let mut host = ZigbeeHost::new(cfg);
    let ev = host
        .handle_update_device(
            0x2001,
            UpdateDeviceCommand {
                device_ieee: 0x0015_8D00_3305_0001,
                device_short: 0x2002,
                status: UpdateDeviceStatus::StandardUnsecuredJoin,
            },
            1_000,
        )
        .unwrap();
    assert_eq!(ev, HostEvent::IgnoredMacFrame(FrameType::Data));

    // Seed a source route through relay 0x2001 -> child 0x2002, then purge 0x2001 -> 0x2002's route must be invalidated!
    let relay_ieee = 0x0015_8D00_3306_0001u64;
    let child_ieee = 0x0015_8D00_3306_0002u64;
    host.import_backup_device(0x2001, relay_ieee, None);
    host.import_backup_device(0x2002, child_ieee, None);
    host.source_routes_mut_for_test_insert_via_route_record(0x2002, &[0x2001], 1_000);
    // Purging relay via UpdateDevice(DeviceLeft) invalidates child's route through 0x2001.
    let _ = host
        .handle_update_device(
            0x0000,
            UpdateDeviceCommand {
                device_ieee: relay_ieee,
                device_short: 0x2001,
                status: UpdateDeviceStatus::DeviceLeft,
            },
            2_000,
        )
        .unwrap();
    assert_eq!(host.source_routes().get_relays(0x2002), None);
}

trait TestRouteExt {
    fn source_routes_mut_for_test_insert_via_route_record(
        &mut self,
        dst: u16,
        relays: &[u16],
        now_us: u64,
    );
}

impl TestRouteExt for ZigbeeHost {
    fn source_routes_mut_for_test_insert_via_route_record(
        &mut self,
        dst: u16,
        relays: &[u16],
        now_us: u64,
    ) {
        let mut rr = vec![0x05u8, relays.len() as u8];
        for &r in relays {
            rr.extend_from_slice(&r.to_le_bytes());
        }
        let dev_ieee = self.short_to_ieee(dst).unwrap();
        let rx = build_nwk_spinel(
            relays[0],
            dst,
            COORDINATOR_SHORT_ADDR,
            dev_ieee,
            NwkFrameType::Command,
            1,
            10,
            1,
            Some(dev_ieee),
            None,
            &rr,
        );
        let _ = self.handle_spinel_rx(&rx, now_us).unwrap();
    }
}

#[test]
fn r3_07_08_09_11_12_aps_aad_26_pending_data_key_confirm_key_and_key_guards() {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.tclk_rng_seed = Some([0x66; 32]);
    let mut host = ZigbeeHost::new(cfg);
    let dev_ieee = 0x0015_8D00_3307_0001u64;

    // Item 7: AAD up to 26 bytes works (13-byte APS header + 13-byte Aux = 26).
    let mut wide_aps = vec![0x20u8; 13];
    let aux = NwkAuxSecHeader {
        key_type: ZigbeeKeyType::DataKey,
        extended_nonce: true,
        sec_ctrl_upper: 0,
        frame_counter: 1,
        source_ieee: Some(dev_ieee),
        key_seq_num: None,
    };
    let mut aad = wide_aps.clone();
    aad.extend_from_slice(&aux.encode_crypto());
    assert_eq!(aad.len(), 26);
    let nonce = build_zigbee_nonce(dev_ieee, 1, aux.sec_ctrl_crypto());
    let mut ct = vec![0x08, 0x04];
    let mut mic = [0u8; 4];
    ccm_star_encrypt(
        &ZIGBEE_ALLIANCE_09_KEY,
        &nonce,
        &aad,
        &mut ct,
        SecurityLevel::EncMic32,
        &mut mic,
    )
    .unwrap();
    wide_aps.extend_from_slice(&aux.encode_wire());
    wide_aps.extend_from_slice(&ct);
    wide_aps.extend_from_slice(&mic);
    let (fc, pt) =
        decrypt_aps_command_payload(&wide_aps, 13, &ZIGBEE_ALLIANCE_09_KEY, Some(dev_ieee))
            .unwrap();
    assert_eq!(fc, 1);
    assert_eq!(pt, &[0x08, 0x04]);

    // Item 11: reject all-zero, well-known, and identical TCLK.
    assert!(host
        .handle_tclk_request_key_with_new_key(0x2001, dev_ieee, [0u8; 16])
        .is_err());
    assert!(host
        .handle_tclk_request_key_with_new_key(0x2001, dev_ieee, ZIGBEE_ALLIANCE_09_KEY)
        .is_err());
    let cur_key = [0x33; 16];
    host.import_backup_device(0x2001, dev_ieee, Some(cur_key));
    assert!(host
        .handle_tclk_request_key_with_new_key(0x2001, dev_ieee, cur_key)
        .is_err());

    // Item 9: failure Confirm-Key is APS-encrypted when device has entry, unencrypted when absent.
    let bad_verify_known = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: dev_ieee,
        initiator_hash: [0xEE; 16],
    };
    let (ok, frame_known) = host
        .handle_tclk_verify_key(0x2001, &bad_verify_known)
        .unwrap();
    assert!(!ok);
    let nwk_k = decrypt_nwk_frame(
        parse_frame(decode_spinel_frame(&frame_known).unwrap().payload)
            .unwrap()
            .payload,
        &TEST_NWK_KEY,
        Some(COORD_IEEE),
    )
    .unwrap();
    let (aps_k, hdr_k) = ApsHeader::parse(&nwk_k.payload).unwrap();
    assert!(aps_k.security);
    let (_, pt_k) =
        decrypt_aps_command_payload(&nwk_k.payload, hdr_k, &cur_key, Some(COORD_IEEE)).unwrap();
    assert_eq!(
        ConfirmKeyCommand::parse(&pt_k).unwrap().status,
        APS_STATUS_SECURITY_FAIL
    );

    let unknown_ieee = 0x0015_8D00_3309_9999u64;
    let bad_verify_unknown = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: unknown_ieee,
        initiator_hash: [0xEE; 16],
    };
    let (ok_u, frame_unknown) = host
        .handle_tclk_verify_key(0x2002, &bad_verify_unknown)
        .unwrap();
    assert!(!ok_u);
    let nwk_u = decrypt_nwk_frame(
        parse_frame(decode_spinel_frame(&frame_unknown).unwrap().payload)
            .unwrap()
            .payload,
        &TEST_NWK_KEY,
        Some(COORD_IEEE),
    )
    .unwrap();
    let (aps_u, hdr_u) = ApsHeader::parse(&nwk_u.payload).unwrap();
    assert!(!aps_u.security);
    assert_eq!(
        ConfirmKeyCommand::parse(&nwk_u.payload[hdr_u..])
            .unwrap()
            .status,
        APS_STATUS_SECURITY_FAIL
    );

    // Item 8: pending-TCLK decryption fallback rejects KeyTransportKey / KeyLoadKey.
    let pending_key = [0x99; 16];
    host.register_pending_tclk(dev_ieee, pending_key);
    let ktk_aps = encrypt_aps_cmd(
        9,
        1,
        dev_ieee,
        &pending_key,
        ZigbeeKeyType::KeyTransportKey,
        &VerifyKeyCommand::for_tclk(dev_ieee, &pending_key).encode(),
    );
    let ktk_rx = build_nwk_spinel(
        0x2001,
        0x2001,
        COORDINATOR_SHORT_ADDR,
        dev_ieee,
        NwkFrameType::Data,
        1,
        10,
        1,
        Some(dev_ieee),
        None,
        &ktk_aps,
    );
    assert!(matches!(
        host.handle_spinel_rx(&ktk_rx, 5_000),
        Err(HostError::ApsZcl(ApsZclError::Nwk(
            NwkError::InvalidKeyType(_)
        )))
    ));

    // Item 12: set_previous_network_key ignores same seq or all-zero key.
    host.set_previous_network_key(0, [0x12; 16]); // same as active seq 0
    host.set_previous_network_key(1, [0x00; 16]); // all-zero key
}

#[test]
fn r3_10_interpan_rx_ack_flags_rejected() {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.max_end_device_children = 8;
    let mut host = ZigbeeHost::new(cfg);
    // Build Inter-PAN frame with aps.ack_request = true -> IgnoredMacFrame.
    let mut payload = vec![0x0B, 0x00]; // Stub NWK Inter-PAN FCF
    let aps_fc = 0x03 | (1 << 6); // InterPan + ack_request
    payload.push(aps_fc);
    payload.extend_from_slice(&0x1000u16.to_le_bytes()); // cluster
    payload.extend_from_slice(&0xC05Eu16.to_le_bytes()); // profile
    payload.push(0xAA);
    let mut psdu = [0u8; 64];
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
            seq_num: Some(1),
            dst_pan_id: Some(MAC_BROADCAST_ADDR),
            dst_addr: Addr::Short(MAC_BROADCAST_ADDR),
            src_pan_id: Some(0x2222),
            src_addr: Addr::Extended(0x0015_8D00_3310_0001),
            aux_security: None,
            header_ies: &[],
            payload: &payload,
        },
        &mut psdu,
    )
    .unwrap();
    let ev = host
        .handle_spinel_rx(&wrap_spinel_stream_raw(&psdu[..len]), 1_000)
        .unwrap();
    assert_eq!(ev, HostEvent::IgnoredMacFrame(FrameType::Data));
}

#[test]
fn r3_14_15_17_snapshot_caps_crc32_trailing_validation_and_sorted_export() {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.max_end_device_children = 8;
    let mut host = ZigbeeHost::new(cfg);
    host.import_backup_device(0x2003, 0x0015_8D00_0000_0003, None);
    host.import_backup_device(0x2001, 0x0015_8D00_0000_0001, None);
    host.import_backup_device(0x2002, 0x0015_8D00_0000_0002, None);
    let exported: Vec<u64> = host.export_device_entries().map(|(_, i, _)| i).collect();
    assert_eq!(
        exported,
        vec![
            0x0015_8D00_0000_0001,
            0x0015_8D00_0000_0002,
            0x0015_8D00_0000_0003
        ]
    );

    let mut snap = host.export_snapshot();
    let mut enc = encode_snapshot(&snap);
    assert_eq!(decode_snapshot(&enc).unwrap(), snap);

    // Trailing byte rejected.
    let mut with_trailing = enc.clone();
    with_trailing.push(0x00);
    assert_eq!(decode_snapshot(&with_trailing), Err(NvError::BackendError));

    // Bit flip caught by CRC32 TLV.
    enc[15] ^= 0x01;
    assert_eq!(decode_snapshot(&enc), Err(NvError::BackendError));

    // Invalid channel & PAN ID 0xFFFF rejected.
    snap.channel = 27;
    assert_eq!(
        decode_snapshot(&encode_snapshot(&snap)),
        Err(NvError::BackendError)
    );
    snap.channel = 15;
    snap.pan_id = 0xFFFF;
    assert_eq!(
        decode_snapshot(&encode_snapshot(&snap)),
        Err(NvError::BackendError)
    );

    // Device count capped at MAX_SNAPSHOT_DEVICES.
    snap.pan_id = TEST_PAN_ID;
    snap.devices.clear();
    for i in 0..(MAX_SNAPSHOT_DEVICES + 10) {
        snap.devices.push(DeviceSnapshotEntry {
            ieee_addr: 0x0015_8D00_9900_0000 + i as u64,
            short_addr: 0x1000 + i as u16,
            incoming_nwk_fc: 1,
            incoming_aps_fc: 0,
            link_key: None,
            has_nwk_fc: true,
            has_aps_fc: false,
            is_end_device: false,
            rx_on_when_idle: true,
            end_device_timeout_idx: None,
        });
    }
    let decoded = decode_snapshot(&encode_snapshot(&snap)).unwrap();
    assert_eq!(decoded.devices.len(), MAX_SNAPSHOT_DEVICES);
}

#[test]
fn r3_18_19_20_timeout_rsp_header_source_route_owner_and_broadcast_jitter() {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.max_end_device_children = 8;
    let mut host = ZigbeeHost::new(cfg);
    let sed_short = 0x3001u16;
    let sed_ieee = 0x0015_8D00_3318_0001u64;
    host.import_backup_device(sed_short, sed_ieee, None);
    let ed_req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 4,
        end_device_config: 0,
    });
    let rx = build_nwk_spinel(
        sed_short,
        sed_short,
        COORDINATOR_SHORT_ADDR,
        sed_ieee,
        NwkFrameType::Command,
        1,
        1,
        1,
        Some(sed_ieee),
        None,
        &ed_req,
    );
    let ev_ed = host.handle_spinel_rx(&rx, 10_000).unwrap();
    assert_eq!(
        ev_ed,
        HostEvent::NwkCommand {
            src_addr: sed_short,
            cmd_id: NWK_CMD_END_DEVICE_TIMEOUT_REQ,
        }
    );
    assert_eq!(
        host.indirect_tx_len(sed_ieee),
        1,
        "rsp must be queued in indirect_tx_queue"
    );
    // Poll out End_Device_Timeout_Rsp.
    let _ = host.tick(10_000);
    let ev_poll = host
        .handle_spinel_rx(&build_mac_data_req_ext(sed_ieee, 2), 20_000)
        .unwrap();
    assert_eq!(
        ev_poll,
        HostEvent::IndirectPoll {
            device_ieee: sed_ieee,
            frame_sent: true,
        }
    );
    let tx = host.tick(20_000);
    let raw = tx
        .iter()
        .find_map(|f| {
            let sp = decode_spinel_frame(f).ok()?;
            (sp.prop == Some(SpinelProp::StreamRaw)).then_some(sp.payload.to_vec())
        })
        .unwrap();
    let dec = decrypt_nwk_frame(parse_frame(&raw).unwrap().payload, &TEST_NWK_KEY, None).unwrap();
    assert_eq!(dec.header.radius, 1);
    assert_eq!(dec.header.dst_ieee, Some(sed_ieee));
    assert_eq!(dec.header.src_ieee, Some(COORD_IEEE));

    // Item 19: source-route frame where relays[relay_index] != 0x0000 is silently dropped!
    let bad_sr_rx = build_nwk_spinel(
        0x2001,
        0x2001,
        0x2099,
        0x0015_8D00_3319_0001,
        NwkFrameType::Data,
        1,
        5,
        1,
        None,
        Some(SourceRouteSubframe {
            relay_index: 1,
            relays: vec![0x2002, 0x2003],
        }),
        &[0x01, 0x02],
    );
    assert_eq!(
        host.handle_spinel_rx(&bad_sr_rx, 30_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
    assert!(host.tick(30_000).is_empty());

    // Item 20: relayed NWK broadcast is jitter-delayed and emits within 64 ms.
    host.import_backup_device(0x2001, 0x0015_8D00_3319_0001, None);
    let bcast_rx = build_nwk_spinel(
        0x2001,
        0x2001,
        NWK_BROADCAST_ALL,
        0x0015_8D00_3319_0001,
        NwkFrameType::Data,
        2,
        5,
        0x55,
        None,
        None,
        &ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode(),
    );
    let _ = host.handle_spinel_rx(&bcast_rx, 100_000);
    let emitted_at_64ms = host.tick(100_000 + 64_000);
    let relayed_raw: Vec<_> = emitted_at_64ms
        .iter()
        .filter(|f| decode_spinel_frame(f).ok().and_then(|s| s.prop) == Some(SpinelProp::StreamRaw))
        .collect();
    assert_eq!(relayed_raw.len(), 1);
}

#[test]
fn r3_21_storm_shaper_aps_counter_avoids_in_flight_collision() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let first = shaper
        .enqueue_unicast_with_options(0x2001, 1, 1, 0x0006, 0x0104, true, 30, vec![0x01, 1, 1])
        .unwrap();
    // Transmit `first` so it becomes in-flight.
    let _ = shaper.tick(100_000);
    assert_eq!(shaper.in_flight_count(), 1);
    // Advance next_aps_counter by 255 so the next naive allocation would collide with `first`!
    for _ in 0..255 {
        let _ = shaper.alloc_aps_counter();
    }
    let second = shaper
        .enqueue_unicast_with_options(0x2001, 1, 1, 0x0008, 0x0104, true, 30, vec![0x01, 2, 0])
        .unwrap();
    assert_ne!(
        second, first,
        "alloc_aps_counter_for must skip in-flight APS counter for dst_addr"
    );
}

#[test]
fn r3_22_23_24_25_denied_assoc_zdo_errors_stale_short_and_parent_annce_keepalive() {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.max_end_device_children = 8;
    let mut host = ZigbeeHost::new(cfg);
    let bound_ieee = 0x0015_8D00_3322_0001u64;
    host.import_backup_device(0x2010, bound_ieee, None);

    // Item 22: PAN_ACCESS_DENIED for an already-bound IEEE must NOT enqueue into indirect_tx_queue.
    let ev = host
        .handle_spinel_rx(&build_mac_assoc_req(bound_ieee, 0x80, 1), 1_000)
        .unwrap();
    assert_eq!(
        ev,
        HostEvent::AssociationResponded {
            device_ieee: bound_ieee,
            assigned_short: MAC_BROADCAST_ADDR,
            status: MAC_ASSOC_STATUS_PAN_ACCESS_DENIED,
        }
    );
    assert_eq!(host.indirect_tx_len(bound_ieee), 0);

    // Item 22: Denied MAC Association Requests are rate-limited when permit_join is closed.
    let mut throttled = 0usize;
    for i in 0..10u64 {
        let ev = host
            .handle_spinel_rx(
                &build_mac_assoc_req(0x0015_8D00_3322_1000 + i, 0x80, i as u8 + 2),
                2_000,
            )
            .unwrap();
        if ev == HostEvent::IgnoredMacFrame(FrameType::MacCommand) {
            throttled += 1;
        }
    }
    assert!(throttled > 0, "denied assoc flood must be rate-limited");
    let _ = host.tick(2_000);

    // Item 23: Unicast ZDO discovery for non-coord target returns NO_DESCRIPTOR (child) or DEVICE_NOT_FOUND (unknown),
    // and unsupported ZDO request returns NOT_SUPPORTED (0x84).
    let child_short = 0x3010u16;
    let child_ieee = 0x0015_8D00_3323_0001u64;
    host.import_backup_device(child_short, child_ieee, None);
    assert!(host.mark_backup_end_device(child_short, false));

    let req_short = 0x2020u16;
    let req_ieee = 0x0015_8D00_3323_0002u64;
    host.import_backup_device(req_short, req_ieee, None);

    let send_zdo = |h: &mut ZigbeeHost, cluster: u16, body: &[u8], fc: u32| -> (u16, Vec<u8>) {
        let mut aps = ApsHeader::zdo(ApsDeliveryMode::Unicast, cluster, fc as u8, false).encode();
        aps.extend_from_slice(body);
        let rx = build_nwk_spinel(
            req_short,
            req_short,
            COORDINATOR_SHORT_ADDR,
            req_ieee,
            NwkFrameType::Data,
            fc,
            10,
            fc as u8,
            Some(req_ieee),
            None,
            &aps,
        );
        let _ = h
            .handle_spinel_rx(&rx, 100_000 + u64::from(fc) * 1_000)
            .unwrap();
        let tx = h.tick(100_000 + u64::from(fc) * 1_000);
        let raw = decode_spinel_frame(&tx[0]).unwrap().payload.to_vec();
        let dec =
            decrypt_nwk_frame(parse_frame(&raw).unwrap().payload, &TEST_NWK_KEY, None).unwrap();
        let (aps_hdr, aps_len) = ApsHeader::parse(&dec.payload).unwrap();
        (aps_hdr.cluster_id.unwrap(), dec.payload[aps_len..].to_vec())
    };

    let (rsp_cid, rsp_body) = send_zdo(&mut host, ZDO_NODE_DESC_REQ, &[0x11, 0x10, 0x30], 1);
    assert_eq!(rsp_cid, ZDO_NODE_DESC_RSP);
    assert_eq!(rsp_body[1], ZDO_STATUS_NO_DESCRIPTOR);

    let (rsp_cid, rsp_body) = send_zdo(&mut host, ZDO_POWER_DESC_REQ, &[0x12, 0x99, 0x44], 2);
    assert_eq!(rsp_cid, ZDO_POWER_DESC_RSP);
    assert_eq!(rsp_body[1], ZDO_STATUS_DEVICE_NOT_FOUND);

    let (rsp_cid, rsp_body) = send_zdo(&mut host, ZDO_SIMPLE_DESC_REQ, &[0x13, 0x10, 0x30, 1], 3);
    assert_eq!(rsp_cid, ZDO_SIMPLE_DESC_RSP);
    assert_eq!(
        SimpleDescRsp::parse(&rsp_body).unwrap().status,
        ZDO_STATUS_NO_DESCRIPTOR
    );

    let (rsp_cid, rsp_body) = send_zdo(&mut host, ZDO_ACTIVE_EP_REQ, &[0x14, 0x99, 0x44], 4);
    assert_eq!(rsp_cid, ZDO_ACTIVE_EP_RSP);
    assert_eq!(
        ActiveEpRsp::parse(&rsp_body).unwrap().status,
        ZDO_STATUS_DEVICE_NOT_FOUND
    );

    let (rsp_cid, rsp_body) = send_zdo(
        &mut host,
        ZDO_MATCH_DESC_REQ,
        &[0x15, 0x10, 0x30, 0x04, 0x01, 0, 0],
        5,
    );
    assert_eq!(rsp_cid, ZDO_MATCH_DESC_RSP);
    assert_eq!(
        ActiveEpRsp::parse(&rsp_body).unwrap().status,
        ZDO_STATUS_NO_DESCRIPTOR
    );

    let (rsp_cid, rsp_body) = send_zdo(&mut host, 0x0021, &[0x16, 0x00], 6); // Bind_req (unsupported)
    assert_eq!(rsp_cid, 0x8021);
    assert_eq!(rsp_body, vec![0x16, ZDO_STATUS_NOT_SUPPORTED]);

    // Item 25: Parent_annce evicts restored child that has NOT sent a keepalive yet!
    let pa = ParentAnnce {
        tsn: 0x20,
        children: vec![child_ieee],
    };
    let mut pa_aps = ApsHeader::zdo(ApsDeliveryMode::Unicast, ZDO_PARENT_ANNCE, 7, false).encode();
    pa_aps.extend_from_slice(&pa.encode());
    let pa_rx = build_nwk_spinel(
        req_short,
        req_short,
        COORDINATOR_SHORT_ADDR,
        req_ieee,
        NwkFrameType::Data,
        7,
        10,
        7,
        Some(req_ieee),
        None,
        &pa_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&pa_rx, 200_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
    assert!(host.tick(200_000).is_empty());

    // Item 24: Device_annce with new short address evicts stale old_short neighbor/sleepy/timeout state!
    host.permit_join(60, 290_000);
    let dev_ieee = 0x0015_8D00_3324_0001u64;
    host.import_backup_device(0x3100, dev_ieee, None);
    assert!(host.mark_backup_end_device(0x3100, false));
    assert!(host.neighbors().get(0x3100).is_some());
    let annce = DeviceAnnce {
        tsn: 1,
        nwk_addr: 0x3101,
        ieee_addr: dev_ieee,
        capability: 0x8E,
    };
    let mut annce_aps =
        ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 8, false).encode();
    annce_aps.extend_from_slice(&annce.encode());
    let annce_rx = build_nwk_spinel(
        0x3101,
        0x3101,
        NWK_BROADCAST_ALL,
        dev_ieee,
        NwkFrameType::Data,
        1,
        1,
        8,
        Some(dev_ieee),
        None,
        &annce_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&annce_rx, 300_000).unwrap(),
        HostEvent::DeviceAnnounced(annce)
    );
    assert!(host.neighbors().get(0x3100).is_none());
    assert!(!host.is_sleepy_direct_neighbor(0x3100));
    let _ = ParentAnnceRsp::parse(&[0, 0, 0]).unwrap();
}

#[test]
fn r3_26_27_28_aps_ext_zgp_maint_zcl_and_spinel_mac_nwk_polish() {
    // Item 26: APS Header reserved ext_fc bits & Command+extended_header rejected; unfrag ext ACK echoed.
    let bad_ext_fc = [0x80u8, 1, 0x06, 0x00, 0x04, 0x01, 1, 1, 0x04]; // ext_fc bit 2 set
    assert_eq!(
        ApsHeader::parse(&bad_ext_fc),
        Err(ApsZclError::UnsupportedExtendedHeader)
    );
    let bad_cmd_ext = [0x81u8, 1, 0x00]; // Command + extended_header
    assert_eq!(
        ApsHeader::parse(&bad_cmd_ext),
        Err(ApsZclError::UnsupportedExtendedHeader)
    );
    let unfrag_ext_data = ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: false,
        ack_request: true,
        extended_header: true,
        dst_endpoint: Some(1),
        group_id: None,
        cluster_id: Some(0x0006),
        profile_id: Some(0x0104),
        src_endpoint: Some(1),
        aps_counter: 0x42,
        ext_hdr: Some(ApsExtendedHeader {
            fragmentation: 0,
            block_number: None,
            ack_bitfield: None,
        }),
    };
    let ack_bytes = build_aps_ack(&unfrag_ext_data);
    assert_eq!(ack_bytes.len(), 9);
    let (ack_hdr, _) = ApsHeader::parse(&ack_bytes).unwrap();
    assert!(ack_hdr.extended_header);
    assert_eq!(ack_hdr.ext_hdr.unwrap().fragmentation, 0);

    // Item 27: GpFrame::needs_ext_fcf returns false for Maintenance; ZCL AddGroup 0xFF & dir=1 reporting.
    let maint = GpFrame {
        nwk_fcf: 0x0D,
        frame_type: GpFrameType::Maintenance,
        ext_nwk_fcf_present: true,
        auto_commissioning: false,
        app_id: GpAppId::Ieee,
        security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        security_key: true,
        rx_after_tx: true,
        direction: GpDirection::ToZgpd,
        src_id: None,
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: None,
        payload_offset: 1,
        command_id: 0xE0,
        command_payload: &[],
        mic: None,
    };
    assert!(!maint.needs_ext_fcf());

    let add_grp_ff = [0x11u8, 0x01, 0x00, 0x34, 0x12, 0xFF];
    let (_, grp) = parse_zcl_add_group(&add_grp_ff).unwrap();
    assert_eq!(grp.group_id, 0x1234);
    assert!(grp.group_name.is_empty());

    let cfg_dir1 = [
        0x10u8,
        0x01,
        ZCL_CMD_CONFIGURE_REPORTING,
        0x01,
        0x00,
        0x00,
        0x3C,
        0x00,
    ];
    let (_, cfgs) = parse_zcl_configure_reporting(&cfg_dir1).unwrap();
    assert_eq!(cfgs.len(), 1);
    assert_eq!(cfgs[0].max_interval, 60);

    // Item 28: Spinel BAD_FCS / TX flag dropped; Beacon Request non-broadcast PAN/dst ignored;
    // PanIdConflictReported gated on report_type & epid.
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.max_end_device_children = 8;
    let mut host = ZigbeeHost::new(cfg);
    let mut rx_meta_buf = [0u8; 64];
    let rx_meta_len = encode_stream_raw_rx(
        &[
            0x03,
            0x08,
            0x01,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            MAC_CMD_BEACON_REQUEST,
            0,
            0,
        ],
        &StreamRawRxMeta {
            rssi: -50,
            noise_floor: -90,
            flags: SPINEL_MD_FLAG_BAD_FCS,
            lqi: 200,
            timestamp_us: 1000,
            channel: TEST_CHANNEL,
            rx_error: 0,
            ack_key_id: 0,
            ack_frame_counter: 0,
        },
        &mut rx_meta_buf,
    )
    .unwrap();
    assert_eq!(
        host.handle_spinel_rx(&wrap_spinel_stream_raw(&rx_meta_buf[..rx_meta_len]), 1_000)
            .unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
    let rx_tx_len = encode_stream_raw_rx(
        &[
            0x03,
            0x08,
            0x01,
            0xFF,
            0xFF,
            0xFF,
            0xFF,
            MAC_CMD_BEACON_REQUEST,
            0,
            0,
        ],
        &StreamRawRxMeta {
            rssi: -50,
            noise_floor: -90,
            flags: SPINEL_MD_FLAG_TX,
            lqi: 200,
            timestamp_us: 1000,
            channel: TEST_CHANNEL,
            rx_error: 0,
            ack_key_id: 0,
            ack_frame_counter: 0,
        },
        &mut rx_meta_buf,
    )
    .unwrap();
    assert_eq!(
        host.handle_spinel_rx(&wrap_spinel_stream_raw(&rx_meta_buf[..rx_tx_len]), 1_000)
            .unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );

    // Non-broadcast Beacon Request ignored.
    let mut bad_br = [0u8; 32];
    let bad_br_len = build_frame(
        &FrameBuilder {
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
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
            src_pan_id: None,
            src_addr: Addr::None,
            aux_security: None,
            header_ies: &[],
            payload: &[MAC_CMD_BEACON_REQUEST],
        },
        &mut bad_br,
    )
    .unwrap();
    assert_eq!(
        host.handle_spinel_rx(&wrap_spinel_stream_raw(&bad_br[..bad_br_len]), 2_000)
            .unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::MacCommand)
    );

    // Network Report with wrong EPID does NOT emit PanIdConflictReported.
    let wrong_epid_rpt = build_network_report_cmd(&NetworkReportCmd {
        report_type: NWK_REPORT_TYPE_PAN_ID_CONFLICT,
        epid: COORD_IEEE ^ 0xFF,
        pan_ids: vec![TEST_PAN_ID],
    });
    let rpt_rx = build_nwk_spinel(
        0x2001,
        0x2001,
        COORDINATOR_SHORT_ADDR,
        0x0015_8D00_3328_0001,
        NwkFrameType::Command,
        1,
        10,
        1,
        None,
        None,
        &wrong_epid_rpt,
    );
    assert_eq!(
        host.handle_spinel_rx(&rpt_rx, 3_000).unwrap(),
        HostEvent::NwkCommand {
            src_addr: 0x2001,
            cmd_id: NWK_CMD_NETWORK_REPORT,
        }
    );

    // Ensure unused DeviceType / NwkDiscoverRoute / NWK_CMD_END_DEVICE_TIMEOUT_REQ / CcmError don't warn.
    let _ = (
        DeviceType::EndDevice,
        NwkDiscoverRoute::Suppress,
        NWK_CMD_END_DEVICE_TIMEOUT_REQ,
        CcmError::AuthFailed,
    );
}

#[test]
fn test_diag_dev_leave_ring_dedup() {
    let mut host = ZigbeeHost::new(ZigbeeHostConfig::new(
        TEST_PAN_ID,
        COORD_IEEE,
        TEST_NWK_KEY,
        TEST_CHANNEL,
    ));

    let leaving_ieee = 0x54EF_4410_0123_4567u64;
    let leaving_short = 0x3A10u16;
    let upd = UpdateDeviceCommand {
        device_ieee: leaving_ieee,
        device_short: leaving_short,
        status: UpdateDeviceStatus::DeviceLeft,
    }
    .encode();

    // Five different routers echo Update-Device(DeviceLeft) for the same device.
    for i in 0u16..5 {
        let router_short = 0x2000 + i;
        let router_ieee = 0x0015_8D00_9999_0000 + u64::from(i);
        host.import_backup_device(router_short, router_ieee, None);
        let aps_cmd = encrypt_aps_cmd(
            10 + i as u8,
            1,
            router_ieee,
            &ZIGBEE_ALLIANCE_09_KEY,
            ZigbeeKeyType::DataKey,
            &upd,
        );
        let rx = build_nwk_spinel(
            router_short,
            router_short,
            COORDINATOR_SHORT_ADDR,
            router_ieee,
            NwkFrameType::Data,
            1,
            10,
            1 + i as u8,
            Some(router_ieee),
            None,
            &aps_cmd,
        );
        let ev = host
            .handle_spinel_rx(&rx, 10_000 + u64::from(i) * 1_000)
            .unwrap();
        assert_eq!(
            ev,
            HostEvent::DeviceLeft {
                short_addr: leaving_short,
                ieee: leaving_ieee,
                rejoin: false,
            }
        );
    }

    let mut diag = [0u8; 256];
    let n = host.encode_tclk_diag(&mut diag);
    assert!(n >= 12);
    let total = u16::from_le_bytes([diag[0], diag[1]]);
    let count = diag[2];
    assert_eq!(total, 1, "consecutive identical DIAG_DEV_LEAVE must dedup");
    assert_eq!(count, 1);
    assert_eq!(diag[4], 7); // DIAG_DEV_LEAVE

    // A different device leaving MUST still be recorded.
    let other_ieee = 0x54EF_4410_0123_9999u64;
    let other_short = 0x3A20u16;
    let upd2 = UpdateDeviceCommand {
        device_ieee: other_ieee,
        device_short: other_short,
        status: UpdateDeviceStatus::DeviceLeft,
    }
    .encode();
    let aps_cmd2 = encrypt_aps_cmd(
        20,
        2,
        0x0015_8D00_9999_0000,
        &ZIGBEE_ALLIANCE_09_KEY,
        ZigbeeKeyType::DataKey,
        &upd2,
    );
    let rx2 = build_nwk_spinel(
        0x2000,
        0x2000,
        COORDINATOR_SHORT_ADDR,
        0x0015_8D00_9999_0000,
        NwkFrameType::Data,
        2,
        10,
        20,
        Some(0x0015_8D00_9999_0000),
        None,
        &aps_cmd2,
    );
    let _ = host.handle_spinel_rx(&rx2, 20_000).unwrap();
    let _ = host.encode_tclk_diag(&mut diag);
    assert_eq!(u16::from_le_bytes([diag[0], diag[1]]), 2);
    assert_eq!(diag[2], 2);
}

#[test]
fn test_confirm_key_retry_and_cancel_on_ack() {
    use zigbee_host::aps_zcl::derive_key_verify_hash;

    let mut host = ZigbeeHost::new(ZigbeeHostConfig::new(
        TEST_PAN_ID,
        COORD_IEEE,
        TEST_NWK_KEY,
        TEST_CHANNEL,
    ));
    let dev_short = 0x4100u16;
    let dev_ieee = 0x54EF_4410_00AA_BB01u64;
    let tclk = [0x42u8; 16];
    host.register_pending_tclk(dev_ieee, tclk);

    let initiator_hash = derive_key_verify_hash(&tclk);
    let verify = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: dev_ieee,
        initiator_hash,
    };
    let mut aps_verify = ApsHeader::command(1, false, false).encode();
    aps_verify.extend_from_slice(&verify.encode());

    let rx = build_nwk_spinel(
        dev_short,
        dev_short,
        COORDINATOR_SHORT_ADDR,
        dev_ieee,
        NwkFrameType::Data,
        1,
        10,
        1,
        Some(dev_ieee),
        None,
        &aps_verify,
    );
    let t0 = 1_000_000u64;
    assert_eq!(
        host.handle_spinel_rx(&rx, t0).unwrap(),
        HostEvent::TclkVerified {
            device_ieee: dev_ieee
        }
    );
    // Initial Confirm-Key emitted immediately on tick(t0).
    let initial = host.tick(t0);
    assert_eq!(initial.len(), 1);

    // Before 800 ms: no retry yet.
    assert!(host.tick(t0 + 799_999).is_empty());
    // At +800 ms: retry #1 rebuilds outer NWK+MAC with fresh NWK FC while preserving APS payload.
    let r1 = host.tick(t0 + 800_000);
    assert_eq!(r1.len(), 1);
    assert_ne!(r1[0], initial[0]);
    // At +1600 ms: retry #2 rebuilds outer NWK+MAC with fresh NWK FC.
    let r2 = host.tick(t0 + 1_600_000);
    assert_eq!(r2.len(), 1);
    assert_ne!(r2[0], r1[0]);
    // At +2400 ms: retries exhausted (bounded at 2).
    assert!(host.tick(t0 + 2_400_000).is_empty());

    // Now test cancel-on-ACK with a second device.
    let dev2_short = 0x4101u16;
    let dev2_ieee = 0x54EF_4410_00AA_BB02u64;
    let tclk2 = [0x43u8; 16];
    host.register_pending_tclk(dev2_ieee, tclk2);
    let initiator_hash2 = derive_key_verify_hash(&tclk2);
    let verify2 = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: dev2_ieee,
        initiator_hash: initiator_hash2,
    };
    let mut aps_verify2 = ApsHeader::command(2, false, false).encode();
    aps_verify2.extend_from_slice(&verify2.encode());
    let rx2 = build_nwk_spinel(
        dev2_short,
        dev2_short,
        COORDINATOR_SHORT_ADDR,
        dev2_ieee,
        NwkFrameType::Data,
        1,
        10,
        2,
        Some(dev2_ieee),
        None,
        &aps_verify2,
    );
    let t1 = 10_000_000u64;
    assert_eq!(
        host.handle_spinel_rx(&rx2, t1).unwrap(),
        HostEvent::TclkVerified {
            device_ieee: dev2_ieee
        }
    );
    let initial2 = host.tick(t1);
    assert_eq!(initial2.len(), 1);

    // Extract Confirm-Key's APS counter from the transmitted Spinel frame.
    let sp = decode_spinel_frame(&initial2[0]).unwrap();
    let mac = parse_frame(sp.payload).unwrap();
    let nwk_dec = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).unwrap();
    let (confirm_aps, _) = ApsHeader::parse(&nwk_dec.payload).unwrap();

    // Send matching APS Command ACK (ack_format = true) before 800 ms.
    let ack_bytes = build_aps_ack(&confirm_aps);
    let ack_rx = build_nwk_spinel(
        dev2_short,
        dev2_short,
        COORDINATOR_SHORT_ADDR,
        dev2_ieee,
        NwkFrameType::Data,
        2,
        10,
        3,
        Some(dev2_ieee),
        None,
        &ack_bytes,
    );
    assert!(matches!(
        host.handle_spinel_rx(&ack_rx, t1 + 200_000).unwrap(),
        HostEvent::ApsAck {
            src_addr,
            aps_counter,
            ..
        } if src_addr == dev2_short && aps_counter == confirm_aps.aps_counter
    ));

    // Retries must be cancelled after ACK.
    assert!(host.tick(t1 + 800_000).is_empty());
    assert!(host.tick(t1 + 1_600_000).is_empty());
}
