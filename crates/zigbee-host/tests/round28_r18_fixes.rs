//! Targeted regression tests for Round 18 consolidated audit fixes
//! (`R4-1`, `S11-1`, `S12-1`, `S12-2`).

#![forbid(unsafe_code)]

use ieee802154_core::aes_ccm::CcmError;
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    build_zcl_report_attributes, ApsDeliveryMode, ApsHeader, ApsZclError, AttributeReport,
    DeviceAnnce, UpdateDeviceCommand, UpdateDeviceStatus, ZclValue, APS_CMD_TUNNEL_DATA,
    CLUSTER_ON_OFF, PROFILE_HA, ZCL_ATTR_ON_OFF, ZDO_DEVICE_ANNCE,
};
use zigbee_host::host::{
    HostError, HostEvent, ZigbeeHost, ZigbeeHostConfig, COORDINATOR_SHORT_ADDR,
    MAC_CMD_ASSOCIATION_REQUEST,
};
use zigbee_host::nwk::{
    build_end_device_timeout_req_cmd, decrypt_nwk_frame, encrypt_nwk_frame,
    parse_end_device_timeout_rsp_cmd, EndDeviceTimeoutReqCmd, NwkAuxSecHeader, NwkError,
    NwkFrameControl, NwkFrameType, NwkHeader, ED_TIMEOUT_STATUS_SUCCESS,
    NWK_CMD_END_DEVICE_TIMEOUT_RSP, NWK_CMD_ROUTE_RECORD, NWK_CMD_ROUTE_REQUEST,
};
use zigbee_host::storm_shaper::{ScheduledTx, StormShaper, StormShaperConfig};

const PAN_ID: u16 = 0x1A62;
const CHANNEL: u8 = 15;
const COORD_IEEE: u64 = 0x0012_4B00_1122_3344;
const NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];

fn make_host() -> ZigbeeHost {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.max_end_device_children = 16;
    cfg.tclk_rng_seed = Some([0x55u8; 32]);
    ZigbeeHost::new(cfg)
}

fn wrap_stream_raw_rx(psdu: &[u8]) -> Vec<u8> {
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: psdu,
    };
    let mut buf = vec![0u8; psdu.len() + 16];
    let len = encode_spinel_frame(&sp, &mut buf).unwrap();
    buf.truncate(len);
    buf
}

fn build_nwk_rx_spinel(
    mac_src: u16,
    nwk_src: u16,
    nwk_dst: u16,
    aux_ieee: u64,
    nwk_src_ieee: Option<u64>,
    frame_type: NwkFrameType,
    nwk_fc: u32,
    nwk_seq: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut fcf = NwkFrameControl::data_secured();
    fcf.frame_type = frame_type;
    fcf.src_ieee = nwk_src_ieee.is_some();
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: nwk_dst,
        src_addr: nwk_src,
        radius: 10,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: nwk_src_ieee,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, aux_ieee, 0);
    let enc = encrypt_nwk_frame(&hdr, &aux, payload, &NWK_KEY).unwrap();
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let mac_len = build_frame(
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
            seq_num: Some(nwk_seq),
            dst_pan_id: Some(PAN_ID),
            dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
            src_pan_id: None,
            src_addr: Addr::Short(mac_src),
            aux_security: None,
            header_ies: &[],
            payload: &enc,
        },
        &mut psdu,
    )
    .unwrap();
    wrap_stream_raw_rx(&psdu[..mac_len])
}

fn extract_stream_raw_psdus(frames: &[Vec<u8>]) -> Vec<Vec<u8>> {
    frames
        .iter()
        .filter_map(|raw| {
            let f = decode_spinel_frame(raw).ok()?;
            if f.prop == Some(SpinelProp::StreamRaw) && f.payload.len() >= 2 {
                Some(f.payload.to_vec())
            } else {
                None
            }
        })
        .collect()
}

/// R4-1: Incoming `DDR == 0` `OnOff::On` unicast supersedes a stale `DDR == 1` `OnOff::Off`
/// in both `unicast_queue` and `in_flight`, while an existing `DDR == 0` entry remains protected.
#[test]
fn r18_r4_1_ddr0_incoming_supersedes_ddr1_queued_and_in_flight_while_protecting_ddr0() {
    let mut cfg = StormShaperConfig::default();
    cfg.unicast_pacing_us = 10_000;
    let mut shaper = StormShaper::new(cfg);

    let short = 0x1234;
    // Part A: Superseding in `unicast_queue`.
    // Enqueue DDR=1 OnOff::Off ([0x11, tsn=1, cmd=0x00]).
    assert!(shaper
        .enqueue_unicast_with_options(
            short,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            true,
            30,
            vec![0x11, 1, 0x00],
        )
        .is_some());
    // Enqueue DDR=0 OnOff::On ([0x01, tsn=2, cmd=0x01]) -> MUST supersede the stale DDR=1 Off!
    assert!(shaper
        .enqueue_unicast_with_options(
            short,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            true,
            30,
            vec![0x01, 2, 0x01],
        )
        .is_some());

    let out1 = shaper.tick(10_000);
    assert_eq!(out1.len(), 1);
    let first_aps_cnt = match &out1[0] {
        ScheduledTx::Unicast(u) => {
            assert_eq!(u.payload, vec![0x01, 2, 0x01]);
            u.aps_counter
        }
        other => panic!("expected Unicast, got {other:?}"),
    };
    shaper.on_aps_ack(short, first_aps_cnt);
    assert!(shaper.tick(20_000).is_empty(), "stale Off must be gone");

    // Part B: Superseding in `in_flight`.
    // Enqueue DDR=1 OnOff::Off and tick it into `in_flight` (do NOT ACK).
    assert!(shaper
        .enqueue_unicast_with_options(
            short,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            true,
            30,
            vec![0x11, 3, 0x00],
        )
        .is_some());
    let out_inflight = shaper.tick(30_000);
    assert_eq!(out_inflight.len(), 1);
    assert_eq!(shaper.in_flight_count(), 1);

    // Enqueue DDR=0 OnOff::On -> MUST cancel the un-ACKed DDR=1 Off in `in_flight`!
    assert!(shaper
        .enqueue_unicast_with_options(
            short,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            true,
            30,
            vec![0x01, 4, 0x01],
        )
        .is_some());
    assert_eq!(
        shaper.in_flight_count(),
        0,
        "R4-1: stale DDR=1 in-flight Off must be cancelled by incoming DDR=0 On"
    );
    let out2 = shaper.tick(40_000);
    assert_eq!(out2.len(), 1);
    let second_aps_cnt = match &out2[0] {
        ScheduledTx::Unicast(u) => {
            assert_eq!(u.payload, vec![0x01, 4, 0x01]);
            u.aps_counter
        }
        other => panic!("expected Unicast, got {other:?}"),
    };
    shaper.on_aps_ack(short, second_aps_cnt);

    // Part C: Existing `DDR == 0` entry MUST NOT be superseded (both Off and On emitted).
    assert!(shaper
        .enqueue_unicast_with_options(
            short,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            true,
            30,
            vec![0x01, 5, 0x00],
        )
        .is_some());
    assert!(shaper
        .enqueue_unicast_with_options(
            short,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            true,
            30,
            vec![0x01, 6, 0x01],
        )
        .is_some());
    let out3a = shaper.tick(60_000);
    assert_eq!(out3a.len(), 1);
    let c3a = match &out3a[0] {
        ScheduledTx::Unicast(u) => {
            assert_eq!(u.payload, vec![0x01, 5, 0x00]);
            u.aps_counter
        }
        other => panic!("expected DDR=0 Off preserved, got {other:?}"),
    };
    shaper.on_aps_ack(short, c3a);
    let out3b = shaper.tick(70_000);
    assert_eq!(out3b.len(), 1);
    match &out3b[0] {
        ScheduledTx::Unicast(u) => assert_eq!(u.payload, vec![0x01, 6, 0x01]),
        other => panic!("expected DDR=0 On emitted after Off, got {other:?}"),
    }
}

/// S11-1 (part 1): With `permit_join` closed, a NWK-encrypted frame from an unknown `(short, ieee)`
/// MUST NOT bind into `short_to_ieee` or `devices`, and a subsequent `APS_CMD_UPDATE_DEVICE` from
/// that unknown originator MUST be rejected with `AuthFailed`.
#[test]
fn r18_s11_1_closed_permit_join_blocks_unknown_auto_binding_and_rejects_update_device() {
    let mut host = make_host();
    assert!(!host.is_permit_join_open(1_000));

    let rogue_short = 0x4444u16;
    let rogue_ieee = 0x0015_8D00_DEAD_4444u64;

    // 1. Rogue sends a valid NWK-encrypted report frame with permit_join CLOSED.
    let mut rep_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    rep_aps.extend_from_slice(&build_zcl_report_attributes(
        1,
        &[AttributeReport {
            attr_id: ZCL_ATTR_ON_OFF,
            value: ZclValue::Bool(true),
        }],
    ));
    let rx1 = build_nwk_rx_spinel(
        rogue_short,
        rogue_short,
        COORDINATOR_SHORT_ADDR,
        rogue_ieee,
        Some(rogue_ieee),
        NwkFrameType::Data,
        1,
        1,
        &rep_aps,
    );
    host.handle_spinel_rx(&rx1, 1_000).unwrap();
    assert_eq!(
        host.short_to_ieee(rogue_short),
        None,
        "S11-1: closed permit_join must not auto-bind unknown short_to_ieee"
    );
    assert_eq!(
        host.ieee_to_short(rogue_ieee),
        None,
        "S11-1: closed permit_join must not auto-bind unknown ieee_to_short"
    );

    // 2. Rogue then sends an APS_CMD_UPDATE_DEVICE -> MUST be rejected with AuthFailed!
    let upd = UpdateDeviceCommand {
        device_ieee: 0x0015_8D00_9999_0001,
        device_short: 0x4445,
        status: UpdateDeviceStatus::TrustCenterRejoin,
    };
    let mut upd_aps = ApsHeader::command(2, false, false).encode();
    upd_aps.extend_from_slice(&upd.encode());
    let rx2 = build_nwk_rx_spinel(
        rogue_short,
        rogue_short,
        COORDINATOR_SHORT_ADDR,
        rogue_ieee,
        Some(rogue_ieee),
        NwkFrameType::Data,
        2,
        2,
        &upd_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx2, 2_000),
        Err(HostError::ApsZcl(ApsZclError::Crypto(CcmError::AuthFailed)))
    );
}

/// S11-1 (part 2): With `permit_join` closed, repeated `Update-Device(TrustCenterRejoin)` frames
/// from a known well-known-key router are throttled by the per-IEEE and global rejoin rate limits
/// without burning `aps_frame_counter` or transmitting repeated `Tunnel-Data`.
#[test]
fn r18_s11_1_closed_permit_join_throttles_update_device_trust_center_rejoin() {
    let mut host = make_host();
    host.set_allow_rejoins_with_well_known_key(true);

    let router_short = 0x2001u16;
    let router_ieee = 0x0015_8D00_2001_0001u64;
    let dev1_short = 0x2101u16;
    let dev1_ieee = 0x0015_8D00_2101_0001u64;
    let dev2_short = 0x2102u16;
    let dev2_ieee = 0x0015_8D00_2102_0002u64;
    let dev3_short = 0x2103u16;
    let dev3_ieee = 0x0015_8D00_2103_0003u64;

    // Seed known well-known-key router + 3 known devices (no custom TCLK).
    host.import_backup_device(router_short, router_ieee, None);
    host.import_backup_device(dev1_short, dev1_ieee, None);
    host.import_backup_device(dev2_short, dev2_ieee, None);
    host.import_backup_device(dev3_short, dev3_ieee, None);
    assert!(!host.is_permit_join_open(10_000));

    let send_tcr = |host: &mut ZigbeeHost,
                    dev_short: u16,
                    dev_ieee: u64,
                    nwk_fc: u32,
                    aps_cnt: u8,
                    now_us: u64| {
        let upd = UpdateDeviceCommand {
            device_ieee: dev_ieee,
            device_short: dev_short,
            status: UpdateDeviceStatus::TrustCenterRejoin,
        };
        let mut aps = ApsHeader::command(aps_cnt, false, false).encode();
        aps.extend_from_slice(&upd.encode());
        let rx = build_nwk_rx_spinel(
            router_short,
            router_short,
            COORDINATOR_SHORT_ADDR,
            router_ieee,
            Some(router_ieee),
            NwkFrameType::Data,
            nwk_fc,
            aps_cnt,
            &aps,
        );
        host.handle_spinel_rx(&rx, now_us).unwrap()
    };

    // 1. First TrustCenterRejoin for dev1 -> accepted, burns 1 aps_frame_counter and emits Tunnel-Data.
    let fc0 = host.aps_frame_counter();
    assert!(matches!(
        send_tcr(&mut host, dev1_short, dev1_ieee, 1, 1, 10_000),
        HostEvent::UpdateDevice { .. }
    ));
    assert_eq!(host.aps_frame_counter(), fc0 + 1);
    assert_eq!(extract_stream_raw_psdus(&host.tick(10_000)).len(), 1);

    // 2. Immediate repeat for same dev1 within 15 s closed cooldown -> throttled, zero FC burn, zero TX!
    let fc1 = host.aps_frame_counter();
    assert_eq!(
        send_tcr(&mut host, dev1_short, dev1_ieee, 2, 2, 20_000),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
    assert_eq!(
        host.aps_frame_counter(),
        fc1,
        "S11-1: per-IEEE throttled TC Rejoin must not burn aps_frame_counter"
    );
    assert!(extract_stream_raw_psdus(&host.tick(20_000)).is_empty());

    // 3. Second distinct device (dev2) within the same 1 s window -> allowed (global closed max = 2/s).
    assert!(matches!(
        send_tcr(&mut host, dev2_short, dev2_ieee, 3, 3, 30_000),
        HostEvent::UpdateDevice { .. }
    ));
    assert_eq!(host.aps_frame_counter(), fc1 + 1);
    assert_eq!(extract_stream_raw_psdus(&host.tick(30_000)).len(), 1);

    // 4. Third distinct device (dev3) within the same 1 s window -> globally throttled (2/s closed)!
    let fc2 = host.aps_frame_counter();
    assert_eq!(
        send_tcr(&mut host, dev3_short, dev3_ieee, 4, 4, 40_000),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
    assert_eq!(
        host.aps_frame_counter(),
        fc2,
        "S11-1: globally throttled TC Rejoin must not burn aps_frame_counter"
    );
    assert!(extract_stream_raw_psdus(&host.tick(40_000)).is_empty());
}

/// S12-1: Direct-hop factory-reset SED (with verified TCLK and prior high `incoming_nwk_fc`)
/// sending `NWK End_Device_Timeout_Req (0x0B)` with `nwk_fc = 1` before TCLK exchange receives
/// `End_Device_Timeout_Rsp(SUCCESS)` without re-anchoring `incoming_nwk_fc`.
#[test]
fn r18_s12_1_direct_hop_factory_reset_sed_read_only_end_device_timeout_rsp() {
    let mut host = make_host();
    let sed_short = 0x3301u16;
    let sed_ieee = 0x0015_8D00_3301_0001u64;
    let verified_tclk = [0xA5u8; 16];

    // Establish SED with verified TCLK and high incoming_nwk_fc = 100.
    host.import_backup_device(sed_short, sed_ieee, Some(verified_tclk));
    let mut rep_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    rep_aps.extend_from_slice(&build_zcl_report_attributes(
        1,
        &[AttributeReport {
            attr_id: ZCL_ATTR_ON_OFF,
            value: ZclValue::Bool(true),
        }],
    ));
    let high_fc_rx = build_nwk_rx_spinel(
        sed_short,
        sed_short,
        COORDINATOR_SHORT_ADDR,
        sed_ieee,
        Some(sed_ieee),
        NwkFrameType::Data,
        100,
        1,
        &rep_aps,
    );
    host.handle_spinel_rx(&high_fc_rx, 10_000).unwrap();

    // Factory-reset SED re-associates directly with coordinator while permit_join is open.
    // This arms `pending_join_timeouts` + `pending_tc_rejoin_fc_reset` while preserving
    // `incoming_nwk_fc = 100` and the verified TCLK.
    host.permit_join(60, 20_000);
    let mut assoc_psdu = [0u8; MAX_PSDU_LEN];
    let assoc_len = build_frame(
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
            seq_num: Some(1),
            dst_pan_id: Some(PAN_ID),
            dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
            src_pan_id: Some(0xFFFF),
            src_addr: Addr::Extended(sed_ieee),
            aux_security: None,
            header_ies: &[],
            payload: &[MAC_CMD_ASSOCIATION_REQUEST, 0x80], // RFD sleepy end device
        },
        &mut assoc_psdu,
    )
    .unwrap();
    let assoc_ev = host
        .handle_spinel_rx(&wrap_stream_raw_rx(&assoc_psdu[..assoc_len]), 20_000)
        .unwrap();
    let assigned_short = match assoc_ev {
        HostEvent::AssociationResponded { assigned_short, .. } => assigned_short,
        other => panic!("expected AssociationResponded, got {other:?}"),
    };
    assert_eq!(assigned_short, sed_short);
    let _ = host.tick(20_000);

    // Before TCLK exchange, the factory-reset SED sends NWK End_Device_Timeout_Req with nwk_fc = 1.
    let ed_req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 8,
        end_device_config: 0,
    });
    let ed_rx = build_nwk_rx_spinel(
        sed_short,
        sed_short,
        COORDINATOR_SHORT_ADDR,
        sed_ieee,
        Some(sed_ieee),
        NwkFrameType::Command,
        1,
        2,
        &ed_req,
    );
    assert_eq!(
        host.handle_spinel_rx(&ed_rx, 30_000).unwrap(),
        HostEvent::NwkCommand {
            src_addr: sed_short,
            cmd_id: zigbee_host::nwk::NWK_CMD_END_DEVICE_TIMEOUT_REQ,
        }
    );

    // Poll indirect TX (or drain immediate TX) to collect End_Device_Timeout_Rsp.
    let mut tx_psdus = extract_stream_raw_psdus(&host.tick(30_000));
    if tx_psdus.is_empty() {
        // Sleepy SED: drain via MAC Data Request poll.
        let mut poll_psdu = [0u8; MAX_PSDU_LEN];
        let poll_len = build_frame(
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
                    src_addr_mode: AddrMode::Short,
                },
                seq_num: Some(2),
                dst_pan_id: Some(PAN_ID),
                dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
                src_pan_id: None,
                src_addr: Addr::Short(sed_short),
                aux_security: None,
                header_ies: &[],
                payload: &[zigbee_host::MAC_CMD_DATA_REQUEST],
            },
            &mut poll_psdu,
        )
        .unwrap();
        // Drain AssocRsp + Transport-Key + End_Device_Timeout_Rsp via polls.
        for i in 0..4u64 {
            let _ = host
                .handle_spinel_rx(
                    &wrap_stream_raw_rx(&poll_psdu[..poll_len]),
                    31_000 + i * 100,
                )
                .unwrap();
            tx_psdus.extend(extract_stream_raw_psdus(&host.tick(31_000 + i * 100)));
        }
    }

    let mut got_ed_rsp_success = false;
    for psdu in &tx_psdus {
        if let Ok(mac) = parse_frame(psdu) {
            if mac.prefix.fcf.frame_type == FrameType::Data {
                if let Ok(dec) = decrypt_nwk_frame(mac.payload, &NWK_KEY, None) {
                    if dec.header.frame_ctrl.frame_type == NwkFrameType::Command
                        && dec.payload.first() == Some(&NWK_CMD_END_DEVICE_TIMEOUT_RSP)
                    {
                        let rsp = parse_end_device_timeout_rsp_cmd(&dec.payload).unwrap();
                        assert_eq!(rsp.status, ED_TIMEOUT_STATUS_SUCCESS);
                        got_ed_rsp_success = true;
                    }
                }
            }
        }
    }
    assert!(
        got_ed_rsp_success,
        "S12-1: direct-hop factory-reset SED must receive End_Device_Timeout_Rsp(SUCCESS)"
    );

    // Crucial anti-replay invariant: `incoming_nwk_fc` MUST NOT have been re-anchored to 1!
    // An arbitrary NWK Data frame with nwk_fc = 2 (<= 100) MUST still be rejected with ReplayDetected.
    let replay_rx = build_nwk_rx_spinel(
        sed_short,
        sed_short,
        COORDINATOR_SHORT_ADDR,
        sed_ieee,
        Some(sed_ieee),
        NwkFrameType::Data,
        2,
        3,
        &rep_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&replay_rx, 40_000),
        Err(HostError::Nwk(NwkError::ReplayDetected)),
        "S12-1: read-only End_Device_Timeout_Req must NOT re-anchor incoming_nwk_fc"
    );
}

/// S12-2: Multi-hop `Update-Device(StandardUnsecuredJoin)` schedules a single 700 ms
/// `Tunnel-Data(Transport-Key)` retry that re-wraps with refreshed `source_routes[parent_short]`
/// (and triggers failover MTORR on 3+ hop relayed joins), and cancels cleanly once the joining
/// device sends any authenticated NWK-secured frame.
#[test]
fn r18_s12_2_multihop_tunnel_data_bounded_retry_with_refreshed_route_and_cancel() {
    let mut host = make_host();
    let relay_a = 0x2001u16;
    let relay_a_ieee = 0x0015_8D00_2001_0001u64;
    let relay_b = 0x2002u16;
    let relay_b_ieee = 0x0015_8D00_2002_0002u64;
    let parent_short = 0x3001u16;
    let parent_ieee = 0x0015_8D00_3001_0001u64;
    let child1_short = 0x4001u16;
    let child1_ieee = 0x0015_8D00_4001_0001u64;
    let child2_short = 0x4002u16;
    let child2_ieee = 0x0015_8D00_4002_0002u64;

    host.import_backup_device(relay_a, relay_a_ieee, None);
    host.import_backup_device(relay_b, relay_b_ieee, None);
    host.import_backup_device(parent_short, parent_ieee, None);
    host.permit_join(180, 10_000);

    // Part A: 3-hop Update-Device(StandardUnsecuredJoin) from parent_short relayed by relay_a.
    let upd1 = UpdateDeviceCommand {
        device_ieee: child1_ieee,
        device_short: child1_short,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let mut upd1_aps = ApsHeader::command(1, false, false).encode();
    upd1_aps.extend_from_slice(&upd1.encode());
    let rx_upd1 = build_nwk_rx_spinel(
        relay_a, // mac_src != parent_short -> 3+ hop relayed Update-Device!
        parent_short,
        COORDINATOR_SHORT_ADDR,
        relay_a_ieee,
        Some(parent_ieee),
        NwkFrameType::Data,
        1,
        1,
        &upd1_aps,
    );
    assert!(matches!(
        host.handle_spinel_rx(&rx_upd1, 100_000).unwrap(),
        HostEvent::UpdateDevice { .. }
    ));

    // Initial tick emits Tunnel-Data(Transport-Key) via relay_a AND failover MTORR!
    let tx_initial = extract_stream_raw_psdus(&host.tick(100_000));
    let mut saw_initial_tunnel = false;
    let mut saw_mtorr = false;
    for psdu in &tx_initial {
        let mac = parse_frame(psdu).unwrap();
        let dec = decrypt_nwk_frame(mac.payload, &NWK_KEY, None).unwrap();
        if dec.header.frame_ctrl.frame_type == NwkFrameType::Data
            && dec.header.dst_addr == parent_short
        {
            let (_aps, aps_len) = ApsHeader::parse(&dec.payload).unwrap();
            if dec.payload.get(aps_len) == Some(&APS_CMD_TUNNEL_DATA) {
                assert_eq!(mac.prefix.dst_addr, Addr::Short(relay_a));
                saw_initial_tunnel = true;
            }
        } else if dec.header.frame_ctrl.frame_type == NwkFrameType::Command
            && dec.payload.first() == Some(&NWK_CMD_ROUTE_REQUEST)
        {
            saw_mtorr = true;
        }
    }
    assert!(
        saw_initial_tunnel,
        "expected initial Tunnel-Data via relay_a"
    );
    assert!(
        saw_mtorr,
        "S12-2: 3+ hop relayed Update-Device must trigger failover MTORR"
    );

    // Before 700 ms, a fresh Route Record arrives for parent_short via relay_b!
    let rr_cmd = [
        NWK_CMD_ROUTE_RECORD,
        1,
        (relay_b & 0xFF) as u8,
        (relay_b >> 8) as u8,
    ];
    let rx_rr = build_nwk_rx_spinel(
        relay_b,
        parent_short,
        COORDINATOR_SHORT_ADDR,
        relay_b_ieee,
        Some(parent_ieee),
        NwkFrameType::Command,
        1,
        2,
        &rr_cmd,
    );
    host.handle_spinel_rx(&rx_rr, 300_000).unwrap();
    assert!(extract_stream_raw_psdus(&host.tick(799_999)).is_empty());

    // At 100_000 + 700_000 = 800_000 us, the single bounded Tunnel-Data retry fires using relay_b!
    let tx_retry = extract_stream_raw_psdus(&host.tick(800_000));
    assert_eq!(tx_retry.len(), 1, "expected exactly 1 Tunnel-Data retry");
    let retry_mac = parse_frame(&tx_retry[0]).unwrap();
    assert_eq!(
        retry_mac.prefix.dst_addr,
        Addr::Short(relay_b),
        "S12-2: retry must re-wrap using refreshed source_routes[parent_short] -> relay_b"
    );
    let retry_dec = decrypt_nwk_frame(retry_mac.payload, &NWK_KEY, None).unwrap();
    assert_eq!(retry_dec.header.dst_addr, parent_short);
    let (_aps, aps_len) = ApsHeader::parse(&retry_dec.payload).unwrap();
    assert_eq!(retry_dec.payload.get(aps_len), Some(&APS_CMD_TUNNEL_DATA));

    // Bounded to 1 retry: no further retries at +2 s.
    assert!(extract_stream_raw_psdus(&host.tick(2_800_000)).is_empty());

    // Part B: Cancellation when the joining device sends an authenticated NWK-secured frame.
    let upd2 = UpdateDeviceCommand {
        device_ieee: child2_ieee,
        device_short: child2_short,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let mut upd2_aps = ApsHeader::command(2, false, false).encode();
    upd2_aps.extend_from_slice(&upd2.encode());
    let rx_upd2 = build_nwk_rx_spinel(
        parent_short,
        parent_short,
        COORDINATOR_SHORT_ADDR,
        parent_ieee,
        Some(parent_ieee),
        NwkFrameType::Data,
        2,
        3,
        &upd2_aps,
    );
    host.handle_spinel_rx(&rx_upd2, 3_000_000).unwrap();
    assert_eq!(extract_stream_raw_psdus(&host.tick(3_000_000)).len(), 1);

    // At 3_200_000 us (before 3_700_000 retry), child2 sends an authenticated NWK-secured Device_annce.
    let annce2 = DeviceAnnce {
        tsn: 1,
        nwk_addr: child2_short,
        ieee_addr: child2_ieee,
        capability: 0x8E,
    };
    let mut annce2_aps =
        ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
    annce2_aps.extend_from_slice(&annce2.encode());
    let rx_annce2 = build_nwk_rx_spinel(
        parent_short,
        child2_short,
        0xFFFD,
        parent_ieee,
        Some(child2_ieee),
        NwkFrameType::Data,
        3,
        4,
        &annce2_aps,
    );
    host.handle_spinel_rx(&rx_annce2, 3_200_000).unwrap();
    // Drain any jittered Device_annce broadcast relay at 3_300_000.
    let _ = host.tick(3_300_000);

    // At 3_700_000 us (the scheduled retry timestamp), NO Tunnel-Data retry is emitted!
    assert!(
        extract_stream_raw_psdus(&host.tick(3_700_000)).is_empty(),
        "S12-2: pending Tunnel-Data retry must be cancelled once joining device sends NWK-secured frame"
    );
}
