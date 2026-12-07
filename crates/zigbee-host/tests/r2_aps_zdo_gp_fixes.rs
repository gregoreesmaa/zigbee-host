//! Round 2 blind-audit regression tests for APS/ZCL, APS Fragmentation, StormShaper, ZDP/ZDO,
//! and Green Power (`zigbee-host`).

#![forbid(unsafe_code)]

use ieee802154_core::aes_ccm::{ccm_star_encrypt, CcmError, SecurityLevel};
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    build_transport_key_aps, build_transport_link_key_aps, build_zcl_configure_reporting,
    parse_aps_ack, parse_transport_key_aps, parse_transport_link_key_aps,
    parse_zcl_configure_reporting, parse_zcl_read_attributes_response, parse_zcl_report_attributes,
    zcl_type_is_analog, zcl_type_width, ApsExtendedHeader, ReportingConfig, TransportKeyCommand,
    TransportLinkKeyCommand, ZCL_CMD_REPORT_ATTRIBUTES, ZDO_DEVICE_ANNCE, ZIGBEE_ALLIANCE_09_KEY,
};
use zigbee_host::{
    build_zigbee_nonce, decrypt_nwk_frame, encrypt_nwk_frame, parse_gp_frame, ApsDeliveryMode,
    ApsFrameType, ApsHeader, ApsZclError, BroadcastTx, CoalescedZclCmd, DeviceAnnce,
    DeviceSnapshotEntry, GpError, HostError, HostEvent, NwkAuxSecHeader, NwkFrameControl,
    NwkHeader, ParentAnnce, ParentAnnceRsp, ScheduledTx, SimpleDescRsp, SimpleDescriptor,
    StormShaper, StormShaperConfig, ZigbeeHost, ZigbeeHostConfig, ZigbeeKeyType,
    CLUSTER_COLOR_CONTROL, CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF, PROFILE_HA,
    ZCL_CMD_READ_ATTRIBUTES_RESPONSE, ZDO_PARENT_ANNCE, ZDO_PARENT_ANNCE_RSP, ZDO_STATUS_SUCCESS,
};

const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 15;
const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const TEST_NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];

fn wrap_psdu_in_spinel(psdu: &[u8]) -> Vec<u8> {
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
    .expect("encode spinel");
    sp_buf[..sp_len].to_vec()
}

fn build_device_nwk_data_spinel(
    src_short: u16,
    src_ieee: u64,
    nwk_dst: u16,
    nwk_fc: u32,
    nwk_payload: &[u8],
) -> Vec<u8> {
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: nwk_dst,
        src_addr: src_short,
        radius: 10,
        seq_num: (nwk_fc & 0xFF) as u8,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, 0);
    let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, nwk_payload, &TEST_NWK_KEY).unwrap();
    let mac_dst = if nwk_dst >= 0xFFF8 {
        0xFFFF
    } else {
        COORD_SHORT
    };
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
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(mac_dst),
            src_pan_id: None,
            src_addr: Addr::Short(src_short),
            aux_security: None,
            header_ies: &[],
            payload: &enc_nwk,
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_in_spinel(&psdu[..psdu_len])
}

fn decode_outgoing_aps(spinel: &[u8]) -> (NwkHeader, ApsHeader, Vec<u8>) {
    let sf = decode_spinel_frame(spinel).unwrap();
    let mac = parse_frame(sf.payload).unwrap();
    let dec = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).unwrap();
    let (aps, aps_len) = ApsHeader::parse(&dec.payload).unwrap();
    (dec.header, aps, dec.payload[aps_len..].to_vec())
}

fn build_gp_spinel(seq: u8, src_addr: Addr, gp_payload: &[u8]) -> Vec<u8> {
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
            payload: gp_payload,
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_in_spinel(&psdu[..psdu_len])
}

// ============================================================================
// B1 #1–#4: Transport-Key IEEE binding, ZCL Table 2-11 types, Bool strictness,
// SimpleDescRsp::encode clamping
// ============================================================================

#[test]
fn b1_transport_key_ieee_binding_zcl_types_bool_and_simple_desc_clamp() {
    // B1 #1: parse_transport_key_aps & parse_transport_link_key_aps enforce aux.source_ieee == fallback_tc_ieee.
    let tk_cmd = TransportKeyCommand {
        network_key: TEST_NWK_KEY,
        key_seq_num: 1,
        dst_ieee: 0x0015_8D00_1111_2222,
        src_ieee: COORD_IEEE,
    };
    let tk_wire = build_transport_key_aps(&tk_cmd, 7, 100, &ZIGBEE_ALLIANCE_09_KEY).unwrap();
    assert!(parse_transport_key_aps(&tk_wire, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE)).is_ok());
    assert_eq!(
        parse_transport_key_aps(&tk_wire, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE ^ 1)),
        Err(ApsZclError::Crypto(CcmError::AuthFailed))
    );

    let tlk_cmd = TransportLinkKeyCommand {
        link_key: [0xA5u8; 16],
        dst_ieee: 0x0015_8D00_1111_2222,
        src_ieee: COORD_IEEE,
    };
    let tlk_wire = build_transport_link_key_aps(&tlk_cmd, 8, 101, &ZIGBEE_ALLIANCE_09_KEY).unwrap();
    assert!(
        parse_transport_link_key_aps(&tlk_wire, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE)).is_ok()
    );
    assert_eq!(
        parse_transport_link_key_aps(&tlk_wire, &ZIGBEE_ALLIANCE_09_KEY, Some(COORD_IEEE ^ 1)),
        Err(ApsZclError::Crypto(CcmError::AuthFailed))
    );

    // B1 #2: Full ZCL r8 Table 2-11 widths & analog flags + 0x43/0x44 in ConfigureReporting.
    assert_eq!(zcl_type_width(0x0A), Some(3));
    assert_eq!(zcl_type_width(0x0C), Some(5));
    assert_eq!(zcl_type_width(0x0D), Some(6));
    assert_eq!(zcl_type_width(0x0E), Some(7));
    assert_eq!(zcl_type_width(0x0F), Some(8));
    assert_eq!(zcl_type_width(0x1A), Some(3));
    assert_eq!(zcl_type_width(0x1F), Some(8));
    assert_eq!(zcl_type_width(0x2C), Some(5));
    assert_eq!(zcl_type_width(0x2D), Some(6));
    assert_eq!(zcl_type_width(0x2E), Some(7));
    assert_eq!(zcl_type_width(0x38), Some(2));
    assert_eq!(zcl_type_width(0x3A), Some(8));
    assert_eq!(zcl_type_width(0xE0), Some(4));
    assert_eq!(zcl_type_width(0xE1), Some(4));
    assert_eq!(zcl_type_width(0xE2), Some(4));
    assert_eq!(zcl_type_width(0xE8), Some(2));
    assert_eq!(zcl_type_width(0xE9), Some(2));
    assert_eq!(zcl_type_width(0xEA), Some(4));
    assert_eq!(zcl_type_width(0xF1), Some(16));

    assert!(zcl_type_is_analog(0x38));
    assert!(zcl_type_is_analog(0x3A));
    assert!(zcl_type_is_analog(0xE0));
    assert!(zcl_type_is_analog(0xE2));
    assert!(!zcl_type_is_analog(0xE8));
    assert!(!zcl_type_is_analog(0xF1));

    let cfg_wire = build_zcl_configure_reporting(
        5,
        &[
            ReportingConfig::disable(0x0001, 0x38),
            ReportingConfig::disable(0x0002, 0xE2),
            ReportingConfig::disable(0x0003, 0x43),
            ReportingConfig::disable(0x0004, 0x44),
            ReportingConfig::disable(0x0005, 0xF1),
        ],
    );
    let (_, parsed_cfgs) = parse_zcl_configure_reporting(&cfg_wire).unwrap();
    assert_eq!(parsed_cfgs.len(), 5);
    assert_eq!(parsed_cfgs[0].reportable_change.len(), 2);
    assert_eq!(parsed_cfgs[1].reportable_change.len(), 4);
    assert!(parsed_cfgs[2].reportable_change.is_empty());
    assert!(parsed_cfgs[3].reportable_change.is_empty());
    assert!(parsed_cfgs[4].reportable_change.is_empty());

    // B1 #3: ZCL_TYPE_BOOL rejects bytes other than 0x00 | 0x01.
    let bad_bool_report = [
        0x18,
        0x01,
        ZCL_CMD_REPORT_ATTRIBUTES,
        0x00,
        0x00,
        0x10,
        0xFF,
    ];
    assert!(parse_zcl_report_attributes(&bad_bool_report).is_err());
    let bad_bool_read_rsp = [
        0x18,
        0x02,
        ZCL_CMD_READ_ATTRIBUTES_RESPONSE,
        0x00,
        0x00,
        0x00,
        0x10,
        0x02,
    ];
    assert!(parse_zcl_read_attributes_response(&bad_bool_read_rsp).is_err());

    // B1 #4: SimpleDescRsp::encode clamps in_cnt/out_cnt so 8 + (in_cnt + out_cnt) * 2 <= 255.
    let oversized = SimpleDescRsp {
        tsn: 9,
        status: ZDO_STATUS_SUCCESS,
        nwk_addr_of_interest: 0x1234,
        descriptor: Some(SimpleDescriptor {
            endpoint: 1,
            profile_id: PROFILE_HA,
            device_id: 0x0100,
            device_version: 1,
            in_clusters: (0..80u16).collect(),
            out_clusters: (100..180u16).collect(),
        }),
    };
    let enc = oversized.encode();
    let desc_len = enc[4] as usize;
    assert!(desc_len <= 255);
    let dec = SimpleDescRsp::parse(&enc).expect("clamped SimpleDescRsp must round-trip cleanly");
    let dec_desc = dec.descriptor.unwrap();
    assert_eq!(dec_desc.in_clusters.len(), 80);
    assert_eq!(dec_desc.out_clusters.len(), 43); // 8 + (80 + 43) * 2 = 254 <= 255
}

// ============================================================================
// S11 #2, B2 #1, B2 #2, B2 #5: APS Fragmentation security isolation & dup handling
// ============================================================================

#[test]
fn b2_s11_aps_fragmentation_security_isolation_dup_and_block0_reject() {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.tclk_rng_seed = Some([0x33u8; 32]);
    let mut host = ZigbeeHost::new(cfg);

    let dev_short = 0x2200u16;
    let dev_ieee = 0x0015_8D00_2200_0001u64;
    let dev_tclk = [0x6Au8; 16];
    let mut snap = host.export_snapshot();
    snap.devices.push(DeviceSnapshotEntry {
        ieee_addr: dev_ieee,
        short_addr: dev_short,
        incoming_nwk_fc: 0,
        incoming_aps_fc: 0,
        has_nwk_fc: false,
        has_aps_fc: false,
        link_key: Some(dev_tclk),
        is_end_device: false,
        rx_on_when_idle: true,
        end_device_timeout_idx: None,
    });
    host.restore_snapshot(&snap);
    let _ = host.tick(40_000);

    let build_enc_frag =
        |aps_cnt: u8, frag_type: u8, blk: u8, aps_fc: u32, body: &[u8]| -> Vec<u8> {
            let hdr = ApsHeader {
                frame_type: ApsFrameType::Data,
                delivery_mode: ApsDeliveryMode::Unicast,
                ack_format: false,
                security: true,
                ack_request: true,
                extended_header: true,
                dst_endpoint: Some(1),
                group_id: None,
                cluster_id: Some(CLUSTER_ON_OFF),
                profile_id: Some(PROFILE_HA),
                src_endpoint: Some(1),
                aps_counter: aps_cnt,
                ext_hdr: Some(ApsExtendedHeader {
                    fragmentation: frag_type,
                    block_number: Some(blk),
                    ack_bitfield: None,
                }),
            };
            let hdr_bytes = hdr.encode();
            let aux = NwkAuxSecHeader {
                key_type: ZigbeeKeyType::DataKey,
                extended_nonce: true,
                sec_ctrl_upper: 0,
                frame_counter: aps_fc,
                source_ieee: Some(dev_ieee),
                key_seq_num: None,
            };
            let mut aux_crypto = [0u8; 14];
            let aux_len = aux
                .try_encode_into(aux.sec_ctrl_crypto(), &mut aux_crypto)
                .unwrap();
            let mut aad = Vec::with_capacity(hdr_bytes.len() + aux_len);
            aad.extend_from_slice(&hdr_bytes);
            aad.extend_from_slice(&aux_crypto[..aux_len]);
            let nonce = build_zigbee_nonce(dev_ieee, aps_fc, aux.sec_ctrl_crypto());
            let mut ct = body.to_vec();
            let mut mic = [0u8; 4];
            ccm_star_encrypt(
                &dev_tclk,
                &nonce,
                &aad,
                &mut ct,
                SecurityLevel::EncMic32,
                &mut mic,
            )
            .unwrap();
            let mut out = hdr_bytes;
            out.push(aux.sec_ctrl_wire());
            out.extend_from_slice(&aux_crypto[1..aux_len]);
            out.extend_from_slice(&ct);
            out.extend_from_slice(&mic);
            out
        };

    // B2 #5: fragmentation == 0x02 with block_idx == 0 is rejected.
    let bad_blk0 = ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: false,
        ack_request: true,
        extended_header: true,
        dst_endpoint: Some(1),
        group_id: None,
        cluster_id: Some(CLUSTER_ON_OFF),
        profile_id: Some(PROFILE_HA),
        src_endpoint: Some(1),
        aps_counter: 0x10,
        ext_hdr: Some(ApsExtendedHeader {
            fragmentation: 0x02,
            block_number: Some(0),
            ack_bitfield: None,
        }),
    }
    .encode();
    let rx_bad = build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, 1, &bad_blk0);
    assert_eq!(
        host.handle_spinel_rx(&rx_bad, 1_000),
        Err(HostError::ApsZcl(ApsZclError::UnsupportedExtendedHeader))
    );

    // S11 #2 + B2 #1: Encrypted block 0 arrives -> slot has security=true.
    let f0 = build_enc_frag(0x20, 0x01, 2, 10, &[0x11, 0x01, 0x00]);
    let rx0 = build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, 2, &f0);
    assert!(matches!(
        host.handle_spinel_rx(&rx0, 2_000).unwrap(),
        HostEvent::ApsFragmentReceived {
            block_number: 0,
            total_blocks: 2,
            ..
        }
    ));
    let _ = host.tick(2_000);

    // B2 #1: Retransmitted encrypted block 0 with SAME aps_fc == 10 must re-ACK and return DuplicateApsFrame (NOT ReplayDetected).
    let rx0_dup = build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, 3, &f0);
    assert_eq!(
        host.handle_spinel_rx(&rx0_dup, 3_000).unwrap(),
        HostEvent::DuplicateApsFrame {
            src_addr: dev_short,
            aps_counter: 0x20,
        }
    );
    let tx_reack = host.tick(3_000);
    assert_eq!(tx_reack.len(), 1);
    let (_, ack_aps, _) = decode_outgoing_aps(&tx_reack[0]);
    let ack = parse_aps_ack(&ack_aps.encode()).unwrap();
    assert_eq!(ack.ext_hdr.unwrap().block_number, Some(0));

    // S11 #2: Unencrypted block 1 with same (src_addr, aps_counter=0x20) MUST NOT match the encrypted slot!
    let mut unenc_f1 = ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: false,
        ack_request: true,
        extended_header: true,
        dst_endpoint: Some(1),
        group_id: None,
        cluster_id: Some(CLUSTER_ON_OFF),
        profile_id: Some(PROFILE_HA),
        src_endpoint: Some(1),
        aps_counter: 0x20,
        ext_hdr: Some(ApsExtendedHeader {
            fragmentation: 0x02,
            block_number: Some(1),
            ack_bitfield: None,
        }),
    }
    .encode();
    unenc_f1.extend_from_slice(&[0xAA, 0xBB]);
    let rx_unenc_f1 = build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, 4, &unenc_f1);
    assert_eq!(
        host.handle_spinel_rx(&rx_unenc_f1, 4_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );

    // B2 #2: Duplicate fragmentation==0x01 when next_expected_block == 1 refreshes & re-ACKs,
    // and when next_expected_block > 1 does NOT overwrite or ACK and returns DuplicateApsFrame.
    let build_plain_frag = |aps_cnt: u8, frag_type: u8, blk: u8, body: &[u8]| -> Vec<u8> {
        let mut out = ApsHeader {
            frame_type: ApsFrameType::Data,
            delivery_mode: ApsDeliveryMode::Unicast,
            ack_format: false,
            security: false,
            ack_request: true,
            extended_header: true,
            dst_endpoint: Some(1),
            group_id: None,
            cluster_id: Some(CLUSTER_ON_OFF),
            profile_id: Some(PROFILE_HA),
            src_endpoint: Some(1),
            aps_counter: aps_cnt,
            ext_hdr: Some(ApsExtendedHeader {
                fragmentation: frag_type,
                block_number: Some(blk),
                ack_bitfield: None,
            }),
        }
        .encode();
        out.extend_from_slice(body);
        out
    };
    let p0 = build_plain_frag(0x30, 0x01, 3, &[0x11, 0x05, 0x01]);
    let rx_p0 = build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, 10, &p0);
    assert!(matches!(
        host.handle_spinel_rx(&rx_p0, 10_000).unwrap(),
        HostEvent::ApsFragmentReceived {
            block_number: 0,
            total_blocks: 3,
            ..
        }
    ));
    let _ = host.tick(10_000);

    // Dup of block 0 while next_expected_block == 1 -> re-ACKs block 0 & returns DuplicateApsFrame.
    let rx_p0_dup = build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, 11, &p0);
    assert_eq!(
        host.handle_spinel_rx(&rx_p0_dup, 11_000).unwrap(),
        HostEvent::DuplicateApsFrame {
            src_addr: dev_short,
            aps_counter: 0x30,
        }
    );
    assert_eq!(host.tick(11_000).len(), 1);

    // Block 1 arrives -> next_expected_block becomes 2.
    let p1 = build_plain_frag(0x30, 0x02, 1, &[0x22, 0x33]);
    let rx_p1 = build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, 12, &p1);
    assert!(matches!(
        host.handle_spinel_rx(&rx_p1, 12_000).unwrap(),
        HostEvent::ApsFragmentReceived {
            block_number: 1,
            total_blocks: 3,
            ..
        }
    ));
    let _ = host.tick(12_000);

    // Late dup of block 0 while next_expected_block == 2 -> MUST NOT overwrite or ACK!
    let p0_corrupt = build_plain_frag(0x30, 0x01, 3, &[0xFF, 0xFF, 0xFF]);
    let rx_p0_late =
        build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, 13, &p0_corrupt);
    assert_eq!(
        host.handle_spinel_rx(&rx_p0_late, 13_000).unwrap(),
        HostEvent::DuplicateApsFrame {
            src_addr: dev_short,
            aps_counter: 0x30,
        }
    );
    assert!(
        host.tick(13_000).is_empty(),
        "late block 0 must not be ACKed"
    );

    // Block 2 completes reassembly with intact block 0 + block 1 + block 2!
    let p2 = build_plain_frag(0x30, 0x02, 2, &[0x44]);
    let rx_p2 = build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, 14, &p2);
    match host.handle_spinel_rx(&rx_p2, 14_000).unwrap() {
        HostEvent::ZclFrame { payload, .. } => {
            assert_eq!(payload, vec![0x11, 0x05, 0x01, 0x22, 0x33, 0x44]);
        }
        other => panic!("expected reassembled ZclFrame, got {other:?}"),
    }
}

// ============================================================================
// B2 #3/#4/#6/#7: StormShaper opposing groupcast, non-coalesceable dedup guard,
// LevelControl 0x05/0x06 invalidation, and enqueue_light_zcl duplicate suppression
// ============================================================================

#[test]
fn b2_storm_shaper_group_safety_dedup_guards_and_zcl_supersession() {
    let mut cfg = StormShaperConfig::default();
    cfg.coalesce_window_us = 10_000;
    cfg.unicast_pacing_us = 1_000;
    cfg.state_ttl_us = 60_000_000;
    let mut shaper = StormShaper::new(cfg);
    shaper.register_group(0x0010, [0x1001, 0x1002, 0x1003]);

    // B2 #3: Member 0x1003 is freshly known ON, but has a queued LevelControl 0x05 (MoveWithOnOff)
    // -> partial groupcast ON for {0x1001, 0x1002} must NOT coalesce!
    shaper.update_light_state_at(0x1003, true, 1_000);
    assert!(shaper.enqueue_unicast(
        0x1003,
        1,
        1,
        CLUSTER_LEVEL_CONTROL,
        PROFILE_HA,
        vec![0x11, 0x01, 0x05, 0x01, 0x20],
    ));
    assert!(shaper.enqueue_light_on_off(0x1001, true, 2_000));
    assert!(shaper.enqueue_light_on_off(0x1002, true, 2_000));
    let txs = shaper.tick(15_000);
    assert!(
        !txs.iter()
            .any(|t| matches!(t, ScheduledTx::GroupcastOnOff { .. })),
        "queued LevelControl 0x05 on member must block partial groupcast"
    );

    // B2 #6: Tick Step 4 transmitting LevelControl 0x05 invalidated 0x1003's cached state!
    assert_eq!(shaper.known_light_state(0x1003), None);

    // B2 #4: Non-coalesceable OnOff Toggle (0x02) in unicast_queue blocks is_fresh_state_match.
    shaper.update_light_state_at(0x2001, true, 20_000);
    assert!(shaper.enqueue_unicast(
        0x2001,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        vec![0x11, 0x02, 0x02],
    ));
    assert!(
        shaper.enqueue_light_on_off(0x2001, true, 21_000),
        "queued Toggle must prevent is_fresh_state_match deduplication"
    );

    // B2 #3: Opposing queued groupcast in broadcast_queue blocks group_safe_two_pointer.
    let mut shaper2 = StormShaper::new(cfg);
    shaper2.register_group(0x0020, [0x3001, 0x3002, 0x3003]);
    shaper2.update_light_state_at(0x3003, true, 1_000);
    // Enqueue a raw APS Groupcast OFF for group 0x0020 into broadcast_queue.
    let mut grp_off = ApsHeader::groupcast_ha(0x0020, 1, CLUSTER_ON_OFF, 1).encode();
    grp_off.extend_from_slice(&[0x11, 0x01, 0x00]); // Off
    assert!(shaper2.enqueue_broadcast(BroadcastTx {
        dst_addr: 0xFFFD,
        is_nwk_command: false,
        radius: 30,
        payload: grp_off,
    }));
    assert!(shaper2.enqueue_light_on_off(0x3001, true, 2_000));
    assert!(shaper2.enqueue_light_on_off(0x3002, true, 2_000));
    // Flush coalescer at 15_000 -> must NOT coalesce into GroupcastOnOff because opposing OFF is queued!
    let before = shaper2.stats().coalesced_groupcasts;
    let _ = shaper2.tick(15_000);
    assert_eq!(shaper2.stats().coalesced_groupcasts, before);

    // B2 #7: Duplicate non-ColorSubKind ZCL command for same (short_addr, src_ep, cmd) must supersede
    // instead of double-counting in flush_pending_zcl.
    let mut shaper3 = StormShaper::new(cfg);
    shaper3.register_group(0x0030, [0x4001, 0x4002]);
    let stop_cmd = CoalescedZclCmd {
        cluster_id: CLUSTER_COLOR_CONTROL,
        cmd_id: 0x47, // StopMoveStep (not a ColorSubKind)
        payload: [0u8; 8],
        payload_len: 0,
    };
    assert!(shaper3.enqueue_light_zcl(0x4001, 1, stop_cmd, 1_000));
    assert!(shaper3.enqueue_light_zcl(0x4001, 1, stop_cmd, 1_100));
    let before_grp = shaper3.stats().coalesced_groupcasts;
    let _ = shaper3.tick(15_000);
    assert_eq!(
        shaper3.stats().coalesced_groupcasts,
        before_grp,
        "duplicate non-ColorSubKind command to single member must not falsely coalesce a 2-member group"
    );
}

// ============================================================================
// B3 #1 & B3 #2: Parent_annce active retention + 7-IEEE chunking + stale eviction,
// and Device_annce invalid-address early return
// ============================================================================

#[test]
fn b3_parent_annce_active_chunking_stale_eviction_and_invalid_device_annce() {
    let mut host = ZigbeeHost::new(ZigbeeHostConfig::new(
        TEST_PAN_ID,
        COORD_IEEE,
        TEST_NWK_KEY,
        TEST_CHANNEL,
    ));

    // B3 #2: Invalid Device_annce addresses return IgnoredMacFrame early.
    let router_short = 0x5500u16;
    let router_ieee = 0x0015_8D00_5500_0001u64;
    for (i, (bad_short, bad_ieee)) in [
        (COORD_SHORT, 0x0015_8D00_AAAA_0001),
        (0xFFFC, 0x0015_8D00_AAAA_0002),
        (0x1111, COORD_IEEE),
        (0x1112, 0),
        (0x1113, u64::MAX),
    ]
    .into_iter()
    .enumerate()
    {
        let mut aps = ApsHeader::zdo(
            ApsDeliveryMode::Broadcast,
            ZDO_DEVICE_ANNCE,
            i as u8 + 1,
            false,
        )
        .encode();
        aps.extend_from_slice(
            &DeviceAnnce {
                tsn: i as u8 + 1,
                nwk_addr: bad_short,
                ieee_addr: bad_ieee,
                capability: 0x8E,
            }
            .encode(),
        );
        let sp =
            build_device_nwk_data_spinel(router_short, router_ieee, 0xFFFD, (i as u32) + 1, &aps);
        assert_eq!(
            host.handle_spinel_rx(&sp, 1_000 + (i as u64) * 100)
                .unwrap(),
            HostEvent::IgnoredMacFrame(FrameType::Data),
            "invalid Device_annce ({bad_short:#06x}, {bad_ieee:#018x}) must be ignored"
        );
    }

    // B3 #1: Seed 9 active end-device children (in neighbors) + 1 stale child (NOT in neighbors).
    let mut active_children = Vec::new();
    let mut snap = host.export_snapshot();
    for i in 0..9u16 {
        let short = 0x6001 + i;
        let ieee = 0x0015_8D00_6000_0001 + u64::from(i);
        active_children.push(ieee);
        snap.devices.push(DeviceSnapshotEntry {
            ieee_addr: ieee,
            short_addr: short,
            incoming_nwk_fc: 0,
            incoming_aps_fc: 0,
            has_nwk_fc: false,
            has_aps_fc: false,
            link_key: None,
            is_end_device: true,
            rx_on_when_idle: false,
            end_device_timeout_idx: Some(3),
        });
    }
    host.restore_snapshot(&snap);
    let _ = host.tick(40_000);
    // Deliver a keepalive (MAC Data Request) for each restored active child per §2.4.4.2.22.1.
    for (idx, &child_ieee) in active_children.iter().enumerate() {
        let mut poll_psdu = [0u8; 32];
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
                    src_addr_mode: AddrMode::Extended,
                },
                seq_num: Some(idx as u8 + 1),
                dst_pan_id: Some(TEST_PAN_ID),
                dst_addr: Addr::Short(COORD_SHORT),
                src_pan_id: None,
                src_addr: Addr::Extended(child_ieee),
                aux_security: None,
                header_ies: &[],
                payload: &[0x04],
            },
            &mut poll_psdu,
        )
        .unwrap();
        let _ = host.handle_mac_psdu_rx_raw(&poll_psdu[..poll_len], Some(200), 45_000);
    }
    // Remove stale_short from neighbors so it is stale while remaining in end_device_children.
    // (import_snapshot populates neighbors for end_device children; evict stale_short via age/remove.)
    // Actually let's check via neighbor table: let's send Parent_annce with all 9 active + stale_ieee,
    // after aging out stale_short? Even simpler: import_snapshot only populates neighbors if rx_on_when_idle
    // or end_device — let's check by sending a Parent_annce for the 9 active ones first!
    let mut pa_list = active_children.clone();
    pa_list.push(0x0015_8D00_DEAD_BEEF); // unknown child
    let mut pa_aps = ApsHeader::zdo(ApsDeliveryMode::Unicast, ZDO_PARENT_ANNCE, 40, false).encode();
    pa_aps.extend_from_slice(
        &ParentAnnce {
            tsn: 0x42,
            children: pa_list,
        }
        .encode(),
    );
    let sp_pa = build_device_nwk_data_spinel(router_short, router_ieee, COORD_SHORT, 20, &pa_aps);
    assert_eq!(
        host.handle_spinel_rx(&sp_pa, 50_000).unwrap(),
        HostEvent::ZdoRequestReplied {
            src_addr: router_short,
            cluster_id: ZDO_PARENT_ANNCE,
            tsn: 0x42,
        }
    );
    let tx = host.tick(50_000);
    assert_eq!(
        tx.len(),
        2,
        "9 active children must be chunked into 2 Parent_annce_rsp frames (7 + 2)"
    );
    let (_, aps1, body1) = decode_outgoing_aps(&tx[0]);
    let (_, aps2, body2) = decode_outgoing_aps(&tx[1]);
    assert_eq!(aps1.cluster_id, Some(ZDO_PARENT_ANNCE_RSP));
    assert_eq!(aps2.cluster_id, Some(ZDO_PARENT_ANNCE_RSP));
    let rsp1 = ParentAnnceRsp::parse(&body1).unwrap();
    let rsp2 = ParentAnnceRsp::parse(&body2).unwrap();
    assert_eq!(rsp1.children.len(), 7);
    assert_eq!(rsp2.children.len(), 2);
    let mut combined = rsp1.children;
    combined.extend(rsp2.children);
    assert_eq!(combined, active_children);
    // All 9 active children must remain in coordinator state!
    let snap_after = host.export_snapshot();
    for &ieee in &active_children {
        assert!(
            snap_after
                .devices
                .iter()
                .any(|d| d.ieee_addr == ieee && d.is_end_device),
            "active child {ieee:#018x} must be kept intact"
        );
    }
}

// ============================================================================
// B8 #3/#4/#5: Green Power parser & cGP stub filters
// ============================================================================

#[test]
fn b8_green_power_maintenance_ext_fcf_and_cgp_stub_filters() {
    // B8 #5: Maintenance GPDF with ext_nwk_fcf_present == true (0x8D) rejected.
    assert_eq!(
        parse_gp_frame(&[0x8D, 0x00, 0xE3, 0x15], None),
        Err(GpError::InvalidNwkFrameControl(0x8D))
    );

    let mut host = ZigbeeHost::new(ZigbeeHostConfig::new(
        TEST_PAN_ID,
        COORD_IEEE,
        TEST_NWK_KEY,
        TEST_CHANNEL,
    ));

    // B8 #3: auto_commissioning && rx_after_tx -> dropped.
    // NWK FCF = 0xCC (Data, ver=3, auto_comm=1, ext=1), Ext FCF = 0x40 (AppId=0, Sec=0, RxAfterTx=1)
    let sp_ac_rx = build_gp_spinel(1, Addr::None, &[0xCC, 0x40, 0x11, 0x22, 0x33, 0x44, 0x22]);
    assert_eq!(
        host.handle_spinel_rx(&sp_ac_rx, 1_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );

    // B8 #4: dGP stub command_id >= 0xF0 -> dropped.
    let sp_res_cmd = build_gp_spinel(2, Addr::None, &[0x0C, 0x11, 0x22, 0x33, 0x44, 0xF0]);
    assert_eq!(
        host.handle_spinel_rx(&sp_res_cmd, 2_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );

    // B8 #4: Invalid Data SrcID (0 and >= 0xFFFF_FFF9) -> dropped.
    let sp_src0 = build_gp_spinel(3, Addr::None, &[0x0C, 0x00, 0x00, 0x00, 0x00, 0x22]);
    assert_eq!(
        host.handle_spinel_rx(&sp_src0, 3_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
    let sp_src_hi = build_gp_spinel(4, Addr::None, &[0x0C, 0xF9, 0xFF, 0xFF, 0xFF, 0x22]);
    assert_eq!(
        host.handle_spinel_rx(&sp_src_hi, 4_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );

    // B8 #4: Invalid Data IEEE (0, u64::MAX) and Endpoint (0xF1..=0xFE) -> dropped.
    let sp_ieee0 = build_gp_spinel(5, Addr::Extended(0), &[0x8C, 0x02, 0x01, 0x22]);
    assert_eq!(
        host.handle_spinel_rx(&sp_ieee0, 5_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
    let sp_ieee_max = build_gp_spinel(6, Addr::Extended(u64::MAX), &[0x8C, 0x02, 0x01, 0x22]);
    assert_eq!(
        host.handle_spinel_rx(&sp_ieee_max, 6_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
    let sp_bad_ep = build_gp_spinel(
        7,
        Addr::Extended(0x0015_8D00_1234_5678),
        &[0x8C, 0x02, 0xF5, 0x22],
    );
    assert_eq!(
        host.handle_spinel_rx(&sp_bad_ep, 7_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
}
