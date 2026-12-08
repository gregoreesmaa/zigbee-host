//! P2 Spec Compliance TDD Tests (`05-3474-23` Zigbee PRO R23.1):
//! 1. APS Fragmentation RX (§2.2.5.1.8 p. 89, §2.2.8.4.5.2 p. 104, §2.2.8.4.5.4 p. 105)
//! 2. NWK Broadcast Passive-ACK Retries (§3.6.6 pp. 392–395)
//! 3. PAN ID Conflict `Network Report` (`0x09`) & `Network Update` (`0x0A`) (§3.4.9–§3.4.10 pp. 309–312)

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps::{
    ApsDeliveryMode, ApsExtendedHeader, ApsFrameType, ApsHeader, ApsZclError, CLUSTER_ON_OFF,
    PROFILE_HA,
};
use zigbee_host::nwk_layer::{
    build_network_report_cmd, build_network_update_cmd, parse_network_report_cmd,
    parse_network_update_cmd, NetworkReportCmd, NetworkUpdateCmd, NwkFrameControl, NwkFrameType,
    NwkHeader, NWK_CMD_NETWORK_REPORT, NWK_CMD_NETWORK_UPDATE, NWK_MAX_BROADCAST_RETRIES,
    NWK_PASSIVE_ACK_TIMEOUT_US, NWK_REPORT_TYPE_PAN_ID_CONFLICT, NWK_UPDATE_TYPE_PAN_ID_UPDATE,
};
use zigbee_host::security::{decrypt_nwk_frame, encrypt_nwk_frame, NwkAuxSecHeader};
use zigbee_host::{HostEvent, ZigbeeHost, ZigbeeHostConfig};

const TEST_PAN_ID: u16 = 0x1A62;
const COORD_IEEE: u64 = 0x0012_4B00_0001_0001;
const COORD_SHORT: u16 = 0x0000;
const TEST_NWK_KEY: [u8; 16] = [
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1A, 0x1B, 0x1C, 0x1D, 0x1E, 0x1F,
];
const TEST_CHANNEL: u8 = 15;

fn wrap_mac_data_spinel(
    src_short: u16,
    dst_short: u16,
    pan_id: u16,
    mac_seq: u8,
    nwk_payload: &[u8],
) -> Vec<u8> {
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: dst_short != 0xFFFF,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(mac_seq),
            dst_pan_id: Some(pan_id),
            dst_addr: Addr::Short(dst_short),
            src_pan_id: None,
            src_addr: Addr::Short(src_short),
            aux_security: None,
            header_ies: &[],
            payload: nwk_payload,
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

fn build_device_nwk_frame_spinel(
    src_short: u16,
    src_ieee: u64,
    nwk_dst: u16,
    mac_dst: u16,
    is_cmd: bool,
    nwk_seq: u8,
    nwk_fc: u32,
    payload: &[u8],
) -> Vec<u8> {
    let nwk_hdr = NwkHeader {
        frame_ctrl: if is_cmd {
            NwkFrameControl::command_secured()
        } else {
            NwkFrameControl::data_secured()
        },
        dst_addr: nwk_dst,
        src_addr: src_short,
        radius: 30,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, 0);
    let nwk_bytes = encrypt_nwk_frame(&nwk_hdr, &aux, payload, &TEST_NWK_KEY).unwrap();
    wrap_mac_data_spinel(src_short, mac_dst, TEST_PAN_ID, nwk_seq, &nwk_bytes)
}

fn extract_stream_raw_tx_frames(frames: &[Vec<u8>]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for f in frames {
        if let Ok(sp) = decode_spinel_frame(f) {
            if sp.cmd == SpinelCmd::PropValueSet && sp.prop == Some(SpinelProp::StreamRaw) {
                out.push(sp.payload.to_vec());
            }
        }
    }
    out
}

/// `05-3474-23` §2.2.5.1.8 (p. 89), §2.2.8.4.5.2 (p. 104), §2.2.8.4.5.4 (p. 105):
/// APS Fragmentation RX reassembly, window-size-1 extended APS ACK (`block_number`, `ack_bitfield=0xFF`),
/// out-of-window drop without ACK, and duplicate rejection after completion.
#[test]
fn spec_p2_aps_fragmentation_rx_reassembly_and_extended_ack() {
    // 1. Extended header codec roundtrip & reserved fragmentation=3 rejection
    let frag0_hdr = ApsHeader {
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
        aps_counter: 0x42,
        ext_hdr: Some(ApsExtendedHeader {
            fragmentation: 0x01,
            block_number: Some(3),
            ack_bitfield: None,
        }),
    };
    let enc = frag0_hdr.encode();
    let (dec, consumed) = ApsHeader::parse(&enc).unwrap();
    assert_eq!(consumed, enc.len());
    assert_eq!(dec, frag0_hdr);

    // Reserved fragmentation value 0b11 MUST be rejected
    let mut bad = enc.clone();
    let ext_pos = bad.len() - 2;
    bad[ext_pos] = 0x03;
    assert_eq!(
        ApsHeader::parse(&bad),
        Err(ApsZclError::UnsupportedExtendedHeader)
    );

    // 2. Full 3-block reassembly through ZigbeeHost
    let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    let mut host = ZigbeeHost::new(cfg);
    let dev_short = 0x2222u16;
    let dev_ieee = 0x0015_8D00_0000_2222u64;

    // 3 fragments totaling 90 bytes of ZCL payload (e.g. a large manufacturer-specific ZCL frame)
    let mut full_zcl = vec![0x18u8, 0x07, 0x0A]; // ZCL header (server->client, tsn=7, report_attrs)
    for i in 0..87u8 {
        full_zcl.push(i);
    }
    let chunks: [&[u8]; 3] = [&full_zcl[0..30], &full_zcl[30..60], &full_zcl[60..90]];

    // Block 0 (frag=1, block_number=total_blocks=3)
    let mut p0 = frag0_hdr.encode();
    p0.extend_from_slice(chunks[0]);
    let rx0 = build_device_nwk_frame_spinel(
        dev_short,
        dev_ieee,
        COORD_SHORT,
        COORD_SHORT,
        false,
        1,
        10,
        &p0,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx0, 1_000_000).unwrap(),
        HostEvent::ApsFragmentReceived {
            src_addr: dev_short,
            aps_counter: 0x42,
            block_number: 0,
            total_blocks: 3,
        }
    );
    let acks0 = extract_stream_raw_tx_frames(&host.tick(1_000_000));
    assert_eq!(acks0.len(), 1, "block 0 MUST emit extended APS ACK");
    let mac_ack0 = parse_frame(&acks0[0]).unwrap();
    let dec_ack0 = decrypt_nwk_frame(mac_ack0.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).unwrap();
    let (aps_ack0, _) = ApsHeader::parse(&dec_ack0.payload).unwrap();
    assert_eq!(aps_ack0.frame_type, ApsFrameType::Ack);
    assert!(aps_ack0.extended_header);
    assert_eq!(
        aps_ack0.ext_hdr,
        Some(ApsExtendedHeader {
            fragmentation: 0x01,
            block_number: Some(0),
            ack_bitfield: Some(0xFF),
        })
    );

    // Out-of-window Block 2 before Block 1 -> dropped WITHOUT ACK per §2.2.8.4.5.4 p. 105
    let mut frag2_hdr = frag0_hdr.clone();
    frag2_hdr.ext_hdr = Some(ApsExtendedHeader {
        fragmentation: 0x02,
        block_number: Some(2),
        ack_bitfield: None,
    });
    let mut p2 = frag2_hdr.encode();
    p2.extend_from_slice(chunks[2]);
    let rx2_early = build_device_nwk_frame_spinel(
        dev_short,
        dev_ieee,
        COORD_SHORT,
        COORD_SHORT,
        false,
        2,
        11,
        &p2,
    );
    let _ = host.handle_spinel_rx(&rx2_early, 1_100_000).unwrap();
    assert!(
        extract_stream_raw_tx_frames(&host.tick(1_100_000)).is_empty(),
        "out-of-window block MUST NOT generate an APS ACK"
    );

    // Block 1 (frag=2, block_number=1)
    let mut frag1_hdr = frag0_hdr.clone();
    frag1_hdr.ext_hdr = Some(ApsExtendedHeader {
        fragmentation: 0x02,
        block_number: Some(1),
        ack_bitfield: None,
    });
    let mut p1 = frag1_hdr.encode();
    p1.extend_from_slice(chunks[1]);
    let rx1 = build_device_nwk_frame_spinel(
        dev_short,
        dev_ieee,
        COORD_SHORT,
        COORD_SHORT,
        false,
        3,
        12,
        &p1,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx1, 1_200_000).unwrap(),
        HostEvent::ApsFragmentReceived {
            src_addr: dev_short,
            aps_counter: 0x42,
            block_number: 1,
            total_blocks: 3,
        }
    );
    let acks1 = extract_stream_raw_tx_frames(&host.tick(1_200_000));
    assert_eq!(acks1.len(), 1, "block 1 MUST emit extended APS ACK");
    let mac_ack1 = parse_frame(&acks1[0]).unwrap();
    let dec_ack1 = decrypt_nwk_frame(mac_ack1.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).unwrap();
    let (aps_ack1, _) = ApsHeader::parse(&dec_ack1.payload).unwrap();
    assert_eq!(
        aps_ack1.ext_hdr,
        Some(ApsExtendedHeader {
            fragmentation: 0x02,
            block_number: Some(1),
            ack_bitfield: Some(0xFF),
        })
    );

    // Block 2 (frag=2, block_number=2) -> completes reassembly & delivers full ZCL payload!
    let rx2 = build_device_nwk_frame_spinel(
        dev_short,
        dev_ieee,
        COORD_SHORT,
        COORD_SHORT,
        false,
        4,
        13,
        &p2,
    );
    let ev = host.handle_spinel_rx(&rx2, 1_300_000).unwrap();
    assert_eq!(
        ev,
        HostEvent::ZclFrame {
            src_addr: dev_short,
            src_ep: 1,
            cluster_id: CLUSTER_ON_OFF,
            payload: full_zcl,
        }
    );
    let acks2 = extract_stream_raw_tx_frames(&host.tick(1_300_000));
    assert_eq!(acks2.len(), 1, "final block MUST emit extended APS ACK");
    let mac_ack2 = parse_frame(&acks2[0]).unwrap();
    let dec_ack2 = decrypt_nwk_frame(mac_ack2.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).unwrap();
    let (aps_ack2, _) = ApsHeader::parse(&dec_ack2.payload).unwrap();
    assert_eq!(
        aps_ack2.ext_hdr,
        Some(ApsExtendedHeader {
            fragmentation: 0x02,
            block_number: Some(2),
            ack_bitfield: Some(0xFF),
        })
    );

    // Duplicate re-initiation with same (dev_short, aps_counter=0x42) within 8s MUST be rejected
    let rx0_dup = build_device_nwk_frame_spinel(
        dev_short,
        dev_ieee,
        COORD_SHORT,
        COORD_SHORT,
        false,
        5,
        14,
        &p0,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx0_dup, 1_400_000).unwrap(),
        HostEvent::DuplicateApsFrame {
            src_addr: dev_short,
            aps_counter: 0x42,
        }
    );
}

/// `05-3474-23` §3.6.6 (pp. 392–395):
/// Locally originated coordinator broadcasts retry up to `nwkMaxBroadcastRetries` (3) at
/// `nwkPassiveAckTimeout` (500 ms) intervals unless a neighbor router rebroadcasts `(0x0000, seq)`.
#[test]
fn spec_p2_nwk_broadcast_passive_ack_retries_and_cancel() {
    assert_eq!(NWK_PASSIVE_ACK_TIMEOUT_US, 500_000);
    assert_eq!(NWK_MAX_BROADCAST_RETRIES, 3);

    // Case A: No neighbor rebroadcasts -> initial TX + 3 retries at +500ms, +1000ms, +1500ms, then stops.
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.passive_ack_retries = NWK_MAX_BROADCAST_RETRIES;
    let mut host = ZigbeeHost::new(cfg);
    let register_router = |h: &mut ZigbeeHost| {
        h.import_backup_device(0x3333, 0x0015_8D00_0000_3333, None);
        let ls_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl::command_secured(),
            dst_addr: 0xFFFC,
            src_addr: 0x3333,
            radius: 1,
            seq_num: 1,
            dst_ieee: None,
            src_ieee: None,
            multicast_ctrl: None,
            source_route: None,
        };
        let ls_aux = NwkAuxSecHeader::network_key(0, 0x0015_8D00_0000_3333, 0);
        let mut ls_nwk = [0u8; 127];
        let ls_len = zigbee_host::nwk::encrypt_nwk_frame_into(
            &ls_hdr,
            &ls_aux,
            &[0x08, 0x61, 0x00, 0x00, 0x11],
            &ieee802154_core::aes_ccm::Aes128::new(&TEST_NWK_KEY),
            &mut ls_nwk,
        )
        .unwrap();
        let mut psdu = [0u8; 127];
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
                    src_addr_mode: AddrMode::Short,
                },
                seq_num: Some(1),
                dst_pan_id: Some(TEST_PAN_ID),
                dst_addr: Addr::Short(0xFFFF),
                src_pan_id: None,
                src_addr: Addr::Short(0x3333),
                aux_security: None,
                header_ies: &[],
                payload: &ls_nwk[..ls_len],
            },
            &mut psdu,
        )
        .unwrap();
        h.handle_mac_psdu_rx_raw(&psdu[..mac_len], None, 100_000)
            .unwrap();
    };
    register_router(&mut host);

    assert!(host.enqueue_aps_broadcast(
        0xFFFD,
        30,
        vec![0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01]
    ));
    let t0 = 1_000_000u64;
    let tx0 = extract_stream_raw_tx_frames(&host.tick(t0));
    assert_eq!(tx0.len(), 1, "initial broadcast TX");

    // Before 500ms -> no retry yet
    assert!(extract_stream_raw_tx_frames(&host.tick(t0 + 499_999)).is_empty());

    // Retry 1 at +500ms: reuses original NWK header/sequence/payload with a fresh NWK FC (`X3-2`).
    let tx1 = extract_stream_raw_tx_frames(&host.tick(t0 + 500_000));
    assert_eq!(tx1.len(), 1, "passive-ACK retry 1 at +500ms");
    let mac0 = parse_frame(&tx0[0]).unwrap();
    let mac1 = parse_frame(&tx1[0]).unwrap();
    let nwk0 = decrypt_nwk_frame(mac0.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).unwrap();
    let nwk1 = decrypt_nwk_frame(mac1.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).unwrap();
    assert_eq!(
        nwk1.header, nwk0.header,
        "retry must preserve original NWK header & sequence for BTT dedup"
    );
    assert_eq!(
        nwk1.payload, nwk0.payload,
        "retry must preserve original NWK payload"
    );
    assert!(
        nwk1.aux_sec.unwrap().frame_counter > nwk0.aux_sec.unwrap().frame_counter,
        "X3-2: passive-ACK retry must allocate a fresh strictly-increasing NWK FC"
    );

    // Retry 2 at +1000ms
    let tx2 = extract_stream_raw_tx_frames(&host.tick(t0 + 1_000_000));
    assert_eq!(tx2.len(), 1, "passive-ACK retry 2 at +1000ms");

    // Retry 3 at +1500ms
    let tx3 = extract_stream_raw_tx_frames(&host.tick(t0 + 1_500_000));
    assert_eq!(tx3.len(), 1, "passive-ACK retry 3 at +1500ms");

    // Exhausted -> no retry 4 at +2000ms
    assert!(extract_stream_raw_tx_frames(&host.tick(t0 + 2_000_000)).is_empty());

    // Case B: Neighbor router rebroadcasts (nwk_src=0x0000, nwk_seq) -> cancels all pending retries!
    let mut cfg2 = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg2.passive_ack_retries = NWK_MAX_BROADCAST_RETRIES;
    let mut host2 = ZigbeeHost::new(cfg2);
    register_router(&mut host2);

    assert!(host2.enqueue_aps_broadcast(
        0xFFFD,
        30,
        vec![0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02]
    ));
    let tx_init = extract_stream_raw_tx_frames(&host2.tick(t0));
    assert_eq!(tx_init.len(), 1);
    let mac_init = parse_frame(&tx_init[0]).unwrap();
    let dec_init = decrypt_nwk_frame(mac_init.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).unwrap();
    let nwk_init_hdr = dec_init.header;

    // Neighbor router 0x3333 relays the coordinator's broadcast (nwk_src=0x0000, same nwk_seq)
    let router_short = 0x3333u16;
    let router_ieee = 0x0015_8D00_0000_3333u64;
    let relay_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: 0xFFFD,
        src_addr: COORD_SHORT,
        radius: 29,
        seq_num: nwk_init_hdr.seq_num,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let relay_aux = NwkAuxSecHeader::network_key(50, router_ieee, 0);
    let relay_nwk =
        encrypt_nwk_frame(&relay_hdr, &relay_aux, &[0x08, 0x00], &TEST_NWK_KEY).unwrap();
    let relay_spinel = wrap_mac_data_spinel(router_short, 0xFFFF, TEST_PAN_ID, 77, &relay_nwk);

    // Must still be dropped as echoed coordinator frame (IgnoredMacFrame) while canceling retries!
    assert_eq!(
        host2.handle_spinel_rx(&relay_spinel, t0 + 200_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
    assert!(
        extract_stream_raw_tx_frames(&host2.tick(t0 + 500_000)).is_empty(),
        "neighbor rebroadcast passive-ACK MUST cancel retries"
    );
    assert!(extract_stream_raw_tx_frames(&host2.tick(t0 + 1_000_000)).is_empty());
}

/// `05-3474-23` §3.4.9–§3.4.10 (pp. 309–312):
/// Parse `NWK_CMD_NETWORK_REPORT (0x09)` -> `HostEvent::PanIdConflictReported`, and
/// encode/broadcast `NWK_CMD_NETWORK_UPDATE (0x0A)` with incremented `nwkUpdateId` and new PAN ID.
#[test]
fn spec_p2_pan_id_conflict_network_report_and_network_update() {
    assert_eq!(NWK_CMD_NETWORK_REPORT, 0x09);
    assert_eq!(NWK_CMD_NETWORK_UPDATE, 0x0A);

    // 1. Codec roundtrip
    let rpt = NetworkReportCmd {
        report_type: NWK_REPORT_TYPE_PAN_ID_CONFLICT,
        epid: COORD_IEEE,
        pan_ids: vec![0x1A62, 0x1A63],
    };
    let rpt_bytes = build_network_report_cmd(&rpt);
    assert_eq!(rpt_bytes[0], 0x09);
    assert_eq!(rpt_bytes[1], 0x02); // count=2, type=0
    assert_eq!(parse_network_report_cmd(&rpt_bytes).unwrap(), rpt);

    let upd = NetworkUpdateCmd {
        update_type: NWK_UPDATE_TYPE_PAN_ID_UPDATE,
        epid: COORD_IEEE,
        update_id: 1,
        new_pan_id: 0x2B73,
    };
    let upd_bytes = build_network_update_cmd(&upd);
    assert_eq!(upd_bytes[0], 0x0A);
    assert_eq!(upd_bytes[1], 0x01); // count=1, type=0
    assert_eq!(parse_network_update_cmd(&upd_bytes).unwrap(), upd);

    // 2. Incoming NWK Network Report (0x09) emits HostEvent::PanIdConflictReported
    let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    let mut host = ZigbeeHost::new(cfg);
    let router_short = 0x4444u16;
    let router_ieee = 0x0015_8D00_0000_4444u64;

    let rx = build_device_nwk_frame_spinel(
        router_short,
        router_ieee,
        COORD_SHORT,
        COORD_SHORT,
        true,
        1,
        10,
        &rpt_bytes,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx, 1_000_000).unwrap(),
        HostEvent::PanIdConflictReported {
            src_addr: router_short,
            epid: COORD_IEEE,
            conflicting_pan_ids: vec![0x1A62, 0x1A63],
        }
    );

    // 3. Emit NWK Network Update (0x0A) broadcast under old PAN ID with incremented nwkUpdateId
    assert_eq!(host.config().nwk_update_id, 0);
    let upd_spinel = host
        .build_network_update_pan_id_spinel(0x2B73, 2_000_000)
        .unwrap();
    assert_eq!(host.config().nwk_update_id, 1);

    let sp = decode_spinel_frame(&upd_spinel).unwrap();
    let mac = parse_frame(sp.payload).unwrap();
    assert_eq!(
        mac.prefix.dst_pan_id,
        Some(TEST_PAN_ID),
        "MUST be sent on old PAN ID per §3.4.10.1"
    );
    let dec_upd = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).unwrap();
    assert_eq!(dec_upd.header.frame_ctrl.frame_type, NwkFrameType::Command);
    assert_eq!(dec_upd.header.dst_addr, 0xFFFF);
    let parsed_upd = parse_network_update_cmd(&dec_upd.payload).unwrap();
    assert_eq!(parsed_upd.epid, COORD_IEEE);
    assert_eq!(parsed_upd.update_id, 1);
    assert_eq!(parsed_upd.new_pan_id, 0x2B73);
}
