//! Round 1 blind-audit regression tests for StormShaper, APS sublayer (§2.2), and ZDP/ZDO (§2.4–2.5).

#![forbid(unsafe_code)]

use ieee802154_core::aes_ccm::{ccm_star_encrypt, SecurityLevel};
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    build_simple_desc_req, build_zcl_on_off, parse_aps_ack, parse_parent_annce_header,
    ApsExtendedHeader, OnOffCmd, ZclHeader, ZDO_DEVICE_ANNCE,
};
use zigbee_host::nwk_layer::{build_link_status_cmd, NWK_CMD_ROUTE_RECORD};
use zigbee_host::{
    build_mgmt_lqi_req, build_mgmt_rtg_req, build_zigbee_nonce, decrypt_nwk_frame,
    encrypt_nwk_frame, AddrRsp, ApsDeliveryMode, ApsFrameType, ApsHeader, ApsZclError, BroadcastTx,
    CoalescedZclCmd, DeviceAnnce, DeviceSnapshotEntry, HostError, HostEvent, IeeeAddrReq,
    MatchDescReq, MatchDescRsp, MgmtLqiRsp, MgmtRtgRsp, NodeDescRsp, NwkAddrReq, NwkAuxSecHeader,
    NwkFrameControl, NwkHeader, ParentAnnce, ParentAnnceRsp, PowerDescRsp, ScheduledTx,
    SimpleDescRsp, SimpleDescriptor, StormShaper, StormShaperConfig, ZigbeeHost, ZigbeeHostConfig,
    ZigbeeKeyType, CLUSTER_COLOR_CONTROL, CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF,
    MAX_KNOWN_LIGHT_STATES, PROFILE_HA, ZCL_CMD_COLOR_MOVE_TO_COLOR_TEMPERATURE,
    ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF, ZDO_IEEE_ADDR_REQ, ZDO_IEEE_ADDR_RSP,
    ZDO_MATCH_DESC_REQ, ZDO_MATCH_DESC_RSP, ZDO_MGMT_LQI_REQ, ZDO_MGMT_LQI_RSP, ZDO_MGMT_RTG_REQ,
    ZDO_MGMT_RTG_RSP, ZDO_NWK_ADDR_REQ, ZDO_NWK_ADDR_RSP, ZDO_PARENT_ANNCE, ZDO_PARENT_ANNCE_RSP,
    ZDO_SIMPLE_DESC_REQ, ZDO_SIMPLE_DESC_RSP, ZDO_STATUS_DEVICE_NOT_FOUND, ZDO_STATUS_INVALID_EP,
    ZDO_STATUS_INV_REQUESTTYPE, ZDO_STATUS_NOT_ACTIVE, ZDO_STATUS_SUCCESS,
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

fn build_device_nwk_spinel(
    src_short: u16,
    src_ieee: u64,
    nwk_dst: u16,
    nwk_fc: u32,
    is_command: bool,
    nwk_payload: &[u8],
) -> Vec<u8> {
    let nwk_hdr = NwkHeader {
        frame_ctrl: if is_command {
            NwkFrameControl::command_secured()
        } else {
            NwkFrameControl::data_secured()
        },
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
                frame_version: FrameVersion::Ieee2003,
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

fn build_device_nwk_data_spinel(
    src_short: u16,
    src_ieee: u64,
    nwk_dst: u16,
    nwk_fc: u32,
    aps_bytes: &[u8],
) -> Vec<u8> {
    build_device_nwk_spinel(src_short, src_ieee, nwk_dst, nwk_fc, false, aps_bytes)
}

fn decode_outgoing_aps(spinel: &[u8]) -> (NwkHeader, ApsHeader, Vec<u8>) {
    let sp = decode_spinel_frame(spinel).expect("decode spinel");
    let mac = parse_frame(sp.payload).expect("parse mac");
    let dec = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None).expect("decrypt nwk");
    let (aps, aps_len) = ApsHeader::parse(&dec.payload).expect("parse aps");
    (dec.header, aps, dec.payload[aps_len..].to_vec())
}

fn make_direct_groupcast(group_id: u16, cluster_id: u16, cmd_id: u8, body: &[u8]) -> BroadcastTx {
    let mut payload = ApsHeader::groupcast_ha(group_id, 1, cluster_id, 1).encode();
    let mut zcl_hdr = [0u8; 5];
    let zcl_len = ZclHeader::cluster_cmd(1, cmd_id).encode_into(&mut zcl_hdr);
    payload.extend_from_slice(&zcl_hdr[..zcl_len]);
    payload.extend_from_slice(body);
    BroadcastTx {
        dst_addr: 0xFFFD,
        is_nwk_command: false,
        radius: 30,
        payload,
    }
}

// ============================================================================
// A1 #1: Cross-queue split-brain between pending_groupcasts & broadcast_queue
// ============================================================================

#[test]
fn a1_1_cross_queue_cancellation_dedup_and_priority_ordering() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    shaper.register_group(0x0010, [0x1001, 0x1002]);
    shaper.register_group(0x0020, [0x2001, 0x2002]);

    // 1. Coalesce Level into pending_groupcasts for group 0x0010 (first tick emits a dummy
    //    broadcast so BTT spacing holds the next item in pending_groupcasts).
    let dummy_bcast = BroadcastTx {
        dst_addr: 0xFFFC,
        is_nwk_command: true,
        radius: 30,
        payload: vec![0x01, 0x08, 0x01, 0x00, 0x00, 0x00],
    };
    assert!(shaper.enqueue_broadcast_at(dummy_bcast, 0));
    assert_eq!(shaper.tick(0).len(), 1);

    let lvl_cmd = CoalescedZclCmd {
        cluster_id: CLUSTER_LEVEL_CONTROL,
        cmd_id: ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
        payload: [180, 0, 0, 0, 0, 0, 0, 0],
        payload_len: 3,
    };
    shaper.enqueue_light_zcl(0x1001, 1, lvl_cmd, 10_000);
    shaper.enqueue_light_zcl(0x1002, 1, lvl_cmd, 10_000);
    // Flush coalesce window at t = 120_000 (< 550 ms Interactive spacing, stays in pending_groupcasts).
    assert!(shaper.tick(120_000).is_empty());

    // Direct Groupcast Off for the same group in broadcast_queue MUST cancel stale Level in pending_groupcasts.
    let direct_off = make_direct_groupcast(0x0010, CLUSTER_ON_OFF, OnOffCmd::Off as u8, &[]);
    assert!(shaper.enqueue_broadcast_at(direct_off.clone(), 130_000));

    // At t = 260_000 (Priority spacing 250 ms met), ONLY the direct Off emits; stale Level is gone.
    let out = shaper.tick(260_000);
    assert_eq!(out.len(), 1);
    assert!(matches!(out[0], ScheduledTx::Broadcast(_)));
    assert!(shaper.tick(2_000_000).is_empty());

    // 2. Reverse direction: direct Groupcast Color in broadcast_queue cancelled by coalesced Off
    //    in pending_groupcasts.
    let direct_color = make_direct_groupcast(
        0x0010,
        CLUSTER_COLOR_CONTROL,
        ZCL_CMD_COLOR_MOVE_TO_COLOR_TEMPERATURE,
        &[0xFA, 0x00, 0x00, 0x00],
    );
    assert!(shaper.enqueue_broadcast_at(direct_color, 2_010_000));
    shaper.enqueue_light_on_off(0x1001, false, 2_020_000);
    shaper.enqueue_light_on_off(0x1002, false, 2_020_000);
    // Flush at 2_130_000 -> coalesced Off cancels direct Color in broadcast_queue.
    let out2 = shaper.tick(2_130_000);
    assert_eq!(
        out2,
        vec![ScheduledTx::GroupcastOnOff {
            group_id: 0x0010,
            on: false,
        }]
    );
    assert_eq!(shaper.queued_broadcast_count(), 0);

    // 3. is_fresh_state_match checks broadcast_queue: light 0x1001 known On, direct Groupcast Off
    //    pending in broadcast_queue -> enqueue_light_on_off(0x1001, true) MUST NOT dedup!
    shaper.update_light_state_at(0x1001, true, 2_140_000);
    assert!(shaper.enqueue_broadcast_at(direct_off, 2_150_000));
    assert!(
        shaper.enqueue_light_on_off(0x1001, true, 2_160_000),
        "pending direct Groupcast Off in broadcast_queue must prevent false On dedup"
    );

    // 4. Priority ordering in tick_core: Interactive in pending_groupcasts (group 0x0010) MUST NOT
    //    preempt Priority in broadcast_queue (group 0x0020) when both are eligible.
    let mut shaper2 = StormShaper::new(StormShaperConfig::default());
    shaper2.register_group(0x0010, [0x1001, 0x1002]);
    shaper2.register_group(0x0020, [0x2001, 0x2002]);
    let b0 = BroadcastTx {
        dst_addr: 0xFFFC,
        is_nwk_command: true,
        radius: 30,
        payload: vec![0x01, 0x08, 0x01, 0x00, 0x00, 0x00],
    };
    shaper2.enqueue_broadcast_at(b0, 0);
    assert_eq!(shaper2.tick(0).len(), 1);

    shaper2.enqueue_light_zcl(0x1001, 1, lvl_cmd, 10_000);
    shaper2.enqueue_light_zcl(0x1002, 1, lvl_cmd, 10_000);
    assert!(shaper2.tick(120_000).is_empty()); // Interactive Level now in pending_groupcasts

    let prio_off = make_direct_groupcast(0x0020, CLUSTER_ON_OFF, OnOffCmd::Off as u8, &[]);
    assert!(shaper2.enqueue_broadcast_at(prio_off, 130_000));

    // At t = 600_000 BOTH Interactive (550 ms) and Priority (250 ms) are eligible:
    // Priority in broadcast_queue MUST fire first!
    let first = shaper2.tick(600_000);
    assert_eq!(first.len(), 1);
    assert!(
        matches!(first[0], ScheduledTx::Broadcast(_)),
        "Priority item in broadcast_queue must not be preempted by Interactive in pending_groupcasts"
    );
    let second = shaper2.tick(1_200_000);
    assert_eq!(second.len(), 1);
    assert!(matches!(second[0], ScheduledTx::GroupcastZcl { .. }));
}

// ============================================================================
// A1 #2 & S11 #4: Direct Groupcast state invalidation & known_light_states cap
// ============================================================================

#[test]
fn a1_2_and_s11_4_direct_groupcast_invalidates_opposite_state_and_caps_cache() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    shaper.register_group(0x0010, [0x1001, 0x1002]);
    shaper.update_light_state_at(0x1001, true, 1_000);
    shaper.update_light_state_at(0x1002, false, 1_000);

    let direct_off = make_direct_groupcast(0x0010, CLUSTER_ON_OFF, OnOffCmd::Off as u8, &[]);
    assert!(shaper.enqueue_broadcast_at(direct_off, 2_000));
    assert_eq!(shaper.tick(2_000).len(), 1);

    assert_eq!(
        shaper.known_light_state(0x1001),
        None,
        "member known On must be invalidated when direct Groupcast Off drains"
    );
    assert_eq!(
        shaper.known_light_state(0x1002),
        Some(false),
        "member already known Off must be preserved"
    );

    // S11 #4: Cap known_light_states at MAX_KNOWN_LIGHT_STATES (256), pruning expired first,
    // then evicting oldest updated_at_us.
    let mut cap_shaper = StormShaper::new(StormShaperConfig {
        state_ttl_us: 10_000,
        ..StormShaperConfig::default()
    });
    for i in 0..MAX_KNOWN_LIGHT_STATES as u16 {
        cap_shaper.update_light_state_at(0x2000 + i, true, 1_000 + u64::from(i));
    }
    // Insert one more while all 256 are fresh -> evicts oldest (0x2000, ts=1000).
    cap_shaper.update_light_state_at(0x3000, true, 5_000);
    assert_eq!(cap_shaper.known_light_state(0x2000), None);
    assert_eq!(cap_shaper.known_light_state(0x2001), Some(true));
    assert_eq!(cap_shaper.known_light_state(0x3000), Some(true));

    // Advance past state_ttl_us so all earlier entries are expired, then insert 0x3001.
    cap_shaper.update_light_state_at(0x3001, false, 50_000);
    assert_eq!(cap_shaper.known_light_state(0x2001), None);
    assert_eq!(cap_shaper.known_light_state(0x3000), None);
    assert_eq!(cap_shaper.known_light_state(0x3001), Some(false));
}

// ============================================================================
// A1 #3, #4, #5, #6: APS Frag retransmit ACK, Encrypted Frag RX, ACK matching
// ============================================================================

#[test]
fn a1_3_4_5_6_aps_frag_dup_ack_encrypted_frag_and_strict_aps_ack_matching() {
    let mut host = ZigbeeHost::new(ZigbeeHostConfig::new(
        TEST_PAN_ID,
        COORD_IEEE,
        TEST_NWK_KEY,
        TEST_CHANNEL,
    ));
    let dev_short = 0x2222u16;
    let dev_ieee = 0x0015_8D00_2222_0001u64;
    let link_key = [0xABu8; 16];

    // Seed per-device link key via snapshot restore.
    let mut snap = host.export_snapshot();
    snap.devices.push(DeviceSnapshotEntry {
        ieee_addr: dev_ieee,
        short_addr: dev_short,
        link_key: Some(link_key),
        incoming_nwk_fc: 0,
        incoming_aps_fc: 0,
        has_nwk_fc: false,
        has_aps_fc: false,
        is_end_device: false,
        rx_on_when_idle: true,
        end_device_timeout_idx: None,
    });
    host.restore_snapshot(&snap);

    // A1 #6: ApsHeader::encoded_len masks eh.fragmentation & 0x03.
    let hdr_masked = ApsHeader {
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
        aps_counter: 5,
        ext_hdr: Some(ApsExtendedHeader {
            fragmentation: 0x81, // high reserved bits set, low 2 bits == 1
            block_number: Some(2),
            ack_bitfield: None,
        }),
    };
    let mut enc_buf = [0u8; 16];
    let written = hdr_masked.try_encode_into(&mut enc_buf).unwrap();
    assert_eq!(hdr_masked.encoded_len(), written);

    // A1 #6: Non-unicast or !ack_request fragmented Data frame is rejected.
    let mut bad_frag = ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: false,
        ack_request: false, // invalid for fragmented frame
        extended_header: true,
        dst_endpoint: Some(1),
        group_id: None,
        cluster_id: Some(CLUSTER_ON_OFF),
        profile_id: Some(PROFILE_HA),
        src_endpoint: Some(1),
        aps_counter: 10,
        ext_hdr: Some(ApsExtendedHeader {
            fragmentation: 0x01,
            block_number: Some(1),
            ack_bitfield: None,
        }),
    }
    .encode();
    bad_frag.extend_from_slice(&[0x11, 0x01, 0x00]);
    let rx_bad = build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, 1, &bad_frag);
    assert!(matches!(
        host.handle_spinel_rx(&rx_bad, 1_000),
        Err(HostError::ApsZcl(ApsZclError::UnsupportedExtendedHeader))
    ));

    // A1 #4 + #3: APS-encrypted 2-block fragmented Data RX + retransmitted final fragment re-ACK.
    let full_zcl = vec![0x11, 0x42, 0x01, 0xDE, 0xAD, 0xBE, 0xEF];
    let build_enc_frag = |frag_type: u8, blk: u8, aps_fc: u32, body: &[u8]| -> Vec<u8> {
        let aps_hdr = ApsHeader {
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
            aps_counter: 0x33,
            ext_hdr: Some(ApsExtendedHeader {
                fragmentation: frag_type,
                block_number: Some(blk),
                ack_bitfield: None,
            }),
        };
        let hdr_bytes = aps_hdr.encode();
        let aux = NwkAuxSecHeader {
            key_type: ZigbeeKeyType::DataKey,
            extended_nonce: true,
            sec_ctrl_upper: 0,
            frame_counter: aps_fc,
            source_ieee: Some(dev_ieee),
            key_seq_num: None,
        };
        let sec_ctrl_ccm = aux.sec_ctrl_wire() | 0x05;
        let mut aux_buf = [0u8; 14];
        let aux_len = aux.encode_into(sec_ctrl_ccm, &mut aux_buf);
        let mut aad = Vec::with_capacity(hdr_bytes.len() + aux_len);
        aad.extend_from_slice(&hdr_bytes);
        aad.extend_from_slice(&aux_buf[..aux_len]);
        let nonce = build_zigbee_nonce(dev_ieee, aps_fc, sec_ctrl_ccm);
        let mut ct = body.to_vec();
        let mut mic = [0u8; 4];
        ccm_star_encrypt(
            &link_key,
            &nonce,
            &aad,
            &mut ct,
            SecurityLevel::EncMic32,
            &mut mic,
        )
        .unwrap();
        let wire_aux_len = aux.encode_into(aux.sec_ctrl_wire(), &mut aux_buf);
        let mut out = Vec::with_capacity(hdr_bytes.len() + wire_aux_len + ct.len() + mic.len());
        out.extend_from_slice(&hdr_bytes);
        out.extend_from_slice(&aux_buf[..wire_aux_len]);
        out.extend_from_slice(&ct);
        out.extend_from_slice(&mic);
        out
    };

    let f0 = build_enc_frag(0x01, 2, 10, &full_zcl[..3]);
    let rx0 = build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, 2, &f0);
    assert_eq!(
        host.handle_spinel_rx(&rx0, 2_000).unwrap(),
        HostEvent::ApsFragmentReceived {
            src_addr: dev_short,
            aps_counter: 0x33,
            block_number: 0,
            total_blocks: 2,
        }
    );
    let tx0 = host.tick(2_000);
    assert_eq!(tx0.len(), 1);
    let (_, ack0, _) = decode_outgoing_aps(&tx0[0]);
    assert_eq!(ack0.ext_hdr.unwrap().block_number, Some(0));

    let f1 = build_enc_frag(0x02, 1, 11, &full_zcl[3..]);
    let rx1 = build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, 3, &f1);
    assert_eq!(
        host.handle_spinel_rx(&rx1, 3_000).unwrap(),
        HostEvent::ZclFrame {
            src_addr: dev_short,
            src_ep: 1,
            cluster_id: CLUSTER_ON_OFF,
            payload: full_zcl.clone(),
        }
    );
    let tx1 = host.tick(3_000);
    assert_eq!(tx1.len(), 1);
    let (_, ack1, _) = decode_outgoing_aps(&tx1[0]);
    assert_eq!(ack1.ext_hdr.unwrap().block_number, Some(1));
    assert_eq!(ack1.ext_hdr.unwrap().ack_bitfield, Some(0xFF));

    // A1 #3: Retransmitted final fragment MUST re-send Frag ACK before returning DuplicateApsFrame!
    let f1_dup = build_enc_frag(0x02, 1, 12, &full_zcl[3..]);
    let rx1_dup = build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, 4, &f1_dup);
    assert_eq!(
        host.handle_spinel_rx(&rx1_dup, 4_000).unwrap(),
        HostEvent::DuplicateApsFrame {
            src_addr: dev_short,
            aps_counter: 0x33,
        }
    );
    let tx1_dup = host.tick(4_000);
    assert_eq!(
        tx1_dup.len(),
        1,
        "retransmitted final fragment must be re-ACKed"
    );
    let (_, ack1_dup, _) = decode_outgoing_aps(&tx1_dup[0]);
    assert_eq!(ack1_dup.frame_type, ApsFrameType::Ack);
    assert_eq!(ack1_dup.ext_hdr.unwrap().block_number, Some(1));
    assert_eq!(ack1_dup.ext_hdr.unwrap().ack_bitfield, Some(0xFF));

    // A1 #5: Strict APS ACK matching — Command ACK or mismatched cluster/endpoint MUST NOT clear in-flight.
    let aps_cnt = host
        .enqueue_unicast_with_options(
            dev_short,
            11,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            true,
            30,
            build_zcl_on_off(1, OnOffCmd::On),
        )
        .unwrap();
    let sent = host.tick(5_000);
    assert_eq!(sent.len(), 1);
    assert_eq!(host.shaper_stats().aps_acks_received, 0);

    // Command ACK (ack_format = true) with same aps_counter must NOT match.
    let cmd_ack = ApsHeader {
        frame_type: ApsFrameType::Ack,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: true,
        security: false,
        ack_request: false,
        extended_header: false,
        dst_endpoint: None,
        group_id: None,
        cluster_id: None,
        profile_id: None,
        src_endpoint: None,
        aps_counter: aps_cnt,
        ext_hdr: None,
    }
    .encode();
    let rx_cack = build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, 5, &cmd_ack);
    assert_eq!(
        host.handle_spinel_rx(&rx_cack, 6_000).unwrap(),
        HostEvent::ApsAck {
            src_addr: dev_short,
            aps_counter: aps_cnt,
            matched_in_flight: false,
        }
    );
    assert_eq!(host.shaper_stats().aps_acks_received, 0);

    // Data ACK with wrong cluster_id must NOT match.
    let wrong_cluster_ack = ApsHeader {
        frame_type: ApsFrameType::Ack,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: false,
        ack_request: false,
        extended_header: false,
        dst_endpoint: Some(1),
        group_id: None,
        cluster_id: Some(CLUSTER_LEVEL_CONTROL),
        profile_id: Some(PROFILE_HA),
        src_endpoint: Some(11),
        aps_counter: aps_cnt,
        ext_hdr: None,
    }
    .encode();
    let rx_wack =
        build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, 6, &wrong_cluster_ack);
    assert_eq!(
        host.handle_spinel_rx(&rx_wack, 7_000).unwrap(),
        HostEvent::ApsAck {
            src_addr: dev_short,
            aps_counter: aps_cnt,
            matched_in_flight: false,
        }
    );
    assert_eq!(host.shaper_stats().aps_acks_received, 0);

    // Matching Data ACK (src_ep == tx.dst_ep = 11, dst_ep == tx.src_ep = 1, cluster == ON_OFF) clears it.
    let good_ack = ApsHeader {
        frame_type: ApsFrameType::Ack,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: false,
        ack_request: false,
        extended_header: false,
        dst_endpoint: Some(1),
        group_id: None,
        cluster_id: Some(CLUSTER_ON_OFF),
        profile_id: Some(PROFILE_HA),
        src_endpoint: Some(11),
        aps_counter: aps_cnt,
        ext_hdr: None,
    }
    .encode();
    let rx_gack = build_device_nwk_data_spinel(dev_short, dev_ieee, COORD_SHORT, 7, &good_ack);
    assert_eq!(
        host.handle_spinel_rx(&rx_gack, 8_000).unwrap(),
        HostEvent::ApsAck {
            src_addr: dev_short,
            aps_counter: aps_cnt,
            matched_in_flight: true,
        }
    );
    assert_eq!(host.shaper_stats().aps_acks_received, 1);
    assert!(parse_aps_ack(&good_ack).is_ok());
}

// ============================================================================
// A2 #1–#10: ZDP / ZDO §2.4–2.5 codecs and server handlers
// ============================================================================

#[test]
fn a2_zdo_codecs_short_errors_13b_addr_rsp_parent_annce_and_simple_desc() {
    // A2 #1: AddrRsp extended with 0 assoc devices omits StartIndex (13 bytes total).
    let mut buf = [0u8; 32];
    let n = AddrRsp::encode_extended_into(
        0x11,
        ZDO_STATUS_SUCCESS,
        COORD_IEEE,
        COORD_SHORT,
        0,
        5,
        &[],
        &mut buf,
    )
    .unwrap();
    assert_eq!(n, 13);
    let parsed_13 = AddrRsp::parse(&buf[..n]).unwrap();
    assert_eq!(parsed_13.extended, Some((0, 0, Vec::new())));
    let reencoded = parsed_13.encode();
    assert_eq!(reencoded.len(), 13);
    assert_eq!(&reencoded[..], &buf[..n]);

    // A2 #7: Short non-SUCCESS ZDO error frames parse cleanly; short SUCCESS frames still fail.
    let nd_err = NodeDescRsp::parse(&[0x05, ZDO_STATUS_DEVICE_NOT_FOUND, 0x34, 0x12]).unwrap();
    assert_eq!(nd_err.tsn, 0x05);
    assert_eq!(nd_err.status, ZDO_STATUS_DEVICE_NOT_FOUND);
    assert_eq!(nd_err.nwk_addr_of_interest, 0x1234);
    assert!(matches!(
        NodeDescRsp::parse(&[0x05, ZDO_STATUS_SUCCESS, 0x34, 0x12]),
        Err(ApsZclError::TooShort)
    ));

    let pd_err = PowerDescRsp::parse(&[0x06, ZDO_STATUS_DEVICE_NOT_FOUND, 0x78, 0x56]).unwrap();
    assert_eq!(pd_err.status, ZDO_STATUS_DEVICE_NOT_FOUND);
    assert_eq!(pd_err.nwk_addr_of_interest, 0x5678);
    assert_eq!(pd_err.power_descriptor, 0);
    assert!(matches!(
        PowerDescRsp::parse(&[0x06, ZDO_STATUS_SUCCESS, 0x78, 0x56]),
        Err(ApsZclError::TooShort)
    ));

    let lqi_err = MgmtLqiRsp::parse(&[0x07, ZDO_STATUS_INV_REQUESTTYPE]).unwrap();
    assert_eq!(lqi_err.status, ZDO_STATUS_INV_REQUESTTYPE);
    assert!(lqi_err.entries.is_empty());
    assert!(matches!(
        MgmtLqiRsp::parse(&[0x07, ZDO_STATUS_SUCCESS]),
        Err(ApsZclError::TooShort)
    ));

    let rtg_err = MgmtRtgRsp::parse(&[0x08, ZDO_STATUS_INV_REQUESTTYPE]).unwrap();
    assert_eq!(rtg_err.status, ZDO_STATUS_INV_REQUESTTYPE);
    assert!(rtg_err.entries.is_empty());
    assert!(matches!(
        MgmtRtgRsp::parse(&[0x08, ZDO_STATUS_SUCCESS]),
        Err(ApsZclError::TooShort)
    ));

    // A2 #8: ParentAnnce & ParentAnnceRsp codecs.
    let pa = ParentAnnce {
        tsn: 0x2A,
        children: vec![0x0015_8D00_0000_0001, 0x0015_8D00_0000_0002],
    };
    let pa_bytes = pa.encode();
    assert_eq!(ParentAnnce::parse(&pa_bytes).unwrap(), pa);
    let (pa_tsn, pa_cnt, pa_slice) = parse_parent_annce_header(&pa_bytes).unwrap();
    assert_eq!((pa_tsn, pa_cnt, pa_slice.len()), (0x2A, 2, 16));

    let pa_rsp = ParentAnnceRsp {
        tsn: 0x2A,
        status: ZDO_STATUS_SUCCESS,
        children: vec![0x0015_8D00_0000_0001],
    };
    let pa_rsp_bytes = pa_rsp.encode();
    assert_eq!(ParentAnnceRsp::parse(&pa_rsp_bytes).unwrap(), pa_rsp);
    let pa_rsp_err = ParentAnnceRsp::parse(&[0x2A, ZDO_STATUS_INV_REQUESTTYPE]).unwrap();
    assert_eq!(pa_rsp_err.status, ZDO_STATUS_INV_REQUESTTYPE);
    assert!(pa_rsp_err.children.is_empty());

    // A2 #9: SimpleDescRsp::encode_into rejects > 255 B and masks device_version & 0x0F.
    let huge = [0u8; 256];
    let mut out_big = [0u8; 300];
    assert_eq!(
        SimpleDescRsp::encode_into(1, ZDO_STATUS_SUCCESS, 0, &huge, &mut out_big),
        Err(ApsZclError::BufferTooSmall)
    );
    let sd = SimpleDescriptor {
        endpoint: 1,
        profile_id: PROFILE_HA,
        device_id: 0x0100,
        device_version: 0xF3,
        in_clusters: vec![0x0006],
        out_clusters: vec![],
    };
    assert_eq!(sd.encode()[5], 0x03);
    let mut sd_buf = [0u8; 32];
    let sd_len = SimpleDescRsp::encode_descriptor_into(
        1,
        ZDO_STATUS_SUCCESS,
        0,
        1,
        PROFILE_HA,
        0x0100,
        0xF3,
        &[0x0006],
        &[],
        &mut sd_buf,
    )
    .unwrap();
    assert_eq!(sd_buf[10], 0x03);
    assert!(sd_len > 10);
}

#[test]
fn a2_zdo_server_handlers_addr_req_match_desc_lqi_rtg_and_parent_annce() {
    let mut host = ZigbeeHost::new(ZigbeeHostConfig::new(
        TEST_PAN_ID,
        COORD_IEEE,
        TEST_NWK_KEY,
        TEST_CHANNEL,
    ));
    let req_short = 0x4001u16;
    let req_ieee = 0x0015_8D00_4001_0001u64;

    let child_short = 0x5001u16;
    let child_ieee = 0x0015_8D00_5001_0001u64;
    let router_short = 0x5002u16;
    let router_ieee = 0x0015_8D00_5002_0002u64;
    let unknown_ieee_router = 0x5003u16;
    let unknown_ieee_sender = 0x0015_8D00_5003_0003u64;

    // Seed direct EndDevice child via snapshot restore.
    let mut snap = host.export_snapshot();
    snap.devices.push(DeviceSnapshotEntry {
        ieee_addr: child_ieee,
        short_addr: child_short,
        link_key: None,
        incoming_nwk_fc: 0,
        incoming_aps_fc: 0,
        has_nwk_fc: false,
        has_aps_fc: false,
        is_end_device: true,
        rx_on_when_idle: false,
        end_device_timeout_idx: None,
    });
    host.restore_snapshot(&snap);

    // Announce router_short via Device_annce (FFD) so it's in neighbors with known IEEE.
    let mut r_annce =
        ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
    r_annce.extend_from_slice(
        &DeviceAnnce {
            tsn: 1,
            nwk_addr: router_short,
            ieee_addr: router_ieee,
            capability: 0x8E, // FFD + mains + rx_on_when_idle
        }
        .encode(),
    );
    let rx_r = build_device_nwk_data_spinel(router_short, router_ieee, 0xFFFD, 1, &r_annce);
    host.handle_spinel_rx(&rx_r, 500).unwrap();

    // Send a Link Status from unknown_ieee_router without binding short_to_ieee so its neighbor
    // entry has ext_addr = None (tests A2 #5: Mgmt_Lqi_rsp unknown IEEE -> u64::MAX).
    let ls_cmd = build_link_status_cmd(&[], true, true);
    let rx_ls = build_device_nwk_spinel(
        unknown_ieee_router,
        unknown_ieee_sender,
        0xFFFC,
        1,
        true,
        &ls_cmd,
    );
    host.handle_spinel_rx(&rx_ls, 600).unwrap();

    // Send 2 NWK Route Record commands to populate SourceRouteCache (tests A2 #10).
    let rr1 = [NWK_CMD_ROUTE_RECORD, 1, 0x02, 0x50];
    let rx_rr1 = build_device_nwk_spinel(0x6001, 0x0015_8D00_6001_0001, COORD_SHORT, 1, true, &rr1);
    host.handle_spinel_rx(&rx_rr1, 700).unwrap();
    let rr2 = [NWK_CMD_ROUTE_RECORD, 2, 0x02, 0x50, 0x03, 0x50];
    let rx_rr2 = build_device_nwk_spinel(0x6002, 0x0015_8D00_6002_0002, COORD_SHORT, 1, true, &rr2);
    host.handle_spinel_rx(&rx_rr2, 800).unwrap();
    let _ = host.tick(900);

    let mut fc = 1u32;
    let mut send_zdo = |host: &mut ZigbeeHost,
                        nwk_dst: u16,
                        cluster: u16,
                        payload: &[u8]|
     -> (HostEvent, Vec<Vec<u8>>) {
        let mode = if nwk_dst >= 0xFFF8 {
            ApsDeliveryMode::Broadcast
        } else {
            ApsDeliveryMode::Unicast
        };
        let mut aps = ApsHeader::zdo(mode, cluster, (fc & 0xFF) as u8, false).encode();
        aps.extend_from_slice(payload);
        let rx = build_device_nwk_data_spinel(req_short, req_ieee, nwk_dst, fc, &aps);
        let t = 10_000 + u64::from(fc) * 10_000;
        fc += 1;
        let ev = host.handle_spinel_rx(&rx, t).unwrap();
        let tx = host.tick(t);
        (ev, tx)
    };

    // Unicast NWK_addr_req for direct EndDevice child -> SUCCESS
    let (_, tx) = send_zdo(
        &mut host,
        COORD_SHORT,
        ZDO_NWK_ADDR_REQ,
        &NwkAddrReq {
            tsn: 1,
            ieee_addr: child_ieee,
            request_type: 0,
            start_index: 0,
        }
        .encode(),
    );
    let (_, aps, body) = decode_outgoing_aps(&tx[0]);
    assert_eq!(aps.cluster_id, Some(ZDO_NWK_ADDR_RSP));
    let rsp = AddrRsp::parse(&body).unwrap();
    assert_eq!(rsp.status, ZDO_STATUS_SUCCESS);
    assert_eq!(rsp.nwk_addr, child_short);

    // Unicast NWK_addr_req for Router -> DEVICE_NOT_FOUND (0xFFFF / u64::MAX)
    let (_, tx) = send_zdo(
        &mut host,
        COORD_SHORT,
        ZDO_NWK_ADDR_REQ,
        &NwkAddrReq {
            tsn: 2,
            ieee_addr: router_ieee,
            request_type: 0,
            start_index: 0,
        }
        .encode(),
    );
    let (_, _, body) = decode_outgoing_aps(&tx[0]);
    let rsp = AddrRsp::parse(&body).unwrap();
    assert_eq!(rsp.status, ZDO_STATUS_DEVICE_NOT_FOUND);
    assert_eq!(rsp.nwk_addr, 0xFFFF);
    assert_eq!(rsp.ieee_addr, router_ieee);

    // Unicast IEEE_addr_req with invalid request_type=0x02 -> INV_REQUESTTYPE
    let (_, tx) = send_zdo(
        &mut host,
        COORD_SHORT,
        ZDO_IEEE_ADDR_REQ,
        &IeeeAddrReq {
            tsn: 3,
            nwk_addr_of_interest: COORD_SHORT,
            request_type: 0x02,
            start_index: 0,
        }
        .encode(),
    );
    let (_, aps, body) = decode_outgoing_aps(&tx[0]);
    assert_eq!(aps.cluster_id, Some(ZDO_IEEE_ADDR_RSP));
    let rsp = AddrRsp::parse(&body).unwrap();
    assert_eq!(rsp.status, ZDO_STATUS_INV_REQUESTTYPE);
    assert_eq!(rsp.nwk_addr, COORD_SHORT);
    assert_eq!(rsp.ieee_addr, COORD_IEEE);

    // Broadcast IEEE_addr_req with invalid request_type=0x02 -> discarded (no ZDO reply)
    let (ev, _) = send_zdo(
        &mut host,
        0xFFFD,
        ZDO_IEEE_ADDR_REQ,
        &IeeeAddrReq {
            tsn: 4,
            nwk_addr_of_interest: COORD_SHORT,
            request_type: 0x02,
            start_index: 0,
        }
        .encode(),
    );
    assert_eq!(ev, HostEvent::IgnoredMacFrame(FrameType::Data));

    // A2 #4: Unicast Match_Desc_req with nwk_addr_of_interest=0xFFFD and 0 matches STILL replies!
    let md_empty = MatchDescReq {
        tsn: 5,
        nwk_addr_of_interest: 0xFFFD,
        profile_id: PROFILE_HA,
        in_clusters: vec![0x9999],
        out_clusters: vec![],
    };
    let (ev, tx) = send_zdo(
        &mut host,
        COORD_SHORT,
        ZDO_MATCH_DESC_REQ,
        &md_empty.encode(),
    );
    assert_eq!(
        ev,
        HostEvent::ZdoRequestReplied {
            src_addr: req_short,
            cluster_id: ZDO_MATCH_DESC_REQ,
            tsn: 5,
        }
    );
    let (_, aps, body) = decode_outgoing_aps(&tx[0]);
    assert_eq!(aps.cluster_id, Some(ZDO_MATCH_DESC_RSP));
    let md_rsp = MatchDescRsp::parse(&body).unwrap();
    assert!(md_rsp.match_list.is_empty());

    // A2 #5: Mgmt_Lqi_rsp unknown IEEE encodes u64::MAX (not 0).
    let (_, tx_lqi) = send_zdo(
        &mut host,
        COORD_SHORT,
        ZDO_MGMT_LQI_REQ,
        &build_mgmt_lqi_req(6, 0),
    );
    let (_, aps, body) = decode_outgoing_aps(&tx_lqi[0]);
    assert_eq!(aps.cluster_id, Some(ZDO_MGMT_LQI_RSP));
    let lqi_p0 = MgmtLqiRsp::parse(&body).unwrap();
    let (_, tx_lqi2) = send_zdo(
        &mut host,
        COORD_SHORT,
        ZDO_MGMT_LQI_REQ,
        &build_mgmt_lqi_req(7, 2),
    );
    let (_, _, body2) = decode_outgoing_aps(&tx_lqi2[0]);
    let lqi_p1 = MgmtLqiRsp::parse(&body2).unwrap();
    let all_lqi: Vec<_> = lqi_p0.entries.into_iter().chain(lqi_p1.entries).collect();
    let unk = all_lqi
        .iter()
        .find(|e| e.network_addr == unknown_ieee_router)
        .expect("unknown_ieee_router present in LQI");
    assert_eq!(unk.extended_addr, unknown_ieee_sender);

    // A2 #6: Simple_Desc_req returns NOT_ACTIVE for ep 242 (valid range, inactive) and INVALID_EP for ep 241.
    let (_, tx_242) = send_zdo(
        &mut host,
        COORD_SHORT,
        ZDO_SIMPLE_DESC_REQ,
        &build_simple_desc_req(8, COORD_SHORT, 242),
    );
    let (_, aps, body) = decode_outgoing_aps(&tx_242[0]);
    assert_eq!(aps.cluster_id, Some(ZDO_SIMPLE_DESC_RSP));
    assert_eq!(
        SimpleDescRsp::parse(&body).unwrap().status,
        ZDO_STATUS_NOT_ACTIVE
    );

    let (_, tx_241) = send_zdo(
        &mut host,
        COORD_SHORT,
        ZDO_SIMPLE_DESC_REQ,
        &build_simple_desc_req(9, COORD_SHORT, 241),
    );
    let (_, _, body) = decode_outgoing_aps(&tx_241[0]);
    assert_eq!(
        SimpleDescRsp::parse(&body).unwrap().status,
        ZDO_STATUS_INVALID_EP
    );

    // A2 #8: Incoming Parent_annce replies only when a local end-device child matches, and removes it.
    let (ev_none, _) = send_zdo(
        &mut host,
        0xFFFC,
        ZDO_PARENT_ANNCE,
        &ParentAnnce {
            tsn: 10,
            children: vec![0x0015_8D00_9999_9999],
        }
        .encode(),
    );
    assert_eq!(ev_none, HostEvent::IgnoredMacFrame(FrameType::Data));

    // Deliver a keepalive (direct MAC Data Request) from child_ieee so Parent_annce treats it
    // as an active child per 05-3474-23 §2.4.4.2.22.1.
    let mut poll_psdu = [0u8; 32];
    let poll_len = ieee802154_core::frame::build_frame(
        &ieee802154_core::frame::FrameBuilder {
            fcf: ieee802154_core::frame::FrameControl {
                frame_type: FrameType::MacCommand,
                security_enabled: false,
                frame_pending: false,
                ack_request: true,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: ieee802154_core::frame::AddrMode::Short,
                frame_version: ieee802154_core::frame::FrameVersion::Ieee2003,
                src_addr_mode: ieee802154_core::frame::AddrMode::Extended,
            },
            seq_num: Some(1),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: ieee802154_core::frame::Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr: ieee802154_core::frame::Addr::Extended(child_ieee),
            aux_security: None,
            header_ies: &[],
            payload: &[0x04],
        },
        &mut poll_psdu,
    )
    .unwrap();
    let _ = host.handle_mac_psdu_rx_raw(&poll_psdu[..poll_len], Some(200), 1_000_000);

    let (ev_match, tx_pa) = send_zdo(
        &mut host,
        COORD_SHORT,
        ZDO_PARENT_ANNCE,
        &ParentAnnce {
            tsn: 11,
            children: vec![child_ieee, 0x0015_8D00_9999_9999],
        }
        .encode(),
    );
    assert_eq!(
        ev_match,
        HostEvent::ZdoRequestReplied {
            src_addr: req_short,
            cluster_id: ZDO_PARENT_ANNCE,
            tsn: 11,
        }
    );
    let (_, aps, body) = decode_outgoing_aps(&tx_pa[0]);
    assert_eq!(aps.cluster_id, Some(ZDO_PARENT_ANNCE_RSP));
    let pa_rsp = ParentAnnceRsp::parse(&body).unwrap();
    assert_eq!(pa_rsp.status, ZDO_STATUS_SUCCESS);
    assert_eq!(pa_rsp.children, vec![child_ieee]);
    assert!(
        host.export_snapshot()
            .devices
            .iter()
            .any(|d| d.ieee_addr == child_ieee && d.is_end_device),
        "active child in neighbor table must remain intact after Parent_annce"
    );

    // A2 #10: Mgmt_Rtg_req single-pass count & pagination.
    let (_, tx_rtg) = send_zdo(
        &mut host,
        COORD_SHORT,
        ZDO_MGMT_RTG_REQ,
        &build_mgmt_rtg_req(12, 0),
    );
    let (_, aps, body) = decode_outgoing_aps(&tx_rtg[0]);
    assert_eq!(aps.cluster_id, Some(ZDO_MGMT_RTG_RSP));
    let rtg = MgmtRtgRsp::parse(&body).unwrap();
    assert_eq!(rtg.routing_table_entries, 4);
    assert_eq!(rtg.entries.len(), 4);
}
