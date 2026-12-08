//! Zigbee PRO `05-3474-23` (R23.1) Chapter 3 Broadcast, BTT, Sleepy-Child Buffering &
//! End-Device-Initiator Specification Compliance Suite.
//!
//! Spec references (from `specs/05-3474-23-csg-zigbee-specificationR23.1.pdf`):
//! 1. **§3.6.6 Broadcast Communication (pp. 392–395; R21 §3.6.5), Table 3-80 (p. 392),
//!    Table 3-81 (p. 394), and §3.6.2.2 Reception (p. 373):**
//!    - Incoming multi-hop NWK broadcasts (`0xFFFF`, `0xFFFD`, `0xFFFC`) with `radius > 1`
//!      are rebroadcast once with `radius - 1` (preserving original `src_addr` and `seq_num`,
//!      MAC `dst_addr = 0xFFFF`, `ack_request = false`) and deduplicated in an incoming BTT
//!      keyed on `(src_addr, nwk_seq)` for `9 s` (`nwkNetworkBroadcastDeliveryTime`).
//!    - Incoming NWK broadcasts with `radius <= 1` are consumed locally and NOT rebroadcast.
//! 2. **§3.6.6 `0xFFFF` Broadcast Buffering for Sleepy Children (pp. 394–395, items 1a–1c):**
//!    - Both locally originated and received `NWK_BROADCAST_ALL (0xFFFF)` broadcasts are queued
//!      into `indirect_tx_queue` as MAC unicasts for direct sleepy children (`sleepy_neighbors`),
//!      excluding the NWK source of the broadcast.
//!    - Non-`0xFFFF` broadcasts (`0xFFFD`, `0xFFFC`) are NOT buffered for sleepy children.
//! 3. **§3.3.1.1.8 End Device Initiator (p. 291), §3.6.2.2 Reception (p. 373), &
//!    §3.4.4 Leave Command (p. 303):**
//!    - A 1-hop NWK frame with `end_device_initiator == true` (FCF bit 13) from a short address
//!      NOT in `end_device_children` is dropped and triggers an outbound direct-TX
//!      `NWK Leave (request=1, rejoin=1, remove_children=0, radius=1)` so the orphaned End Device
//!      immediately rejoins a valid parent.
//!    - A 1-hop NWK frame with `end_device_initiator == true` from a known direct child IS
//!      accepted normally, and `end_device_initiator` is cleared when relaying.

#![forbid(unsafe_code)]

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{build_zcl_report_attributes, AttributeReport, ZclValue};
use zigbee_host::nwk::{NWK_BROADCAST_ALL, NWK_BROADCAST_ROUTERS, NWK_BROADCAST_RX_ON_IDLE};
use zigbee_host::{
    build_rejoin_request_cmd, decrypt_nwk_frame, encrypt_nwk_frame, parse_leave_cmd, ApsHeader,
    HostEvent, NwkAuxSecHeader, NwkDiscoverRoute, NwkFrameControl, NwkFrameType, NwkHeader,
    RejoinRequestCmd, ZigbeeHost, ZigbeeHostConfig, BTT_WINDOW_US, CLUSTER_ON_OFF,
    MAC_ASSOC_STATUS_SUCCESS, MAC_CMD_DATA_REQUEST, NWK_CMD_LEAVE,
};

const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 15;
const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const TEST_NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];

fn new_host_with_children(max_children: u8) -> ZigbeeHost {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.max_end_device_children = max_children;
    ZigbeeHost::new(cfg)
}

fn wrap_mac_spinel(
    mac_dst: u16,
    mac_src: u16,
    ack_request: bool,
    seq: u8,
    nwk_bytes: &[u8],
) -> Vec<u8> {
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(seq),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(mac_dst),
            src_pan_id: None,
            src_addr: Addr::Short(mac_src),
            aux_security: None,
            header_ies: &[],
            payload: nwk_bytes,
        },
        &mut psdu,
    )
    .expect("MAC data frame encodes");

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
    .expect("Spinel frame encodes");
    sp_buf[..sp_len].to_vec()
}

fn build_mac_data_request_spinel(src_short: u16, seq: u8) -> Vec<u8> {
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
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
            seq_num: Some(seq),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr: Addr::Short(src_short),
            aux_security: None,
            header_ies: &[],
            payload: &[MAC_CMD_DATA_REQUEST],
        },
        &mut psdu,
    )
    .expect("MAC DataRequest encodes");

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
    .expect("Spinel frame encodes");
    sp_buf[..sp_len].to_vec()
}

fn sample_aps_zcl_report(aps_counter: u8, zcl_tsn: u8) -> Vec<u8> {
    let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, aps_counter, false).encode();
    let zcl = build_zcl_report_attributes(
        zcl_tsn,
        &[AttributeReport {
            attr_id: 0x0000,
            value: ZclValue::Bool(true),
        }],
    );
    aps.extend_from_slice(&zcl);
    aps
}

#[allow(clippy::too_many_arguments)]
fn build_incoming_nwk_data_spinel(
    mac_dst: u16,
    mac_src: u16,
    nwk_dst: u16,
    nwk_src: u16,
    aux_ieee: u64,
    radius: u8,
    nwk_seq: u8,
    nwk_fc: u32,
    end_device_initiator: bool,
    aps_payload: &[u8],
) -> Vec<u8> {
    let mut fcf = NwkFrameControl::data_secured();
    fcf.discover_route = NwkDiscoverRoute::Suppress;
    fcf.end_device_initiator = end_device_initiator;
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: nwk_dst,
        src_addr: nwk_src,
        radius,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, aux_ieee, 0);
    let enc = encrypt_nwk_frame(&hdr, &aux, aps_payload, &TEST_NWK_KEY).expect("NWK encrypts");
    wrap_mac_spinel(mac_dst, mac_src, mac_dst != 0xFFFF, nwk_seq, &enc)
}

/// Register a direct End Device child (sleepy if `!rx_on_when_idle`) via a secured NWK Rejoin Request.
fn join_direct_end_device(
    host: &mut ZigbeeHost,
    short_addr: u16,
    ieee: u64,
    rx_on_when_idle: bool,
    nwk_fc: u32,
    now_us: u64,
) {
    host.import_backup_device(short_addr, ieee, None);
    let capability = if rx_on_when_idle { 0x08 } else { 0x00 }; // RFD (bit 1 = 0), rx_on_when_idle = bit 3
    let req = build_rejoin_request_cmd(&RejoinRequestCmd { capability });
    let mut fcf = NwkFrameControl::command_secured();
    fcf.src_ieee = true;
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: COORD_SHORT,
        src_addr: short_addr,
        radius: 1,
        seq_num: (nwk_fc & 0xFF) as u8,
        dst_ieee: None,
        src_ieee: Some(ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, ieee, 0);
    let enc = encrypt_nwk_frame(&hdr, &aux, &req, &TEST_NWK_KEY).expect("rejoin encrypts");
    let frame = wrap_mac_spinel(COORD_SHORT, short_addr, true, (nwk_fc & 0xFF) as u8, &enc);
    let ev = host
        .handle_spinel_rx(&frame, now_us)
        .expect("rejoin handled");
    assert_eq!(
        ev,
        HostEvent::RejoinResponded {
            device_ieee: ieee,
            assigned_short: short_addr,
            status: MAC_ASSOC_STATUS_SUCCESS,
            secured: true,
        }
    );
    // Drain the Rejoin Response (and any MacSrcMatch updates) so tests start clean.
    let _ = host.tick(now_us);
    if !rx_on_when_idle {
        // Poll once to drain the indirect Rejoin Response queued for the sleepy child.
        let poll = build_mac_data_request_spinel(short_addr, 1);
        let _ = host.handle_spinel_rx(&poll, now_us + 10_000);
        let _ = host.tick(now_us + 10_000);
    }
    assert_eq!(host.indirect_tx_len(ieee), 0);
}

fn extract_stream_raw_psdus(frames: &[Vec<u8>]) -> Vec<Vec<u8>> {
    frames
        .iter()
        .filter_map(|raw| {
            let sp = decode_spinel_frame(raw).ok()?;
            (sp.prop == Some(SpinelProp::StreamRaw)).then(|| sp.payload.to_vec())
        })
        .collect()
}

/// `05-3474-23` §3.6.6 (pp. 392–395), Table 3-80 (p. 392), Table 3-81 (p. 394):
/// Incoming multi-hop NWK broadcasts (`0xFFFF`, `0xFFFD`, `0xFFFC`) with `radius > 1` are
/// rebroadcast once with `radius - 1` (preserving original `src_addr` and `seq_num`), deduplicated
/// in an incoming BTT keyed on `(src_addr, nwk_seq)` for `9 s` (`nwkNetworkBroadcastDeliveryTime`),
/// and accepted again once the 9 s BTT entry expires.
#[test]
fn incoming_multihop_broadcast_relayed_once_and_btt_deduped_for_9s() {
    let router1_short = 0x2001;
    let router1_ieee = 0x0015_8D00_0000_2001;
    let router2_short = 0x2002;
    let router2_ieee = 0x0015_8D00_0000_2002;

    for (idx, &bcast_dst) in [
        NWK_BROADCAST_ALL,
        NWK_BROADCAST_RX_ON_IDLE,
        NWK_BROADCAST_ROUTERS,
    ]
    .iter()
    .enumerate()
    {
        let mut host = new_host_with_children(0);
        host.import_backup_device(router1_short, router1_ieee, None);
        host.import_backup_device(router2_short, router2_ieee, None);
        let t0 = 1_000_000u64;
        let aps = sample_aps_zcl_report(10 + idx as u8, 20 + idx as u8);
        let nwk_seq = 0x40 + idx as u8;

        // First reception from router1 with radius = 5.
        let rx1 = build_incoming_nwk_data_spinel(
            0xFFFF,
            router1_short,
            bcast_dst,
            router1_short,
            router1_ieee,
            5,
            nwk_seq,
            100,
            false,
            &aps,
        );
        let ev1 = host
            .handle_spinel_rx(&rx1, t0)
            .expect("broadcast RX succeeds");
        assert!(
            matches!(ev1, HostEvent::AttributeReports { src_addr, .. } if src_addr == router1_short),
            "expected local ZCL delivery for dst {bcast_dst:#06X}, got {ev1:?}"
        );

        let tx1 = extract_stream_raw_psdus(&host.tick(t0 + 64_000));
        assert_eq!(
            tx1.len(),
            1,
            "expected exactly 1 relayed broadcast for dst {bcast_dst:#06X}"
        );
        let mac = parse_frame(&tx1[0]).expect("relayed MAC parses");
        assert_eq!(mac.prefix.dst_addr, Addr::Short(0xFFFF));
        assert!(
            !mac.prefix.fcf.ack_request,
            "05-3474-23 §3.6.6 p. 392: broadcast SHALL NOT request MAC ACK"
        );
        let nwk =
            decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None).expect("relayed NWK decrypts");
        assert_eq!(nwk.header.dst_addr, bcast_dst);
        assert_eq!(nwk.header.src_addr, router1_short);
        assert_eq!(nwk.header.seq_num, nwk_seq);
        assert_eq!(nwk.header.radius, 4, "radius must decrement by 1 (5 -> 4)");
        assert_eq!(nwk.aux_sec.unwrap().source_ieee, Some(COORD_IEEE));
        assert_eq!(nwk.payload, aps);

        // Duplicate of the same (src_addr = router1_short, seq_num = nwk_seq) relayed by router2
        // within 9 s BTT window (at t0 + 4 s) -> MUST be dropped and NOT rebroadcast.
        let t_dup = t0 + 4_000_000;
        let rx_dup = build_incoming_nwk_data_spinel(
            0xFFFF,
            router2_short,
            bcast_dst,
            router1_short,
            router2_ieee,
            4,
            nwk_seq,
            200,
            false,
            &aps,
        );
        let ev_dup = host
            .handle_spinel_rx(&rx_dup, t_dup)
            .expect("dup broadcast handled");
        assert_eq!(
            ev_dup,
            HostEvent::IgnoredMacFrame(FrameType::Data),
            "duplicate broadcast within 9 s BTT window must be dropped"
        );
        assert!(
            extract_stream_raw_psdus(&host.tick(t_dup)).is_empty(),
            "duplicate broadcast must NOT be rebroadcast"
        );

        // After BTT_WINDOW_US (9 s) expires -> same (src_addr, seq_num) is accepted & relayed again.
        let t_after = t0 + BTT_WINDOW_US + 1;
        let aps2 = sample_aps_zcl_report(30 + idx as u8, 40 + idx as u8);
        let rx_after = build_incoming_nwk_data_spinel(
            0xFFFF,
            router1_short,
            bcast_dst,
            router1_short,
            router1_ieee,
            3,
            nwk_seq,
            101,
            false,
            &aps2,
        );
        let ev_after = host
            .handle_spinel_rx(&rx_after, t_after)
            .expect("post-expiry broadcast succeeds");
        assert!(matches!(ev_after, HostEvent::AttributeReports { .. }));
        let tx_after = extract_stream_raw_psdus(&host.tick(t_after + 64_000));
        assert_eq!(tx_after.len(), 1, "post-9s broadcast must be relayed again");
        let mac_after = parse_frame(&tx_after[0]).unwrap();
        let nwk_after = decrypt_nwk_frame(mac_after.payload, &TEST_NWK_KEY, None).unwrap();
        assert_eq!(nwk_after.header.radius, 2);
    }
}

/// `05-3474-23` §3.6.2.2 (p. 373) & §3.6.6 (p. 394):
/// Incoming broadcasts with `radius <= 1` are consumed locally and MUST NOT be rebroadcast.
#[test]
fn incoming_broadcast_radius_le_1_consumed_locally_not_rebroadcast() {
    let router_short = 0x2005;
    let router_ieee = 0x0015_8D00_0000_2005;

    for (idx, &(bcast_dst, radius)) in [
        (NWK_BROADCAST_ALL, 1u8),
        (NWK_BROADCAST_RX_ON_IDLE, 1u8),
        (NWK_BROADCAST_ROUTERS, 1u8),
        (NWK_BROADCAST_ALL, 0u8),
    ]
    .iter()
    .enumerate()
    {
        let mut host = new_host_with_children(0);
        host.import_backup_device(router_short, router_ieee, None);
        let t0 = 2_000_000u64;
        let aps = sample_aps_zcl_report(50 + idx as u8, 60 + idx as u8);
        let rx = build_incoming_nwk_data_spinel(
            0xFFFF,
            router_short,
            bcast_dst,
            router_short,
            router_ieee,
            radius,
            0x10 + idx as u8,
            10,
            false,
            &aps,
        );
        let ev = host.handle_spinel_rx(&rx, t0).expect("local broadcast RX");
        assert!(
            matches!(ev, HostEvent::AttributeReports { src_addr, .. } if src_addr == router_short),
            "radius={radius} broadcast must still be delivered locally"
        );
        let tx = extract_stream_raw_psdus(&host.tick(t0));
        assert!(
            tx.is_empty(),
            "radius={radius} broadcast to {bcast_dst:#06X} MUST NOT be rebroadcast"
        );
    }
}

/// `05-3474-23` §3.6.6 (pp. 394–395, items 1a–1c):
/// Locally originated `NWK_BROADCAST_ALL (0xFFFF)` broadcasts are queued into `indirect_tx_queue`
/// for direct sleepy children (`sleepy_neighbors`), while `0xFFFD`/`0xFFFC` are NOT.
#[test]
fn locally_originated_broadcast_all_buffered_for_sleepy_children() {
    let mut host = new_host_with_children(8);
    let sed1_short = 0x3001;
    let sed1_ieee = 0x0015_8D00_0000_3001;
    let sed2_short = 0x3002;
    let sed2_ieee = 0x0015_8D00_0000_3002;
    let awake_ed_short = 0x3003;
    let awake_ed_ieee = 0x0015_8D00_0000_3003;

    join_direct_end_device(&mut host, sed1_short, sed1_ieee, false, 1, 100_000);
    join_direct_end_device(&mut host, sed2_short, sed2_ieee, false, 1, 200_000);
    join_direct_end_device(&mut host, awake_ed_short, awake_ed_ieee, true, 1, 300_000);

    // 1. Non-0xFFFF broadcast (0xFFFD) MUST NOT be buffered for sleepy children.
    let aps_fffd = sample_aps_zcl_report(1, 1);
    assert!(host.enqueue_aps_broadcast(NWK_BROADCAST_RX_ON_IDLE, 30, aps_fffd));
    let _ = host.tick(1_000_000);
    assert_eq!(host.indirect_tx_len(sed1_ieee), 0);
    assert_eq!(host.indirect_tx_len(sed2_ieee), 0);

    // 2. Locally originated 0xFFFF broadcast MUST be emitted over MAC broadcast AND buffered
    //    into indirect_tx_queue for both direct sleepy children (not for awake child).
    let aps_ffff = sample_aps_zcl_report(2, 2);
    assert!(host.enqueue_aps_broadcast(NWK_BROADCAST_ALL, 30, aps_ffff.clone()));
    let emitted = extract_stream_raw_psdus(&host.tick(2_000_000));
    assert_eq!(emitted.len(), 1, "MAC broadcast should emit once");
    let bcast_mac = parse_frame(&emitted[0]).unwrap();
    assert_eq!(bcast_mac.prefix.dst_addr, Addr::Short(0xFFFF));

    assert_eq!(host.indirect_tx_len(sed1_ieee), 1);
    assert_eq!(host.indirect_tx_len(sed2_ieee), 1);
    assert_eq!(host.indirect_tx_len(awake_ed_ieee), 0);

    // SED1 polls via MAC DataRequest -> receives MAC unicast carrying the 0xFFFF NWK broadcast.
    let poll = build_mac_data_request_spinel(sed1_short, 7);
    let _ = host
        .handle_spinel_rx(&poll, 2_100_000)
        .expect("SED1 poll handled");
    let poll_tx = extract_stream_raw_psdus(&host.tick(2_100_000));
    assert_eq!(poll_tx.len(), 1);
    let unicast_mac = parse_frame(&poll_tx[0]).unwrap();
    assert_eq!(unicast_mac.prefix.dst_addr, Addr::Short(sed1_short));
    assert!(unicast_mac.prefix.fcf.ack_request);
    let nwk = decrypt_nwk_frame(unicast_mac.payload, &TEST_NWK_KEY, None).unwrap();
    assert_eq!(nwk.header.dst_addr, NWK_BROADCAST_ALL);
    assert_eq!(nwk.header.src_addr, COORD_SHORT);
    assert_eq!(nwk.payload, aps_ffff);
}

/// `05-3474-23` §3.6.6 (pp. 394–395, items 1a–1c) & §3.3.1.1.8 (p. 291):
/// Received `0xFFFF` broadcasts are buffered into `indirect_tx_queue` for all direct sleepy
/// children EXCEPT the NWK source of the broadcast; `end_device_initiator` is cleared on relay.
#[test]
fn incoming_broadcast_all_buffered_for_sleepy_children_excluding_originator() {
    let mut host = new_host_with_children(8);
    let sed1_short = 0x3011;
    let sed1_ieee = 0x0015_8D00_0000_3011;
    let sed2_short = 0x3012;
    let sed2_ieee = 0x0015_8D00_0000_3012;
    let router_short = 0x2010;
    let router_ieee = 0x0015_8D00_0000_2010;

    join_direct_end_device(&mut host, sed1_short, sed1_ieee, false, 1, 100_000);
    join_direct_end_device(&mut host, sed2_short, sed2_ieee, false, 1, 200_000);
    host.import_backup_device(router_short, router_ieee, None);

    // Case A: Router originates 0xFFFF broadcast with radius = 5 -> BOTH SED1 and SED2 buffer it.
    let aps_a = sample_aps_zcl_report(11, 11);
    let rx_a = build_incoming_nwk_data_spinel(
        0xFFFF,
        router_short,
        NWK_BROADCAST_ALL,
        router_short,
        router_ieee,
        5,
        0x71,
        10,
        false,
        &aps_a,
    );
    let _ = host.handle_spinel_rx(&rx_a, 1_000_000).unwrap();
    let _ = host.tick(1_000_000);
    assert_eq!(host.indirect_tx_len(sed1_ieee), 1);
    assert_eq!(host.indirect_tx_len(sed2_ieee), 1);

    // Drain SED1 & SED2 indirect queues before Case B.
    let _ = host.handle_spinel_rx(&build_mac_data_request_spinel(sed1_short, 2), 1_100_000);
    let _ = host.handle_spinel_rx(&build_mac_data_request_spinel(sed2_short, 3), 1_100_000);
    let _ = host.tick(1_100_000);
    assert_eq!(host.indirect_tx_len(sed1_ieee), 0);
    assert_eq!(host.indirect_tx_len(sed2_ieee), 0);

    // Case B: SED1 itself originates 0xFFFF broadcast (with end_device_initiator = true) ->
    // SED2 buffers it, SED1 does NOT buffer its own broadcast back to itself, and relayed
    // broadcast clears end_device_initiator = false (05-3474-23 §3.3.1.1.8 p. 291).
    let aps_b = sample_aps_zcl_report(12, 12);
    let rx_b = build_incoming_nwk_data_spinel(
        COORD_SHORT,
        sed1_short,
        NWK_BROADCAST_ALL,
        sed1_short,
        sed1_ieee,
        5,
        0x72,
        2,
        true,
        &aps_b,
    );
    let ev_b = host.handle_spinel_rx(&rx_b, 2_000_000).unwrap();
    assert!(matches!(ev_b, HostEvent::AttributeReports { src_addr, .. } if src_addr == sed1_short));

    let tx_b = extract_stream_raw_psdus(&host.tick(2_000_000 + 64_000));
    assert_eq!(tx_b.len(), 1);
    let mac_b = parse_frame(&tx_b[0]).unwrap();
    let nwk_b = decrypt_nwk_frame(mac_b.payload, &TEST_NWK_KEY, None).unwrap();
    assert_eq!(nwk_b.header.src_addr, sed1_short);
    assert_eq!(nwk_b.header.seq_num, 0x72);
    assert_eq!(nwk_b.header.radius, 4);
    assert!(
        !nwk_b.header.frame_ctrl.end_device_initiator,
        "05-3474-23 §3.3.1.1.8 p. 291: parent SHALL clear end_device_initiator when relaying"
    );

    assert_eq!(
        host.indirect_tx_len(sed1_ieee),
        0,
        "05-3474-23 §3.6.6 p. 394 item 1.b: originator SED MUST NOT receive its own broadcast back"
    );
    assert_eq!(host.indirect_tx_len(sed2_ieee), 1);
}

/// `05-3474-23` §3.3.1.1.8 (p. 291), §3.6.2.2 (p. 373), & §3.4.4 (p. 303):
/// A 1-hop NWK frame with `end_device_initiator == true` (FCF bit 13) from a short address NOT
/// in `end_device_children` is dropped and triggers an outbound direct-TX
/// `NWK Leave (request=1, rejoin=1, remove_children=0, radius=1)`.
#[test]
fn end_device_initiator_from_non_child_triggers_nwk_leave_rejoin() {
    let mut host = new_host_with_children(8);
    let orphan_short = 0x4001;
    let orphan_ieee = 0x0015_8D00_0000_4001;
    let aps = sample_aps_zcl_report(1, 1);

    let rx = build_incoming_nwk_data_spinel(
        COORD_SHORT,
        orphan_short,
        COORD_SHORT,
        orphan_short,
        orphan_ieee,
        5,
        0x55,
        10,
        true, // FCF bit 13 = end_device_initiator
        &aps,
    );
    let ev = host
        .handle_spinel_rx(&rx, 1_000_000)
        .expect("orphan frame handled");
    assert_eq!(
        ev,
        HostEvent::IgnoredMacFrame(FrameType::Data),
        "05-3474-23 §3.6.2.2 p. 373: frame from non-child with end_device_initiator=1 SHALL be dropped"
    );

    // Must be sent via direct TX (IndirectTx = FALSE), NOT queued in indirect_tx_queue.
    assert_eq!(host.indirect_tx_len(orphan_ieee), 0);
    let tx = extract_stream_raw_psdus(&host.tick(1_000_000));
    assert_eq!(tx.len(), 1, "expected 1 outbound NWK Leave frame");

    let mac = parse_frame(&tx[0]).expect("Leave MAC parses");
    assert_eq!(mac.prefix.dst_addr, Addr::Short(orphan_short));
    assert!(mac.prefix.fcf.ack_request);

    let nwk = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None).expect("Leave NWK decrypts");
    assert_eq!(nwk.header.frame_ctrl.frame_type, NwkFrameType::Command);
    assert_eq!(nwk.header.dst_addr, orphan_short);
    assert_eq!(nwk.header.src_addr, COORD_SHORT);
    assert_eq!(
        nwk.header.radius, 1,
        "05-3474-23 §3.4.4.2 p. 303: Leave radius SHALL be 1"
    );
    assert_eq!(nwk.header.src_ieee, Some(COORD_IEEE));
    assert_eq!(nwk.header.dst_ieee, Some(orphan_ieee));
    assert_eq!(nwk.payload.first(), Some(&NWK_CMD_LEAVE));

    let leave = parse_leave_cmd(&nwk.payload).expect("Leave cmd parses");
    assert!(leave.request, "Leave request bit SHALL be 1");
    assert!(leave.rejoin, "Leave rejoin bit SHALL be 1");
    assert!(
        !leave.remove_children,
        "Leave remove_children bit SHALL be 0"
    );
}

/// `05-3474-23` §3.6.2.2 (p. 373, item 2a):
/// A 1-hop NWK frame with `end_device_initiator == true` from a known direct child in
/// `end_device_children` is accepted and processed normally without sending `NWK Leave`.
#[test]
fn end_device_initiator_from_known_child_accepted_normally() {
    let mut host = new_host_with_children(8);
    let child_short = 0x3055;
    let child_ieee = 0x0015_8D00_0000_3055;

    join_direct_end_device(&mut host, child_short, child_ieee, false, 1, 100_000);

    let aps = sample_aps_zcl_report(3, 3);
    let rx = build_incoming_nwk_data_spinel(
        COORD_SHORT,
        child_short,
        COORD_SHORT,
        child_short,
        child_ieee,
        5,
        0x56,
        2,
        true, // FCF bit 13 = end_device_initiator
        &aps,
    );
    let ev = host
        .handle_spinel_rx(&rx, 500_000)
        .expect("known child frame handled");
    assert!(
        matches!(ev, HostEvent::AttributeReports { src_addr, .. } if src_addr == child_short),
        "known child frame must be processed normally, got {ev:?}"
    );
    assert!(
        extract_stream_raw_psdus(&host.tick(500_000)).is_empty(),
        "known child MUST NOT receive NWK Leave"
    );
}
