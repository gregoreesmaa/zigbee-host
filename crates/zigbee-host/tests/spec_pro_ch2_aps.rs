//! Zigbee PRO Chapter 2 (APS) & ZCL Chapter 2 / Chapter 5 compliance specification tests.
//!
//! Spec references (verified against local CSA PDFs):
//! - `05-3474-23-csg-zigbee-specificationR23.1.pdf`:
//!   - §2.2.5 Frame Formats & §2.2.5.1.1 Frame Control Field (PDF pp. 85–88)
//!   - §2.2.8.4.2 Reception and Rejection — APS duplicate rejection table (PDF pp. 101–102)
//!   - §2.2.8.4.3.1 No Acknowledgement — `ack_request == 0` MUST NOT be acknowledged (PDF p. 102)
//! - `07-5123-08-Zigbee-Cluster-Library.pdf`:
//!   - §2.4.1 General Frame Format / §2.4.1.1 Frame Control Field (Figure 2-3) & §2.4.1.1.4
//!     Disable Default Response (PDF pp. 60–61, Pages 2-8..2-9)
//!   - §2.5.12.2 Default Response generation rules (PDF p. 81, Page 2-29)
//!   - §5.2.2.3 Color Control Commands Received Table 5.13 (PDF pp. 384–385, Pages 5-14..5-15),
//!     §5.2.2.3.4 `Move to Hue` (`0x00`, PDF pp. 386–387),
//!     §5.2.2.3.7 `Move to Saturation` (`0x03`, PDF p. 390)

#![forbid(unsafe_code)]

use ieee802154_core::aes_ccm::{ccm_star_encrypt, SecurityLevel};
use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{build_zcl_report_attributes, UpdateDeviceCommand, UpdateDeviceStatus};
use zigbee_host::{
    build_zigbee_nonce, encrypt_nwk_frame, ApsHeader, AttributeReport, BroadcastTx,
    CoalescedZclCmd, HostEvent, NwkAuxSecHeader, NwkFrameControl, NwkHeader, RequestKeyCommand,
    ScheduledTx, StormShaper, StormShaperConfig, ZclDirection, ZclFrameType, ZclHeader, ZclValue,
    ZigbeeHost, ZigbeeHostConfig, ZigbeeKeyType, APS_DUP_TTL_US, CLUSTER_COLOR_CONTROL,
    CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF, PROFILE_HA, REQUEST_KEY_TYPE_TC_LINK_KEY,
    ZIGBEE_ALLIANCE_09_KEY,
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
    .expect("Spinel frame encodes");
    sp_buf[..sp_len].to_vec()
}

fn build_device_nwk_data_spinel(
    src_short: u16,
    src_ieee: u64,
    dst_short: u16,
    mac_dst: u16,
    nwk_fc: u32,
    aps_payload: &[u8],
) -> Vec<u8> {
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: dst_short,
        src_addr: src_short,
        radius: 10,
        seq_num: (nwk_fc & 0xFF) as u8,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, 0);
    let enc_nwk =
        encrypt_nwk_frame(&nwk_hdr, &aux, aps_payload, &TEST_NWK_KEY).expect("NWK encrypt");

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
    .expect("MAC frame builds");
    wrap_psdu_in_spinel(&psdu[..psdu_len])
}

fn encrypt_aps_frame(
    aps_hdr: &[u8],
    aps_fc: u32,
    src_ieee: u64,
    key: &[u8; 16],
    plaintext: &[u8],
) -> Vec<u8> {
    let aux = NwkAuxSecHeader {
        key_type: ZigbeeKeyType::DataKey,
        extended_nonce: true,
        sec_ctrl_upper: 0,
        frame_counter: aps_fc,
        source_ieee: Some(src_ieee),
        key_seq_num: None,
    };
    let mut aad = Vec::with_capacity(aps_hdr.len() + aux.encoded_len());
    aad.extend_from_slice(aps_hdr);
    aad.extend_from_slice(&aux.encode_crypto());
    let mut ct = plaintext.to_vec();
    let nonce = build_zigbee_nonce(src_ieee, aps_fc, aux.sec_ctrl_crypto());
    let mut mic = [0u8; 4];
    ccm_star_encrypt(
        key,
        &nonce,
        &aad,
        &mut ct,
        SecurityLevel::EncMic32,
        &mut mic,
    )
    .expect("APS CCM* encrypt");

    let mut out = aps_hdr.to_vec();
    out.extend_from_slice(&aux.encode_wire());
    out.extend_from_slice(&ct);
    out.extend_from_slice(&mic);
    out
}

fn build_report_on_off_aps(aps_counter: u8, ack_request: bool, on: bool) -> Vec<u8> {
    let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, aps_counter, ack_request).encode();
    let zcl = build_zcl_report_attributes(
        aps_counter,
        &[AttributeReport {
            attr_id: 0x0000,
            value: ZclValue::Bool(on),
        }],
    );
    aps.extend_from_slice(&zcl);
    aps
}

// ============================================================================
// 1. Zigbee PRO `05-3474-23` §2.2.8.4.2 (PDF pp. 101-102) & §2.2.8.4.3.1 (p. 102):
//    APS Duplicate Rejection for unicast frames with `ack_request == false`.
// ============================================================================

#[test]
fn aps_unicast_data_ack_request_false_rejects_duplicate_within_8s_without_ack() {
    let cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    let mut host = ZigbeeHost::new(cfg);

    let dev_short = 0x2410u16;
    let dev_ieee = 0x0015_8D00_2410_0001u64;
    let t0 = 10_000_000u64;

    // 1. Initial unicast APS Data frame with ack_request = false (AR=0) -> delivered, NO APS ACK.
    let aps_payload = build_report_on_off_aps(0x33, false, true);
    let rx1 = build_device_nwk_data_spinel(
        dev_short,
        dev_ieee,
        COORD_SHORT,
        COORD_SHORT,
        1,
        &aps_payload,
    );
    let ev1 = host.handle_spinel_rx(&rx1, t0).expect("initial RX");
    assert!(
        matches!(ev1, HostEvent::AttributeReports { src_addr, .. } if src_addr == dev_short),
        "expected AttributeReports, got {ev1:?}"
    );
    assert!(
        host.tick(t0).is_empty(),
        "05-3474-23 §2.2.8.4.3.1 (p. 102): AR=0 frame MUST NOT emit an APS ACK"
    );

    // 2. Duplicate (dev_short, aps_counter=0x33) with ack_request = false within 8 s TTL ->
    //    MUST be rejected as DuplicateApsFrame and MUST NOT emit an APS ACK.
    let rx2 = build_device_nwk_data_spinel(
        dev_short,
        dev_ieee,
        COORD_SHORT,
        COORD_SHORT,
        2,
        &aps_payload,
    );
    let ev2 = host
        .handle_spinel_rx(&rx2, t0 + APS_DUP_TTL_US - 1)
        .expect("duplicate RX");
    assert_eq!(
        ev2,
        HostEvent::DuplicateApsFrame {
            src_addr: dev_short,
            aps_counter: 0x33,
        },
        "05-3474-23 §2.2.8.4.2 (pp. 101-102): duplicate unicast APS Data with ack_request=false MUST be rejected within 8 s"
    );
    assert!(
        host.tick(t0 + APS_DUP_TTL_US - 1).is_empty(),
        "duplicate AR=0 frame MUST NOT emit an APS ACK"
    );

    // 3. Same (dev_short, aps_counter=0x33) at exact 8 s TTL expiry -> accepted again.
    let rx3 = build_device_nwk_data_spinel(
        dev_short,
        dev_ieee,
        COORD_SHORT,
        COORD_SHORT,
        3,
        &aps_payload,
    );
    let ev3 = host
        .handle_spinel_rx(&rx3, t0 + APS_DUP_TTL_US)
        .expect("post-TTL RX");
    assert!(
        matches!(ev3, HostEvent::AttributeReports { src_addr, .. } if src_addr == dev_short),
        "after 8 s TTL expiry, counter must be accepted again, got {ev3:?}"
    );
}

#[test]
fn aps_unicast_command_ack_request_false_rejects_non_tclk_dup_but_allows_tclk_retries() {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.tclk_rng_seed = Some([0x42; 32]);
    let mut host = ZigbeeHost::new(cfg);

    let router_short = 0x2500u16;
    let router_ieee = 0x0015_8D00_2500_0001u64;
    host.import_backup_device(router_short, router_ieee, None);
    let child_short = 0x2501u16;
    let child_ieee = 0x0015_8D00_2501_0002u64;
    let t0 = 20_000_000u64;
    host.permit_join(120, t0);

    // Part A: Non-TCLK unicast APS Command (Update-Device, cmd 0x06) with ack_request = false.
    let mut upd_aps = ApsHeader::command(0x44, false, false).encode();
    upd_aps.extend_from_slice(
        &UpdateDeviceCommand {
            device_ieee: child_ieee,
            device_short: child_short,
            status: UpdateDeviceStatus::StandardUnsecuredJoin,
        }
        .encode(),
    );

    let rx_upd1 = build_device_nwk_data_spinel(
        router_short,
        router_ieee,
        COORD_SHORT,
        COORD_SHORT,
        1,
        &upd_aps,
    );
    let ev_upd1 = host
        .handle_spinel_rx(&rx_upd1, t0 + 1_000)
        .expect("first Update-Device");
    assert!(
        matches!(ev_upd1, HostEvent::UpdateDevice { ref cmd, .. } if cmd.device_short == child_short),
        "expected UpdateDevice, got {ev_upd1:?}"
    );
    let _ = host.tick(t0 + 1_000);

    // Duplicate Update-Device with same (router_short, aps_counter=0x44) and ack_request=false
    // within 8 s TTL MUST be rejected as DuplicateApsFrame.
    let rx_upd2 = build_device_nwk_data_spinel(
        router_short,
        router_ieee,
        COORD_SHORT,
        COORD_SHORT,
        2,
        &upd_aps,
    );
    let ev_upd2 = host
        .handle_spinel_rx(&rx_upd2, t0 + 500_000)
        .expect("duplicate Update-Device");
    assert_eq!(
        ev_upd2,
        HostEvent::DuplicateApsFrame {
            src_addr: router_short,
            aps_counter: 0x44,
        },
        "05-3474-23 §2.2.8.4.2 (pp. 101-102): duplicate non-TCLK APS Command with ack_request=false MUST be rejected"
    );

    // Part B: TCLK Request-Key (cmd 0x08) retry with ack_request = false MUST NOT be suppressed!
    let req_key_plain = RequestKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        partner_ieee: None,
    }
    .encode();
    let req_key_hdr = ApsHeader::command(0x77, true, false).encode();
    let req_key_aps = encrypt_aps_frame(
        &req_key_hdr,
        1,
        child_ieee,
        &ZIGBEE_ALLIANCE_09_KEY,
        &req_key_plain,
    );

    let rx_rk1 = build_device_nwk_data_spinel(
        child_short,
        child_ieee,
        COORD_SHORT,
        COORD_SHORT,
        10,
        &req_key_aps,
    );
    let ev_rk1 = host
        .handle_spinel_rx(&rx_rk1, t0 + 1_000_000)
        .expect("first Request-Key");
    assert!(
        matches!(ev_rk1, HostEvent::TclkRequested { src_addr, .. } if src_addr == child_short),
        "expected RequestKey, got {ev_rk1:?}"
    );
    let _ = host.tick(t0 + 1_000_000);

    // Retry with identical (child_short, aps_counter=0x77, ack_request=false) and fresh aps_fc=2
    // MUST re-dispatch (not suppressed by APS duplicate table)!
    let req_key_aps_retry = encrypt_aps_frame(
        &req_key_hdr,
        2,
        child_ieee,
        &ZIGBEE_ALLIANCE_09_KEY,
        &req_key_plain,
    );
    let rx_rk2 = build_device_nwk_data_spinel(
        child_short,
        child_ieee,
        COORD_SHORT,
        COORD_SHORT,
        11,
        &req_key_aps_retry,
    );
    let ev_rk2 = host
        .handle_spinel_rx(&rx_rk2, t0 + 2_000_000)
        .expect("retried Request-Key must not be rejected as duplicate or replay");
    assert!(
        matches!(ev_rk2, HostEvent::TclkRequested { src_addr, .. } if src_addr == child_short),
        "TCLK Request-Key retry with ack_request=false MUST be re-dispatched, got {ev_rk2:?}"
    );
}

// ============================================================================
// 2. ZCL `07-5123-08` Ch 5 §5.2.2.3 (Table 5.13, PDF pp. 384-385; §5.2.2.3.4
//    Move to Hue 0x00, pp. 386-387; §5.2.2.3.7 Move to Saturation 0x03, p. 390):
//    Orthogonal Color Control commands MUST NOT overwrite/cancel each other.
// ============================================================================

fn build_zcl_cmd(disable_default_response: bool, tsn: u8, cmd_id: u8, body: &[u8]) -> Vec<u8> {
    let mut hdr = ZclHeader {
        frame_type: ZclFrameType::ClusterSpecific,
        manufacturer_code: None,
        direction: ZclDirection::ClientToServer,
        disable_default_response,
        tsn,
        cmd_id,
    }
    .encode();
    hdr.extend_from_slice(body);
    hdr
}

#[test]
fn zcl_color_control_move_to_hue_and_move_to_saturation_do_not_overwrite_in_unicast_or_groupcast() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());

    // A. Unicast queue: MoveToHue (0x00) followed by MoveToSaturation (0x03) MUST BOTH remain queued.
    let hue_zcl = build_zcl_cmd(true, 1, 0x00, &[0x80, 0x00, 0x0A, 0x00]); // Hue=128, Dir=0, Time=10
    let sat_zcl = build_zcl_cmd(true, 2, 0x03, &[0xFE, 0x0A, 0x00]); // Sat=254, Time=10
    assert!(shaper.enqueue_unicast(
        0x3001,
        1,
        1,
        CLUSTER_COLOR_CONTROL,
        PROFILE_HA,
        hue_zcl.clone()
    ));
    assert!(shaper.enqueue_unicast(
        0x3001,
        1,
        1,
        CLUSTER_COLOR_CONTROL,
        PROFILE_HA,
        sat_zcl.clone()
    ));
    assert_eq!(
        shaper.queued_unicast_count(),
        2,
        "07-5123-08 §5.2.2.3.4/§5.2.2.3.7 (pp. 386-390): MoveToSaturation (0x03) MUST NOT overwrite queued MoveToHue (0x00)"
    );

    // Emit MoveToHue so it is in-flight; enqueueing another MoveToSaturation MUST NOT cancel in-flight MoveToHue!
    let tx1 = shaper.tick(10_000);
    assert_eq!(tx1.len(), 1);
    assert_eq!(shaper.in_flight_count(), 1);
    let sat_zcl_2 = build_zcl_cmd(true, 3, 0x03, &[0xC0, 0x0A, 0x00]);
    assert!(shaper.enqueue_unicast(
        0x3001,
        1,
        1,
        CLUSTER_COLOR_CONTROL,
        PROFILE_HA,
        sat_zcl_2.clone()
    ));
    assert_eq!(
        shaper.in_flight_count(),
        1,
        "MoveToSaturation (0x03) MUST NOT cancel in-flight MoveToHue (0x00)"
    );
    // Meanwhile, the two MoveToSaturation commands DID coalesce with each other (still 1 queued).
    assert_eq!(
        shaper.queued_unicast_count(),
        1,
        "consecutive MoveToSaturation (0x03) commands SHOULD still coalesce"
    );

    // B. Groupcast broadcast queue: MoveToHue (0x00) followed by MoveToSaturation (0x03) for same group.
    let make_group_color = |cmd_id: u8, body: &[u8]| {
        let mut aps = ApsHeader::groupcast_ha(0x0010, 1, CLUSTER_COLOR_CONTROL, 1).encode();
        aps.extend_from_slice(&build_zcl_cmd(true, 1, cmd_id, body));
        BroadcastTx {
            dst_addr: 0xFFFD,
            is_nwk_command: false,
            radius: 30,
            payload: aps,
        }
    };
    assert!(shaper.enqueue_broadcast_at(make_group_color(0x00, &[0x40, 0x00, 0x05, 0x00]), 20_000));
    assert!(shaper.enqueue_broadcast_at(make_group_color(0x03, &[0xE0, 0x05, 0x00]), 21_000));
    assert_eq!(
        shaper.queued_broadcast_count(),
        2,
        "07-5123-08 §5.2.2.3.4/§5.2.2.3.7: groupcast MoveToSaturation (0x03) MUST NOT overwrite queued MoveToHue (0x00)"
    );

    // C. Full-group coalescing window (`enqueue_light_zcl`): MoveToHue + MoveToSaturation for both members
    //    MUST produce two distinct groupcasts (not drop MoveToHue).
    let mut shaper2 = StormShaper::new(StormShaperConfig::default());
    shaper2.register_group(0x0020, [0x4001, 0x4002]);
    let hue_cmd = CoalescedZclCmd {
        cluster_id: CLUSTER_COLOR_CONTROL,
        cmd_id: 0x00,
        payload: [0x80, 0x00, 0x05, 0x00, 0, 0, 0, 0],
        payload_len: 4,
    };
    let sat_cmd = CoalescedZclCmd {
        cluster_id: CLUSTER_COLOR_CONTROL,
        cmd_id: 0x03,
        payload: [0xFE, 0x05, 0x00, 0, 0, 0, 0, 0],
        payload_len: 3,
    };
    assert!(shaper2.enqueue_light_zcl(0x4001, 1, hue_cmd, 0));
    assert!(shaper2.enqueue_light_zcl(0x4002, 1, hue_cmd, 1_000));
    assert!(shaper2.enqueue_light_zcl(0x4001, 1, sat_cmd, 2_000));
    assert!(shaper2.enqueue_light_zcl(0x4002, 1, sat_cmd, 3_000));

    let flush1 = shaper2.tick(100_000);
    assert!(
        flush1.iter().any(|tx| matches!(
            tx,
            ScheduledTx::GroupcastZcl { group_id: 0x0020, cmd, .. } if cmd.cmd_id == 0x00
        )),
        "first flushed groupcast must be MoveToHue (0x00), got {flush1:?}"
    );
    let flush2 = shaper2.tick(700_000);
    assert!(
        flush2.iter().any(|tx| matches!(
            tx,
            ScheduledTx::GroupcastZcl { group_id: 0x0020, cmd, .. } if cmd.cmd_id == 0x03
        )),
        "second flushed groupcast must be MoveToSaturation (0x03), got {flush2:?}"
    );
}

// ============================================================================
// 3. ZCL `07-5123-08` Ch 2 §2.4.1.1 (Figure 2-3, PDF p. 60), §2.4.1.1.4
//    Disable Default Response (PDF p. 61), & §2.5.12.2 (PDF p. 81):
//    Commands with `disable_default_response == false` (bit 4 = 0) are awaiting
//    a ZCL Default Response for their TSN and MUST NOT be silently swallowed.
// ============================================================================

#[test]
fn zcl_disable_default_response_false_prevents_silent_swallowing_in_storm_shaper() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());

    // 1. Two queued LevelControl commands with disable_default_response = false (FCF = 0x01):
    //    the caller awaits a Default Response for TSN 1 AND TSN 2, so neither may be dropped.
    let lvl_expect_rsp_1 = build_zcl_cmd(false, 1, 0x04, &[100, 10, 0]);
    let lvl_expect_rsp_2 = build_zcl_cmd(false, 2, 0x04, &[200, 10, 0]);
    assert_eq!(lvl_expect_rsp_1[0], 0x01);
    assert_eq!(lvl_expect_rsp_2[0], 0x01);

    assert!(shaper.enqueue_unicast(
        0x5001,
        1,
        1,
        CLUSTER_LEVEL_CONTROL,
        PROFILE_HA,
        lvl_expect_rsp_1
    ));
    assert!(shaper.enqueue_unicast(
        0x5001,
        1,
        1,
        CLUSTER_LEVEL_CONTROL,
        PROFILE_HA,
        lvl_expect_rsp_2
    ));
    assert_eq!(
        shaper.queued_unicast_count(),
        2,
        "07-5123-08 §2.4.1.1.4 (p. 61) & §2.5.12.2 (p. 81): ZCL commands with Disable Default Response = 0 MUST NOT be silently overwritten"
    );

    // 2. An in-flight OnOff command with disable_default_response = false (FCF = 0x01) MUST NOT
    //    be cancelled when a newer OnOff command with disable_default_response = true arrives.
    let mut shaper2 = StormShaper::new(StormShaperConfig::default());
    let on_expect_rsp = build_zcl_cmd(false, 10, 0x01, &[]);
    assert!(shaper2.enqueue_unicast(0x5002, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, on_expect_rsp));
    let emitted = shaper2.tick(10_000);
    assert_eq!(emitted.len(), 1);
    assert_eq!(shaper2.in_flight_count(), 1);

    let off_no_rsp = build_zcl_cmd(true, 11, 0x00, &[]);
    assert_eq!(off_no_rsp[0], 0x11);
    assert!(shaper2.enqueue_unicast(0x5002, 1, 1, CLUSTER_ON_OFF, PROFILE_HA, off_no_rsp));
    assert_eq!(
        shaper2.in_flight_count(),
        1,
        "in-flight command awaiting Default Response (FCF bit 4 = 0) MUST NOT be silently cancelled"
    );

    // 3. Contrast: two queued LevelControl commands with disable_default_response = true (FCF = 0x11)
    //    DO coalesce as intended (no Default Response expected on success).
    let mut shaper3 = StormShaper::new(StormShaperConfig::default());
    let lvl_no_rsp_1 = build_zcl_cmd(true, 20, 0x04, &[100, 10, 0]);
    let lvl_no_rsp_2 = build_zcl_cmd(true, 21, 0x04, &[200, 10, 0]);
    assert_eq!(lvl_no_rsp_1[0], 0x11);
    assert!(shaper3.enqueue_unicast(
        0x5003,
        1,
        1,
        CLUSTER_LEVEL_CONTROL,
        PROFILE_HA,
        lvl_no_rsp_1
    ));
    assert!(shaper3.enqueue_unicast(
        0x5003,
        1,
        1,
        CLUSTER_LEVEL_CONTROL,
        PROFILE_HA,
        lvl_no_rsp_2
    ));
    assert_eq!(
        shaper3.queued_unicast_count(),
        1,
        "ZCL actuator commands with Disable Default Response = 1 SHOULD still coalesce"
    );
}
