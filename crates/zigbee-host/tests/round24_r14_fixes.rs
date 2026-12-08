//! Targeted regression tests for Round 14 consolidated audit fixes
//! (`S11-1`, `S12-1`, `N4-1`, `S11-2`).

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
    ApsDeliveryMode, DeviceAnnce, RequestKeyCommand, REQUEST_KEY_TYPE_TC_LINK_KEY, ZDO_DEVICE_ANNCE,
};
use zigbee_host::nwk::{
    build_end_device_timeout_req_cmd, build_rejoin_request_cmd, build_zigbee_nonce,
    EndDeviceTimeoutReqCmd, RejoinRequestCmd, ZigbeeKeyType, NWK_BROADCAST_RX_ON_IDLE,
    NWK_CMD_LEAVE,
};
use zigbee_host::{
    decrypt_nwk_frame, encrypt_nwk_frame, ApsHeader, CoalescedZclCmd, HostError, HostEvent,
    NwkAuxSecHeader, NwkError, NwkFrameControl, NwkFrameType, NwkHeader, ScheduledTx, StormShaper,
    StormShaperConfig, ZigbeeHost, ZigbeeHostConfig, CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF,
    MAX_DEVICES, PROFILE_HA,
};

const PAN_ID: u16 = 0x1A62;
const CHANNEL: u8 = 15;
const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_1122_3344;
const NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];

fn make_host() -> ZigbeeHost {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.max_end_device_children = 8;
    cfg.tclk_rng_seed = Some([0x42u8; 32]);
    ZigbeeHost::new(cfg)
}

fn wrap_psdu_spinel(psdu: &[u8]) -> Vec<u8> {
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

fn encrypt_aps_cmd(
    aps_counter: u8,
    aps_fc: u32,
    src_ieee: u64,
    key: &[u8; 16],
    plaintext: &[u8],
) -> Vec<u8> {
    let aps_hdr = ApsHeader::command(aps_counter, true, false).encode();
    let aux = NwkAuxSecHeader {
        key_type: ZigbeeKeyType::DataKey,
        extended_nonce: true,
        sec_ctrl_upper: 0,
        frame_counter: aps_fc,
        source_ieee: Some(src_ieee),
        key_seq_num: None,
    };
    let mut aad = Vec::with_capacity(aps_hdr.len() + aux.encoded_len());
    aad.extend_from_slice(&aps_hdr);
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
    .unwrap();
    let mut out = Vec::with_capacity(aps_hdr.len() + aux.encoded_len() + ct.len() + 4);
    out.extend_from_slice(&aps_hdr);
    out.extend_from_slice(&aux.encode_wire());
    out.extend_from_slice(&ct);
    out.extend_from_slice(&mic);
    out
}

#[allow(clippy::too_many_arguments)]
fn build_secured_nwk_rx(
    mac_src: Addr,
    mac_dst: Addr,
    nwk_src: u16,
    nwk_dst: u16,
    nwk_src_ieee: Option<u64>,
    aux_src_ieee: u64,
    nwk_fc: u32,
    nwk_seq: u8,
    mac_seq: u8,
    frame_type: NwkFrameType,
    end_device_initiator: bool,
    payload: &[u8],
) -> Vec<u8> {
    let mut fcf = match frame_type {
        NwkFrameType::Data => NwkFrameControl::data_secured(),
        NwkFrameType::Command => NwkFrameControl::command_secured(),
    };
    fcf.src_ieee = nwk_src_ieee.is_some();
    fcf.end_device_initiator = end_device_initiator;
    let nwk_hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: nwk_dst,
        src_addr: nwk_src,
        radius: 5,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: nwk_src_ieee,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, aux_src_ieee, 0);
    let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, payload, &NWK_KEY).unwrap();
    let src_mode = match mac_src {
        Addr::Short(_) => AddrMode::Short,
        Addr::Extended(_) => AddrMode::Extended,
        Addr::None => AddrMode::None,
    };
    let dst_mode = match mac_dst {
        Addr::Short(_) => AddrMode::Short,
        Addr::Extended(_) => AddrMode::Extended,
        Addr::None => AddrMode::None,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let n = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: mac_dst != Addr::Short(0xFFFF),
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: dst_mode,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: src_mode,
            },
            seq_num: Some(mac_seq),
            dst_pan_id: Some(PAN_ID),
            dst_addr: mac_dst,
            src_pan_id: None,
            src_addr: mac_src,
            aux_security: None,
            header_ies: &[],
            payload: &enc_nwk,
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_spinel(&psdu[..n])
}

fn build_unsecured_rejoin_rx(
    src_short: u16,
    src_ieee: u64,
    capability: u8,
    mac_seq: u8,
    nwk_seq: u8,
) -> Vec<u8> {
    let mut fcf = NwkFrameControl::command_secured();
    fcf.security = false;
    fcf.src_ieee = true;
    let nwk_hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: COORD_SHORT,
        src_addr: src_short,
        radius: 1,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: Some(src_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let mut nwk_bytes = nwk_hdr.encode();
    nwk_bytes.extend_from_slice(&build_rejoin_request_cmd(&RejoinRequestCmd { capability }));
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let n = build_frame(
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
            seq_num: Some(mac_seq),
            dst_pan_id: Some(PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr: Addr::Short(src_short),
            aux_security: None,
            header_ies: &[],
            payload: &nwk_bytes,
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_spinel(&psdu[..n])
}

fn has_nwk_leave_tx(frames: &[Vec<u8>]) -> bool {
    frames.iter().any(|raw| {
        let Ok(sp) = decode_spinel_frame(raw) else {
            return false;
        };
        if sp.prop != Some(SpinelProp::StreamRaw) {
            return false;
        }
        let Ok(mac) = parse_frame(sp.payload) else {
            return false;
        };
        let Ok(dec) = decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE)) else {
            return false;
        };
        dec.header.frame_ctrl.frame_type == NwkFrameType::Command
            && dec.payload.first() == Some(&NWK_CMD_LEAVE)
    })
}

/// S11-1: Replaying a captured multi-hop APS-secured command while `pending_tc_rejoin_fc_reset`
/// is armed for router `R` MUST be rejected as `ReplayDetected` and MUST NOT evict direct child
/// `C` or poison `source_routes[C]`. Furthermore, a 1-hop `deferred_nwk_fc` frame whose APS
/// authentication fails MUST NOT mutate neighbor/binding/roaming state or emit `NWK Leave`.
#[test]
fn s11_1_multihop_deferred_nwk_fc_rejected_and_1hop_no_pre_aps_side_effects() {
    let mut host = make_host();
    let router_short = 0x2001u16;
    let router_ieee = 0x0015_8D00_0001_2001u64;
    let router_tclk = [0xA1u8; 16];

    let child_short = 0x3001u16;
    let child_ieee = 0x0015_8D00_0001_3001u64;
    let child_tclk = [0xB2u8; 16];

    host.import_backup_device(router_short, router_ieee, Some(router_tclk));
    host.import_backup_device(child_short, child_ieee, Some(child_tclk));

    // Advance router's NWK FC to 50.
    let mut zcl_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    zcl_aps.extend_from_slice(&[0x18, 1, 0x0A, 0x00, 0x00, 0x10, 0x01]);
    let r_frame = build_secured_nwk_rx(
        Addr::Short(router_short),
        Addr::Short(COORD_SHORT),
        router_short,
        COORD_SHORT,
        Some(router_ieee),
        router_ieee,
        50,
        1,
        1,
        NwkFrameType::Data,
        false,
        &zcl_aps,
    );
    host.handle_spinel_rx(&r_frame, 10_000).unwrap();

    // Register direct SED child C via End_Device_Timeout_Req (0x0B).
    let ed_req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 8,
        end_device_config: 0,
    });
    let c_ed_frame = build_secured_nwk_rx(
        Addr::Short(child_short),
        Addr::Short(COORD_SHORT),
        child_short,
        COORD_SHORT,
        Some(child_ieee),
        child_ieee,
        10,
        2,
        2,
        NwkFrameType::Command,
        true,
        &ed_req,
    );
    host.handle_spinel_rx(&c_ed_frame, 20_000).unwrap();
    let _ = host.tick(20_000);
    assert!(host.neighbors().get(child_short).is_some());
    assert!(host.source_routes().get_relays(child_short).is_none());

    // Arm `pending_tc_rejoin_fc_reset` for router R via unsecured TC Rejoin Request (closed PJ).
    let rejoin_rx = build_unsecured_rejoin_rx(router_short, router_ieee, 0x8E, 3, 3);
    host.handle_spinel_rx(&rejoin_rx, 30_000).unwrap();
    let _ = host.tick(30_000);

    // Part A: Replay a captured multi-hop APS-secured command (mac.src = R, nwk.src = C,
    // aux.source_ieee = R, nwk_fc = 10 <= 50). Must be rejected as ReplayDetected and MUST NOT
    // evict direct child C or poison source_routes[C].
    let req_key_bytes = RequestKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        partner_ieee: None,
    }
    .encode();
    let aps_cmd = encrypt_aps_cmd(5, 1, child_ieee, &child_tclk, &req_key_bytes);
    let replay_multihop = build_secured_nwk_rx(
        Addr::Short(router_short),
        Addr::Short(COORD_SHORT),
        child_short,
        COORD_SHORT,
        Some(child_ieee),
        router_ieee,
        10, // stale FC <= 50
        4,
        4,
        NwkFrameType::Data,
        false,
        &aps_cmd,
    );
    let err = host
        .handle_spinel_rx(&replay_multihop, 40_000)
        .expect_err("multi-hop replay under pending_tc_rejoin_fc_reset must be rejected");
    assert_eq!(err, HostError::Nwk(NwkError::ReplayDetected));
    assert!(
        host.neighbors().get(child_short).is_some(),
        "direct child C must NOT be evicted by rejected multi-hop replay"
    );
    assert!(
        host.source_routes().get_relays(child_short).is_none(),
        "source_routes[C] must NOT be poisoned by rejected multi-hop replay"
    );

    // Part B: 1-hop deferred_nwk_fc APS-secured command from R with a wrong APS key (so APS auth
    // fails) and `end_device_initiator = true` must NOT emit NWK Leave or mutate state.
    let bad_key = [0xFFu8; 16];
    let bad_aps_cmd = encrypt_aps_cmd(6, 1, router_ieee, &bad_key, &req_key_bytes);
    let deferred_1hop_bad = build_secured_nwk_rx(
        Addr::Short(router_short),
        Addr::Short(COORD_SHORT),
        router_short,
        COORD_SHORT,
        Some(router_ieee),
        router_ieee,
        12, // stale FC <= 50, enters deferred_nwk_fc path
        5,
        5,
        NwkFrameType::Data,
        true, // end_device_initiator=1 must NOT trigger NWK Leave before APS auth
        &bad_aps_cmd,
    );
    let _ = host.tick(45_000);
    let res = host.handle_spinel_rx(&deferred_1hop_bad, 50_000);
    assert!(res.is_err(), "wrong APS key must fail authentication");
    let tx = host.tick(50_000);
    assert!(
        !has_nwk_leave_tx(&tx),
        "deferred_nwk_fc frame must NOT emit NWK Leave before APS authentication"
    );
}

/// S12-1: Aged-out direct SED (with verified TCLK) performing unsecured TC Rejoin while
/// Permit-Join is closed must be cleanly re-admitted on (a) `End_Device_Timeout_Req` and
/// (b) `Device_annce`-only, cleared from `aged_out_children`, restored to `end_device_children`,
/// `neighbors`, and `sleepy_neighbors`, and subsequent `end_device_initiator=1` ZCL reports must
/// be accepted without triggering `NWK Leave`.
#[test]
fn s12_1_aged_out_direct_sed_unsecured_tc_rejoin_closed_pj_readmits() {
    // --- Case (a): End_Device_Timeout_Req after unsecured TC Rejoin ---
    {
        let mut host = make_host();
        let sed_short = 0x3101u16;
        let sed_ieee = 0x0015_8D00_0002_3101u64;
        let sed_tclk = [0xC1u8; 16];
        host.import_backup_device(sed_short, sed_ieee, Some(sed_tclk));

        // Admit SED initially with shortest timeout index (0 => 10s).
        let ed_req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
            requested_timeout: 0,
            end_device_config: 0,
        });
        let init_rx = build_secured_nwk_rx(
            Addr::Short(sed_short),
            Addr::Short(COORD_SHORT),
            sed_short,
            COORD_SHORT,
            Some(sed_ieee),
            sed_ieee,
            10,
            1,
            1,
            NwkFrameType::Command,
            true,
            &ed_req,
        );
        host.handle_spinel_rx(&init_rx, 10_000).unwrap();
        assert!(host.neighbors().get(sed_short).is_some());
        assert!(host.is_sleepy_direct_neighbor(sed_short));

        // Age out SED (> 10s idle).
        let _ = host.tick(15_000_000);
        assert!(
            host.neighbors().get(sed_short).is_none(),
            "SED should be aged out after 10s timeout"
        );

        // Permit-Join is CLOSED. SED sends unsecured TC Rejoin Request (0x06).
        let rejoin_rx = build_unsecured_rejoin_rx(sed_short, sed_ieee, 0x80, 2, 2);
        host.handle_spinel_rx(&rejoin_rx, 20_000_000).unwrap();
        let _ = host.tick(20_000_000);

        // SED now sends authenticated NWK-secured End_Device_Timeout_Req (0x0B).
        let rejoin_ed_rx = build_secured_nwk_rx(
            Addr::Short(sed_short),
            Addr::Short(COORD_SHORT),
            sed_short,
            COORD_SHORT,
            Some(sed_ieee),
            sed_ieee,
            11,
            3,
            3,
            NwkFrameType::Command,
            true,
            &ed_req,
        );
        host.handle_spinel_rx(&rejoin_ed_rx, 20_500_000).unwrap();
        assert!(
            host.neighbors().get(sed_short).is_some(),
            "Case (a): SED must be restored to neighbors after End_Device_Timeout_Req"
        );
        assert!(
            host.is_sleepy_direct_neighbor(sed_short),
            "Case (a): SED must be restored to sleepy_neighbors"
        );
        let _ = host.tick(20_500_000);

        // Subsequent end_device_initiator=1 ZCL report must succeed without NWK Leave!
        let mut zcl_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 2, false).encode();
        zcl_aps.extend_from_slice(&[0x18, 1, 0x0A, 0x00, 0x00, 0x10, 0x01]);
        let zcl_rx = build_secured_nwk_rx(
            Addr::Short(sed_short),
            Addr::Short(COORD_SHORT),
            sed_short,
            COORD_SHORT,
            Some(sed_ieee),
            sed_ieee,
            12,
            4,
            4,
            NwkFrameType::Data,
            true,
            &zcl_aps,
        );
        let ev = host.handle_spinel_rx(&zcl_rx, 21_000_000).unwrap();
        assert!(
            matches!(ev, HostEvent::AttributeReports { .. }),
            "Case (a): post-rejoin ZCL report must be accepted, got {ev:?}"
        );
        assert!(
            !has_nwk_leave_tx(&host.tick(21_000_000)),
            "Case (a): post-rejoin ZCL report must NOT trigger NWK Leave"
        );
    }

    // --- Case (b): Device_annce-only (no End_Device_Timeout_Req) after unsecured TC Rejoin ---
    {
        let mut host = make_host();
        let sed_short = 0x3102u16;
        let sed_ieee = 0x0015_8D00_0002_3102u64;
        let sed_tclk = [0xC2u8; 16];
        host.import_backup_device(sed_short, sed_ieee, Some(sed_tclk));

        let ed_req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
            requested_timeout: 0,
            end_device_config: 0,
        });
        let init_rx = build_secured_nwk_rx(
            Addr::Short(sed_short),
            Addr::Short(COORD_SHORT),
            sed_short,
            COORD_SHORT,
            Some(sed_ieee),
            sed_ieee,
            10,
            1,
            1,
            NwkFrameType::Command,
            true,
            &ed_req,
        );
        host.handle_spinel_rx(&init_rx, 10_000).unwrap();

        // Age out SED (> 10s idle).
        let _ = host.tick(15_000_000);
        assert!(host.neighbors().get(sed_short).is_none());

        // Permit-Join is CLOSED. SED sends unsecured TC Rejoin Request (0x06).
        let rejoin_rx = build_unsecured_rejoin_rx(sed_short, sed_ieee, 0x80, 2, 2);
        host.handle_spinel_rx(&rejoin_rx, 20_000_000).unwrap();
        let _ = host.tick(20_000_000);

        // SED sends direct-hop Device_annce (no End_Device_Timeout_Req).
        let annce = DeviceAnnce {
            tsn: 1,
            nwk_addr: sed_short,
            ieee_addr: sed_ieee,
            capability: 0x80, // RFD, rx_on_when_idle = false
        };
        let mut annce_aps =
            ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
        annce_aps.extend_from_slice(&annce.encode());
        let annce_rx = build_secured_nwk_rx(
            Addr::Short(sed_short),
            Addr::Short(0xFFFF),
            sed_short,
            NWK_BROADCAST_RX_ON_IDLE,
            Some(sed_ieee),
            sed_ieee,
            11,
            3,
            3,
            NwkFrameType::Data,
            true,
            &annce_aps,
        );
        let ev = host.handle_spinel_rx(&annce_rx, 20_500_000).unwrap();
        assert!(matches!(ev, HostEvent::DeviceAnnounced(_)));
        assert!(
            host.neighbors().get(sed_short).is_some(),
            "Case (b): SED must be restored to neighbors after Device_annce"
        );
        assert!(
            host.is_sleepy_direct_neighbor(sed_short),
            "Case (b): SED must be restored to sleepy_neighbors after Device_annce"
        );
        let _ = host.tick(20_500_000);

        // Subsequent end_device_initiator=1 ZCL report must succeed without NWK Leave!
        let mut zcl_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 2, false).encode();
        zcl_aps.extend_from_slice(&[0x18, 1, 0x0A, 0x00, 0x00, 0x10, 0x01]);
        let zcl_rx = build_secured_nwk_rx(
            Addr::Short(sed_short),
            Addr::Short(COORD_SHORT),
            sed_short,
            COORD_SHORT,
            Some(sed_ieee),
            sed_ieee,
            12,
            4,
            4,
            NwkFrameType::Data,
            true,
            &zcl_aps,
        );
        let ev = host.handle_spinel_rx(&zcl_rx, 21_000_000).unwrap();
        assert!(
            matches!(ev, HostEvent::AttributeReports { .. }),
            "Case (b): post-rejoin ZCL report must be accepted, got {ev:?}"
        );
        assert!(
            !has_nwk_leave_tx(&host.tick(21_000_000)),
            "Case (b): post-rejoin ZCL report must NOT trigger NWK Leave"
        );
    }
}

/// N4-1: Ungrouped fast-path in `enqueue_light_on_off` and `enqueue_light_zcl` must cancel
/// superseded cross-cluster unicasts BEFORE calling `enqueue_unicast`, and must check queue-full
/// backpressure before mutating state.
#[test]
fn n4_1_ungrouped_fast_path_cancels_cross_cluster_before_enqueue_and_respects_backpressure() {
    let light = 0x1234u16;
    let level_cmd = |lvl: u8| CoalescedZclCmd {
        cluster_id: CLUSTER_LEVEL_CONTROL,
        cmd_id: 0x04,
        payload: [lvl, 0x00, 0x00, 0, 0, 0, 0, 0],
        payload_len: 3,
    };

    // 1. [OnOff::On, MoveToLevelWithOnOff(200)] -> Off => only [OnOff::Off]
    {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        assert!(shaper.enqueue_light_on_off(light, true, 1_000));
        assert!(shaper.enqueue_light_zcl(light, 1, level_cmd(200), 2_000));
        assert_eq!(shaper.queued_unicast_count(), 2);

        assert!(shaper.enqueue_light_on_off(light, false, 3_000));
        assert_eq!(
            shaper.queued_unicast_count(),
            1,
            "Off must cancel MoveToLevelWithOnOff(200) and supersede OnOff::On"
        );
        let emitted = shaper.tick(4_000);
        assert_eq!(emitted.len(), 1);
        match &emitted[0] {
            ScheduledTx::Unicast(u) => {
                assert_eq!(u.cluster_id, CLUSTER_ON_OFF);
                assert_eq!(u.payload[2], 0x00); // Off
            }
            other => panic!("expected Unicast OnOff::Off, got {other:?}"),
        }
    }

    // 2. [OnOff::Off, MoveToLevelWithOnOff(0)] -> On => only [OnOff::On]
    {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        assert!(shaper.enqueue_light_on_off(light, false, 1_000));
        assert!(shaper.enqueue_light_zcl(light, 1, level_cmd(0), 2_000));
        assert_eq!(shaper.queued_unicast_count(), 2);

        assert!(shaper.enqueue_light_on_off(light, true, 3_000));
        assert_eq!(
            shaper.queued_unicast_count(),
            1,
            "On must cancel MoveToLevelWithOnOff(0) and supersede OnOff::Off"
        );
        let emitted = shaper.tick(4_000);
        assert_eq!(emitted.len(), 1);
        match &emitted[0] {
            ScheduledTx::Unicast(u) => {
                assert_eq!(u.cluster_id, CLUSTER_ON_OFF);
                assert_eq!(u.payload[2], 0x01); // On
            }
            other => panic!("expected Unicast OnOff::On, got {other:?}"),
        }
    }

    // 3. [MoveToLevelWithOnOff(50), OnOff::Off] -> MoveToLevelWithOnOff(200) => only [MoveToLevelWithOnOff(200)]
    {
        let mut shaper = StormShaper::new(StormShaperConfig::default());
        assert!(shaper.enqueue_light_zcl(light, 1, level_cmd(50), 1_000));
        // Enqueue a raw OnOff::Off directly (simulating another path or ungrouped sequence where
        // MoveToLevelWithOnOff(50) sits behind OnOff::Off).
        assert!(shaper.enqueue_unicast(
            light,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            vec![0x11, 9, 0x00]
        ));
        assert_eq!(shaper.queued_unicast_count(), 2);

        assert!(shaper.enqueue_light_zcl(light, 1, level_cmd(200), 3_000));
        assert_eq!(
            shaper.queued_unicast_count(),
            1,
            "MoveToLevelWithOnOff(200) must cancel OnOff::Off and supersede MoveToLevelWithOnOff(50)"
        );
        let emitted = shaper.tick(4_000);
        assert_eq!(emitted.len(), 1);
        match &emitted[0] {
            ScheduledTx::Unicast(u) => {
                assert_eq!(u.cluster_id, CLUSTER_LEVEL_CONTROL);
                assert_eq!(u.payload[2], 0x04);
                assert_eq!(u.payload[3], 200);
            }
            other => panic!("expected Unicast MoveToLevelWithOnOff(200), got {other:?}"),
        }
    }

    // 4. Queue-full backpressure:
    //    (a) Full with unrelated lights => returns false without mutating queue.
    //    (b) Full with [OnOff::On, MoveToLevelWithOnOff(200)] for same light => Off frees slot and succeeds.
    {
        let mut cfg = StormShaperConfig::default();
        cfg.max_unicast_queue = 2;
        let mut shaper = StormShaper::new(cfg);
        assert!(shaper.enqueue_light_on_off(0x2001, true, 1_000));
        assert!(shaper.enqueue_light_on_off(0x2002, true, 1_000));
        assert_eq!(shaper.queued_unicast_count(), 2);

        assert!(!shaper.enqueue_light_on_off(light, false, 2_000));
        assert!(!shaper.enqueue_light_zcl(light, 1, level_cmd(200), 2_000));
        assert_eq!(shaper.queued_unicast_count(), 2);

        let mut cfg2 = StormShaperConfig::default();
        cfg2.max_unicast_queue = 2;
        let mut shaper2 = StormShaper::new(cfg2);
        assert!(shaper2.enqueue_light_on_off(light, true, 1_000));
        assert!(shaper2.enqueue_light_zcl(light, 1, level_cmd(200), 2_000));
        assert_eq!(shaper2.queued_unicast_count(), 2);
        assert!(
            shaper2.enqueue_light_on_off(light, false, 3_000),
            "full queue with cancellable cross-cluster entry must succeed"
        );
        assert_eq!(shaper2.queued_unicast_count(), 1);
    }
}

/// S11-2: While Permit-Join is closed and `devices` is full with bound devices (including
/// multi-hop non-TCLK devices), NWK-encrypted frames from unknown fabricated `(short, ieee)`
/// pairs MUST NOT evict legitimate bound devices or wipe their `incoming_nwk_fc` / `short_to_ieee`
/// / `source_routes`.
#[test]
fn s11_2_closed_network_protects_bound_devices_from_eviction() {
    let mut host = make_host();
    let victim_short = 0x4000u16;
    let victim_ieee = 0x0015_8D00_0009_0000u64;
    let relay_short = 0x4001u16;
    let relay_ieee = 0x0015_8D00_0009_0001u64;

    // Fill all MAX_DEVICES slots with bound devices; victim is a multi-hop non-TCLK device.
    host.import_backup_device(victim_short, victim_ieee, None);
    for i in 1..MAX_DEVICES {
        let short = 0x4000 + i as u16;
        let ieee = 0x0015_8D00_0009_0000u64 + i as u64;
        host.import_backup_device(short, ieee, Some([0x55u8; 16]));
    }
    assert_eq!(host.export_snapshot().devices.len(), MAX_DEVICES);

    // Seed a source route and NWK FC for victim via a multi-hop frame relayed by relay_short.
    let mut zcl_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    zcl_aps.extend_from_slice(&[0x18, 1, 0x0A, 0x00, 0x00, 0x10, 0x01]);
    let victim_rx = build_secured_nwk_rx(
        Addr::Short(relay_short),
        Addr::Short(COORD_SHORT),
        victim_short,
        COORD_SHORT,
        Some(victim_ieee),
        relay_ieee,
        42,
        1,
        1,
        NwkFrameType::Data,
        false,
        &zcl_aps,
    );
    host.handle_spinel_rx(&victim_rx, 10_000).unwrap();
    assert_eq!(
        host.source_routes().get_relays(victim_short),
        Some(&[relay_short][..])
    );

    // Permit-Join is CLOSED. Unknown fabricated (short, ieee) sends a NWK-encrypted frame.
    let spoof_short = 0x5EEEu16;
    let spoof_ieee = 0x0015_8D00_000F_EEEEu64;
    let spoof_rx = build_secured_nwk_rx(
        Addr::Short(spoof_short),
        Addr::Short(COORD_SHORT),
        spoof_short,
        COORD_SHORT,
        Some(spoof_ieee),
        spoof_ieee,
        10,
        2,
        2,
        NwkFrameType::Data,
        false,
        &zcl_aps,
    );
    let err = host
        .handle_spinel_rx(&spoof_rx, 20_000)
        .expect_err("unknown IEEE must not evict bound device when permit-join is closed");
    assert_eq!(err, HostError::Nwk(NwkError::ReplayDetected));
    assert_eq!(
        host.short_to_ieee(victim_short),
        Some(victim_ieee),
        "legitimate bound device must remain in short_to_ieee"
    );
    assert_eq!(
        host.source_routes().get_relays(victim_short),
        Some(&[relay_short][..]),
        "legitimate bound device source_routes must remain intact"
    );
    assert_eq!(
        host.short_to_ieee(spoof_short),
        None,
        "unknown fabricated device must not be auto-bound"
    );
}
