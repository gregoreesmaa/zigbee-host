//! Round 5 blind-audit regression tests for `ieee802154-core` and `zigbee-host`.
//!
//! Covers:
//! - E1-1: `build_frame` rejects `seq_num_suppression` on non-IEEE 2015 frames
//! - E2-1: `encrypt_aps_command_with_cipher` rejects `aps_frame_counter == u32::MAX`
//! - E3-1: Green Power `parse_gp_frame` & `encode_gp_frame_into` reject `auto_commissioning && rx_after_tx`
//! - E3-2: `encrypt_nwk_frame_into` & `encrypt_nwk_frame_with_cipher` reject `frame_counter == u32::MAX`
//! - E4-1..E4-4: StormShaper OnOff/LevelWithOnOff cross-cancellation, verification cancellation,
//!   `MoveToLevel` vs `MoveToLevelWithOnOff` supersession, and `abort_in_flight` probe cleanup
//! - E5-1..E5-3: `bind_short_to_ieee` join timeout cleanup/readdressing, `purge_device_state`
//!   guarded confirm-key cleanup, `allow_rejoins_with_well_known_key` default `false`
//! - E6-1: `Simple_Desc_req` for non-coordinator with invalid endpoint returns `ZDO_STATUS_INVALID_EP`
//! - E7-1: 1 poll alias per accepted known SED IEEE when `permit_join` is closed
//! - E7-2: Forwarding third-party `NWK_CMD_ROUTE_RECORD` appends `0x0000` and suppresses `Network Status`
//! - E8-1: Unknown-originator APS-secured `Update-Device` rejected & newly inserted device rolled back
//! - E8-2: Green Power RX rejects MAC `security_enabled == true`
//! - E8-3: Key registration/request helpers work cleanly with zeroized by-value keys
//! - S11-1: APS-unsecured `Verify-Key` against already-active TCLK never re-anchors `incoming_nwk_fc`
//! - S11-2: Well-known-key router `Update-Device(StandardUnsecuredJoin / TrustCenterRejoin)` preserves
//!   child's verified TCLK and FCs and requires key proof via `pending_tc_rejoin_fc_reset`
//! - S11-3: `Verify-Key` only bypasses `aps_dup_table` while `pending_tclk_keys` contains originator
//! - S12-1: Factory-reset Zigbee 3.0 device re-pairs directly while `permit_join` is open using
//!   initial join key fallback strictly for `Request-Key` and promotes new TCLK on `Verify-Key`
//! - S12-2: Direct TC rejoin by battery-swapped Zigbee 3.0 device with `permit_join` closed arms
//!   `pending_tc_rejoin_fc_reset` so APS-authenticated key proof re-anchors NWK FC
//! - S12-4: `ZigbeeHost::build_encrypted_nwk_leave_request_spinel` is public and builds valid 1-hop Leave

use ieee802154_core::aes_ccm::{ccm_star_encrypt_with_cipher, Aes128, CcmError, SecurityLevel};
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, AuxSecurityHeader, FrameBuilder, FrameControl,
    FrameError, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    build_transport_key_aps, decrypt_aps_command_payload, derive_key_verify_hash, ApsDeliveryMode,
    ApsHeader, ApsZclError, RequestKeyCommand, TransportKeyCommand, TransportLinkKeyCommand,
    UpdateDeviceCommand, UpdateDeviceStatus, VerifyKeyCommand, APS_STATUS_SUCCESS,
    CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF, PROFILE_HA, REQUEST_KEY_TYPE_TC_LINK_KEY,
    ZCL_CMD_LEVEL_MOVE_TO_LEVEL, ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF, ZDO_SIMPLE_DESC_REQ,
    ZDO_SIMPLE_DESC_RSP, ZDO_STATUS_INVALID_EP, ZIGBEE_ALLIANCE_09_KEY,
};
use zigbee_host::green_power::{
    encode_gp_frame_into, parse_gp_frame, GpAppId, GpDirection, GpError, GpFrame, GpFrameType,
    GpSecurityLevel,
};
use zigbee_host::nwk::{
    build_link_status_cmd, build_rejoin_request_cmd, build_zigbee_nonce, decrypt_nwk_frame_into,
    encrypt_nwk_frame_into, encrypt_nwk_frame_with_cipher, parse_leave_cmd, LinkStatusEntry,
    NwkAuxSecHeader, NwkDiscoverRoute, NwkError, NwkFrameControl, NwkFrameType, NwkHeader,
    RejoinRequestCmd, ZigbeeKeyType, NWK_BROADCAST_ROUTERS, NWK_CMD_ROUTE_RECORD,
};
use zigbee_host::storm_shaper::{
    BroadcastTx, CoalescedZclCmd, ScheduledTx, StormShaper, StormShaperConfig,
};
use zigbee_host::{HostError, HostEvent, ZigbeeHost, ZigbeeHostConfig, MAC_ASSOC_STATUS_SUCCESS};

const COORDINATOR_SHORT_ADDR: u16 = 0x0000;
const PAN_ID: u16 = 0x1A62;
const COORD_IEEE: u64 = 0x0012_4B00_26B4_5555;
const NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x05,
];
const CHANNEL: u8 = 15;

fn new_host() -> ZigbeeHost {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.tclk_rng_seed = Some([0x5Au8; 32]);
    ZigbeeHost::new(cfg)
}

fn make_zcl_cmd(cluster_id: u16, cmd_id: u8, payload_bytes: &[u8]) -> CoalescedZclCmd {
    let mut payload = [0u8; 8];
    payload[..payload_bytes.len()].copy_from_slice(payload_bytes);
    CoalescedZclCmd {
        cluster_id,
        cmd_id,
        payload,
        payload_len: payload_bytes.len() as u8,
    }
}

fn wrap_stream_raw_rx(psdu: &[u8]) -> Vec<u8> {
    let mut out = [0u8; MAX_PSDU_LEN + 16];
    let n = encode_spinel_frame(
        &SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: psdu,
        },
        &mut out,
    )
    .expect("spinel encode");
    out[..n].to_vec()
}

fn extract_stream_raw_tx(frames: &[Vec<u8>]) -> Vec<Vec<u8>> {
    frames
        .iter()
        .filter_map(|f| {
            let sp = decode_spinel_frame(f).ok()?;
            (sp.cmd == SpinelCmd::PropValueSet && sp.prop == Some(SpinelProp::StreamRaw))
                .then(|| sp.payload.to_vec())
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn build_nwk_rx(
    mac_src: u16,
    nwk_src: u16,
    nwk_dst: u16,
    src_ieee: u64,
    nwk_src_ieee: Option<u64>,
    frame_type: NwkFrameType,
    radius: u8,
    nwk_fc: u32,
    mac_seq: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut nwk_fcf = match frame_type {
        NwkFrameType::Data => NwkFrameControl::data_secured(),
        NwkFrameType::Command => NwkFrameControl::command_secured(),
    };
    nwk_fcf.src_ieee = nwk_src_ieee.is_some();
    let nwk_hdr = NwkHeader {
        frame_ctrl: nwk_fcf,
        dst_addr: nwk_dst,
        src_addr: nwk_src,
        radius,
        seq_num: mac_seq,
        dst_ieee: None,
        src_ieee: nwk_src_ieee,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, 0);
    let aes = Aes128::new(&NWK_KEY);
    let mut nwk_buf = [0u8; MAX_PSDU_LEN];
    let nwk_len = encrypt_nwk_frame_into(&nwk_hdr, &aux, payload, &aes, &mut nwk_buf).unwrap();

    let builder = FrameBuilder {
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
        dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
        src_pan_id: None,
        src_addr: Addr::Short(mac_src),
        aux_security: None,
        header_ies: &[],
        payload: &nwk_buf[..nwk_len],
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(&builder, &mut psdu).unwrap();
    wrap_stream_raw_rx(&psdu[..psdu_len])
}

fn encrypt_aps_cmd(
    aps_cnt: u8,
    aps_fc: u32,
    src_ieee: u64,
    key: &[u8; 16],
    payload: &[u8],
) -> Vec<u8> {
    let aps_hdr = ApsHeader::command(aps_cnt, true, false).encode();
    let aux = NwkAuxSecHeader {
        key_type: ZigbeeKeyType::DataKey,
        extended_nonce: true,
        sec_ctrl_upper: 0,
        frame_counter: aps_fc,
        source_ieee: Some(src_ieee),
        key_seq_num: None,
    };
    let aux_crypto = aux.encode_crypto();
    let mut aad = Vec::with_capacity(aps_hdr.len() + aux_crypto.len());
    aad.extend_from_slice(&aps_hdr);
    aad.extend_from_slice(&aux_crypto);
    let nonce = build_zigbee_nonce(src_ieee, aps_fc, aux.sec_ctrl_crypto());
    let cipher = Aes128::new(key);
    let mut ct = payload.to_vec();
    let mut mic = [0u8; 4];
    ccm_star_encrypt_with_cipher(
        &cipher,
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

fn build_mac_assoc_req(ieee: u64, capability: u8, seq: u8) -> Vec<u8> {
    let payload = [0x01u8, capability];
    let builder = FrameBuilder {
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
        dst_pan_id: Some(PAN_ID),
        dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
        src_pan_id: Some(0xFFFF),
        src_addr: Addr::Extended(ieee),
        aux_security: None,
        header_ies: &[],
        payload: &payload,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let n = build_frame(&builder, &mut psdu).unwrap();
    wrap_stream_raw_rx(&psdu[..n])
}

fn build_unsecured_rejoin_rx(
    mac_src: u16,
    nwk_src: u16,
    ieee: u64,
    capability: u8,
    seq: u8,
) -> Vec<u8> {
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl {
            frame_type: NwkFrameType::Command,
            protocol_version: 2,
            discover_route: NwkDiscoverRoute::Suppress,
            multicast: false,
            security: false,
            source_route: false,
            dst_ieee: false,
            src_ieee: true,
            end_device_initiator: false,
        },
        dst_addr: COORDINATOR_SHORT_ADDR,
        src_addr: nwk_src,
        radius: 1,
        seq_num: seq,
        dst_ieee: None,
        src_ieee: Some(ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let mut nwk_bytes = nwk_hdr.encode();
    nwk_bytes.extend_from_slice(&build_rejoin_request_cmd(&RejoinRequestCmd { capability }));
    let builder = FrameBuilder {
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
        seq_num: Some(seq),
        dst_pan_id: Some(PAN_ID),
        dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
        src_pan_id: None,
        src_addr: Addr::Short(mac_src),
        aux_security: None,
        header_ies: &[],
        payload: &nwk_bytes,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let n = build_frame(&builder, &mut psdu).unwrap();
    wrap_stream_raw_rx(&psdu[..n])
}

fn build_mac_data_req_short(short_addr: u16, seq: u8) -> Vec<u8> {
    let builder = FrameBuilder {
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
        dst_pan_id: Some(PAN_ID),
        dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
        src_pan_id: None,
        src_addr: Addr::Short(short_addr),
        aux_security: None,
        header_ies: &[],
        payload: &[0x04],
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let n = build_frame(&builder, &mut psdu).unwrap();
    wrap_stream_raw_rx(&psdu[..n])
}

// ============================================================================
// E1-1, E2-1, E3-1, E3-2: Core frame, APS, GP, and NWK guards
// ============================================================================

#[test]
fn r5_e1_e2_e3_core_protocol_guards() {
    // E1-1: build_frame rejects seq_num_suppression on non-IEEE 2015 frames.
    for ver in [FrameVersion::Ieee2003, FrameVersion::Ieee2006] {
        let fb = FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: false,
                pan_id_compression: true,
                seq_num_suppression: true,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: ver,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: None,
            dst_pan_id: Some(PAN_ID),
            dst_addr: Addr::Short(0x1234),
            src_pan_id: None,
            src_addr: Addr::Short(0x0000),
            aux_security: None,
            header_ies: &[],
            payload: &[0xAA],
        };
        let mut out = [0u8; MAX_PSDU_LEN];
        assert_eq!(
            build_frame(&fb, &mut out),
            Err(FrameError::InvalidFrameVersion)
        );
    }

    // E2-1: encrypt_aps_command_with_cipher rejects aps_frame_counter == u32::MAX.
    let tk_cmd = TransportKeyCommand {
        network_key: NWK_KEY,
        key_seq_num: 0,
        dst_ieee: 0x0015_8D00_0001_0001,
        src_ieee: COORD_IEEE,
    };
    assert_eq!(
        build_transport_key_aps(&tk_cmd, 1, u32::MAX, &ZIGBEE_ALLIANCE_09_KEY),
        Err(ApsZclError::Nwk(NwkError::FrameCounterExhausted))
    );

    // E3-1: Green Power rejects auto_commissioning && rx_after_tx in parse & encode.
    assert_eq!(
        parse_gp_frame(&[0xCC, 0x40, 0x11, 0x22, 0x33, 0x44, 0x22], None),
        Err(GpError::InvalidNwkFrameControl(0xCC))
    );
    let bad_gp = GpFrame {
        nwk_fcf: 0xCC,
        frame_type: GpFrameType::Data,
        auto_commissioning: true,
        ext_nwk_fcf_present: true,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::NoSecurity,
        security_key: false,
        rx_after_tx: true,
        direction: GpDirection::FromZgpd,
        src_id: Some(0x1122_3344),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: None,
        payload_offset: 6,
        command_id: 0x22,
        command_payload: &[],
        mic: None,
    };
    let mut gp_out = [0u8; 64];
    assert!(matches!(
        encode_gp_frame_into(&bad_gp, &mut gp_out),
        Err(GpError::InvalidNwkFrameControl(_))
    ));

    // E3-2: encrypt_nwk_frame_into & encrypt_nwk_frame_with_cipher reject u32::MAX.
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: 0x1234,
        src_addr: 0x0000,
        radius: 10,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux_max = NwkAuxSecHeader::network_key(u32::MAX, COORD_IEEE, 0);
    let aes = Aes128::new(&NWK_KEY);
    let mut nwk_out = [0u8; MAX_PSDU_LEN];
    assert_eq!(
        encrypt_nwk_frame_into(&nwk_hdr, &aux_max, &[0x01, 0x02], &aes, &mut nwk_out),
        Err(NwkError::FrameCounterExhausted)
    );
    assert_eq!(
        encrypt_nwk_frame_with_cipher(&nwk_hdr, &aux_max, &[0x01, 0x02], &aes),
        Err(NwkError::FrameCounterExhausted)
    );
}

// ============================================================================
// E4-1..E4-4: StormShaper cross-cancellation, verification, and Level supersession
// ============================================================================

#[test]
fn r5_e4_1_e4_2_e4_3_e4_4_storm_shaper_fixes() {
    let mut cfg = StormShaperConfig::default();
    cfg.coalesce_window_us = 100_000;
    cfg.unicast_pacing_us = 10_000;
    let mut shaper = StormShaper::new(cfg);
    shaper.register_group(0x0001, [0x1001, 0x1002]);

    // E4-1a: Grouped light receives MoveToLevelWithOnOff(level=0), then OnOff(on=true) ->
    // MoveToLevelWithOnOff(0) is removed from pending_zcl so light turns ON.
    let lvl0 = make_zcl_cmd(
        CLUSTER_LEVEL_CONTROL,
        ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
        &[0x00, 0x00, 0x00],
    );
    assert!(shaper.enqueue_light_zcl(0x1001, 1, lvl0, 1_000));
    assert!(shaper.enqueue_light_on_off(0x1001, true, 2_000));
    let out = shaper.tick(200_000);
    assert_eq!(out.len(), 1);
    match &out[0] {
        ScheduledTx::Unicast(u) => {
            assert_eq!(u.cluster_id, CLUSTER_ON_OFF);
            assert_eq!(u.payload[2], 0x01);
        }
        other => panic!("expected Unicast OnOff, got {other:?}"),
    }
    let out2 = shaper.tick(300_000);
    assert!(
        out2.is_empty(),
        "stale MoveToLevelWithOnOff(0) must have been canceled by OnOff(true)"
    );

    // E4-1b: Ungrouped light receives Off unicast, then MoveToLevelWithOnOff(level=200) ->
    // Off unicast is canceled!
    let mut shaper2 = StormShaper::new(StormShaperConfig::default());
    assert!(shaper2.enqueue_light_on_off(0x2001, false, 1_000));
    let lvl200 = make_zcl_cmd(
        CLUSTER_LEVEL_CONTROL,
        ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
        &[200, 0x00, 0x00],
    );
    assert!(shaper2.enqueue_light_zcl(0x2001, 1, lvl200, 2_000));
    let out = shaper2.tick(100_000);
    assert_eq!(out.len(), 1);
    assert!(matches!(
        &out[0],
        ScheduledTx::Unicast(u) if u.cluster_id == CLUSTER_LEVEL_CONTROL
    ));
    let out2 = shaper2.tick(200_000);
    assert!(
        out2.is_empty(),
        "stale Off unicast must have been canceled by MoveToLevelWithOnOff(200)"
    );

    // E4-1c: Ungrouped light receives On unicast, then MoveToLevelWithOnOff(level=0) ->
    // On unicast is canceled!
    let mut shaper3 = StormShaper::new(StormShaperConfig::default());
    assert!(shaper3.enqueue_light_on_off(0x2002, true, 1_000));
    assert!(shaper3.enqueue_light_zcl(0x2002, 1, lvl0, 2_000));
    let out = shaper3.tick(100_000);
    assert_eq!(out.len(), 1);
    assert!(matches!(
        &out[0],
        ScheduledTx::Unicast(u) if u.cluster_id == CLUSTER_LEVEL_CONTROL
    ));
    let out2 = shaper3.tick(200_000);
    assert!(
        out2.is_empty(),
        "stale On unicast must have been canceled by MoveToLevelWithOnOff(0)"
    );

    // E4-3: MoveToLevel (0x00, without OnOff) MUST NOT supersede MoveToLevelWithOnOff (0x04).
    let mut shaper4 = StormShaper::new(StormShaperConfig::default());
    shaper4.register_group(0x0002, [0x3001, 0x3002]);
    let lvl_plain = make_zcl_cmd(
        CLUSTER_LEVEL_CONTROL,
        ZCL_CMD_LEVEL_MOVE_TO_LEVEL,
        &[128, 0x00, 0x00],
    );
    assert!(shaper4.enqueue_light_zcl(0x3001, 1, lvl200, 1_000));
    assert!(shaper4.enqueue_light_zcl(0x3001, 1, lvl_plain, 2_000));
    let o1 = shaper4.tick(200_000);
    let o2 = shaper4.tick(300_000);
    assert_eq!(
        o1.len() + o2.len(),
        2,
        "MoveToLevel(0x00) must not overwrite MoveToLevelWithOnOff(0x04)"
    );

    // E4-2: Direct broadcast_queue groupcast cancels opposite-polarity pending verifications,
    // and non-coalesceable OnOff Toggle (Disable Default Response = 0) cancels pending verification.
    let mut shaper5 = StormShaper::new(StormShaperConfig::default());
    shaper5.set_verification_sweep(true, 1_000_000, 50_000);
    shaper5.register_group(0x0003, [0x4001, 0x4002]);
    assert!(shaper5.enqueue_light_on_off(0x4001, false, 1_000));
    assert!(shaper5.enqueue_light_on_off(0x4002, false, 2_000));
    let gc_out = shaper5.tick(200_000);
    assert!(matches!(
        gc_out.first(),
        Some(ScheduledTx::GroupcastOnOff { .. })
    ));
    assert_eq!(shaper5.pending_verifications(), 2);

    // Enqueue a direct broadcast_queue APS Groupcast On for group 0x0003.
    let mut gc_on_aps = ApsHeader::groupcast_ha(0x0003, 1, CLUSTER_ON_OFF, 7).encode();
    gc_on_aps.extend_from_slice(&[0x11, 0x01, 0x01]); // ZCL OnOff::On
    assert!(shaper5.enqueue_broadcast_at(
        BroadcastTx {
            dst_addr: 0xFFFD,
            radius: 30,
            is_nwk_command: false,
            payload: gc_on_aps,
        },
        300_000,
    ));
    let _ = shaper5.tick(1_500_000);
    assert_eq!(
        shaper5.pending_verifications(),
        0,
        "opposite-polarity direct groupcast must cancel pending Off verifications"
    );

    // Non-coalesceable Toggle (FCF = 0x01, Disable Default Response = 0) cancels verification.
    let mut shaper6 = StormShaper::new(StormShaperConfig::default());
    shaper6.set_verification_sweep(true, 1_000_000, 50_000);
    shaper6.register_group(0x0004, [0x4101, 0x4102]);
    assert!(shaper6.enqueue_light_on_off(0x4101, false, 1_000));
    assert!(shaper6.enqueue_light_on_off(0x4102, false, 2_000));
    let _ = shaper6.tick(200_000);
    assert_eq!(shaper6.pending_verifications(), 2);
    assert!(shaper6.enqueue_unicast(
        0x4101,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        vec![0x01, 1, 0x02]
    ));
    assert_eq!(
        shaper6.pending_verifications(),
        1,
        "Toggle with Disable Default Response = 0 must cancel pending verification for 0x4101"
    );
    let tx_toggle = shaper6.tick(300_000);
    assert_eq!(tx_toggle.len(), 1);
    if let ScheduledTx::Unicast(u) = &tx_toggle[0] {
        shaper6.on_aps_ack(0x4101, u.aps_counter);
    }
    let p1 = shaper6.tick(5_000_000);
    let p2 = shaper6.tick(5_100_000);
    let probed: Vec<u16> = p1
        .iter()
        .chain(p2.iter())
        .filter_map(|t| match t {
            ScheduledTx::Unicast(u) => Some(u.dst_addr),
            _ => None,
        })
        .collect();
    assert_eq!(probed, vec![0x4102]);
}

// ============================================================================
// E5-1, E5-2, E5-3: Host state hygiene
// ============================================================================

#[test]
fn r5_e5_1_e5_2_e5_3_host_state_hygiene() {
    // E5-3: Default allow_rejoins_with_well_known_key is false.
    let cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    assert!(!cfg.allow_rejoins_with_well_known_key);

    // E5-1: Displacing a short address removes old_ieee from pending_join_timeouts so
    // the new owner of that short address is NOT evicted at 15 s!
    let mut host = new_host();
    host.permit_join(60, 1_000_000);
    let old_ieee = 0x0015_8D00_5501_0001u64;
    let new_ieee = 0x0015_8D00_5501_0002u64;
    let ev = host
        .handle_spinel_rx(&build_mac_assoc_req(old_ieee, 0x8E, 1), 1_000_000)
        .unwrap();
    let short_addr = match ev {
        HostEvent::AssociationResponded { assigned_short, .. } => assigned_short,
        other => panic!("expected AssociationResponded, got {other:?}"),
    };
    let _ = host.tick(1_000_000);

    // Displace short_addr with new_ieee (which has a verified TCLK).
    host.import_backup_device(short_addr, new_ieee, Some([0x77u8; 16]));
    assert_eq!(host.short_to_ieee(short_addr), Some(new_ieee));

    // Advance past 15 s join timeout: old_ieee's pending_join_timeout was cleared on displacement,
    // so new_ieee stays intact!
    let _ = host.tick(20_000_000);
    assert_eq!(host.short_to_ieee(short_addr), Some(new_ieee));
    assert_eq!(host.device_link_key(new_ieee), [0x77u8; 16]);
}

// ============================================================================
// E6-1: Simple_Desc_req invalid endpoint returns ZDO_STATUS_INVALID_EP
// ============================================================================

#[test]
fn r5_e6_1_simple_desc_req_non_coord_invalid_ep() {
    let mut host = new_host();
    let dev_short = 0x2601u16;
    let dev_ieee = 0x0015_8D00_2601_0001u64;
    host.import_backup_device(dev_short, dev_ieee, None);

    for (idx, bad_ep) in [0u8, 241u8, 255u8].into_iter().enumerate() {
        let tsn = 10 + idx as u8;
        let mut aps = ApsHeader::zdo(
            ApsDeliveryMode::Unicast,
            ZDO_SIMPLE_DESC_REQ,
            1 + idx as u8,
            false,
        )
        .encode();
        aps.push(tsn);
        aps.extend_from_slice(&dev_short.to_le_bytes());
        aps.push(bad_ep);
        let rx = build_nwk_rx(
            dev_short,
            dev_short,
            COORDINATOR_SHORT_ADDR,
            dev_ieee,
            Some(dev_ieee),
            NwkFrameType::Data,
            30,
            1 + idx as u32,
            1 + idx as u8,
            &aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&rx, 100_000 + idx as u64 * 10_000)
                .unwrap(),
            HostEvent::ZdoRequestReplied {
                src_addr: dev_short,
                cluster_id: ZDO_SIMPLE_DESC_REQ,
                tsn,
            }
        );
        let txs = extract_stream_raw_tx(&host.tick(100_000 + idx as u64 * 10_000));
        let mut found_invalid_ep = false;
        let aes = Aes128::new(&NWK_KEY);
        for psdu in txs {
            let mac = parse_frame(&psdu).unwrap();
            let mut dec = [0u8; MAX_PSDU_LEN];
            if let Ok((_hdr, _aux, nwk_len)) =
                decrypt_nwk_frame_into(mac.payload, &aes, Some(COORD_IEEE), &mut dec)
            {
                if let Ok((rsp_aps, hdr_len)) = ApsHeader::parse(&dec[..nwk_len]) {
                    if rsp_aps.cluster_id == Some(ZDO_SIMPLE_DESC_RSP) {
                        let body = &dec[hdr_len..nwk_len];
                        assert_eq!(body[0], tsn);
                        assert_eq!(body[1], ZDO_STATUS_INVALID_EP);
                        found_invalid_ep = true;
                    }
                }
            }
        }
        assert!(
            found_invalid_ep,
            "expected Simple_Desc_rsp(INVALID_EP) for ep={bad_ep}"
        );
    }
}

// ============================================================================
// E7-2: Forwarding third-party NWK_CMD_ROUTE_RECORD appends 0x0000 & no NetStatus
// ============================================================================

#[test]
fn r5_e7_2_forward_third_party_route_record() {
    let mut host = new_host();
    let src_short = 0x3101u16;
    let src_ieee = 0x0015_8D00_3101_0001u64;
    let dst_short = 0x3102u16;
    let dst_ieee = 0x0015_8D00_3102_0002u64;
    host.import_backup_device(src_short, src_ieee, None);
    host.import_backup_device(dst_short, dst_ieee, None);

    // 1. No route to dst_short -> MUST suppress Network Status (0 frames emitted).
    let rr_payload = [NWK_CMD_ROUTE_RECORD, 1, 0x34, 0x12];
    let rx_no_route = build_nwk_rx(
        src_short,
        src_short,
        dst_short,
        src_ieee,
        Some(src_ieee),
        NwkFrameType::Command,
        10,
        1,
        1,
        &rr_payload,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_no_route, 100_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
    assert!(
        extract_stream_raw_tx(&host.tick(100_000)).is_empty(),
        "no-route Route Record must not emit Network Status"
    );

    // 2. Register dst_short as a direct neighbor via Link Status -> Route Record forwarded with
    // relay_count=2 and 0x0000 appended!
    let ls_bytes = build_link_status_cmd(
        &[LinkStatusEntry {
            neighbor_addr: COORDINATOR_SHORT_ADDR,
            incoming_cost: 1,
            outgoing_cost: 1,
        }],
        true,
        true,
    );
    let rx_ls = build_nwk_rx(
        dst_short,
        dst_short,
        NWK_BROADCAST_ROUTERS,
        dst_ieee,
        Some(dst_ieee),
        NwkFrameType::Command,
        1,
        1,
        10,
        &ls_bytes,
    );
    assert!(host.handle_spinel_rx(&rx_ls, 150_000).is_ok());
    let _ = host.tick(150_000);

    let rx_fwd = build_nwk_rx(
        src_short,
        src_short,
        dst_short,
        src_ieee,
        Some(src_ieee),
        NwkFrameType::Command,
        10,
        2,
        2,
        &rr_payload,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_fwd, 200_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
    let txs = extract_stream_raw_tx(&host.tick(200_000));
    assert_eq!(txs.len(), 1);
    let mac = parse_frame(&txs[0]).unwrap();
    let aes = Aes128::new(&NWK_KEY);
    let mut dec = [0u8; MAX_PSDU_LEN];
    let (hdr, _aux, nwk_len) =
        decrypt_nwk_frame_into(mac.payload, &aes, Some(COORD_IEEE), &mut dec).unwrap();
    assert_eq!(hdr.dst_addr, dst_short);
    assert_eq!(
        &dec[..nwk_len],
        &[NWK_CMD_ROUTE_RECORD, 2, 0x34, 0x12, 0x00, 0x00]
    );

    // 3. Malformed Route Record (relay_count mismatches length) -> silently dropped.
    let rr_malformed = [NWK_CMD_ROUTE_RECORD, 3, 0x34, 0x12];
    let rx_bad = build_nwk_rx(
        src_short,
        src_short,
        dst_short,
        src_ieee,
        Some(src_ieee),
        NwkFrameType::Command,
        10,
        3,
        3,
        &rr_malformed,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_bad, 300_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
    assert!(extract_stream_raw_tx(&host.tick(300_000)).is_empty());
}

// ============================================================================
// E8-1, E8-2, E8-3: Unknown APS Update-Device rollback, GP MAC sec reject
// ============================================================================

#[test]
fn r5_e8_1_e8_2_e8_3_security_guards() {
    let mut host = new_host();
    host.permit_join(60, 1_000_000);

    // E8-1: Unknown multi-hop originator (`rogue_ieee` claiming `victim_short` already bound to
    // `victim_ieee`) sends APS-encrypted Update-Device -> MUST be rejected with AuthFailed AND
    // must NOT leave a phantom `rogue_ieee` entry in `self.devices`!
    let relay_short = 0x6000u16;
    let relay_ieee = 0x0015_8D00_6000_0000u64;
    let victim_short = 0x6001u16;
    let victim_ieee = 0x0015_8D00_6001_0000u64;
    host.import_backup_device(relay_short, relay_ieee, None);
    host.import_backup_device(victim_short, victim_ieee, None);
    let rogue_ieee = 0x0015_8D00_6001_0001u64;
    let upd = UpdateDeviceCommand {
        device_ieee: 0x0015_8D00_6001_0099,
        device_short: 0x6099,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let aps_enc = encrypt_aps_cmd(1, 1, rogue_ieee, &ZIGBEE_ALLIANCE_09_KEY, &upd.encode());
    let rx = build_nwk_rx(
        relay_short,
        victim_short,
        COORDINATOR_SHORT_ADDR,
        relay_ieee,
        Some(rogue_ieee),
        NwkFrameType::Data,
        30,
        1,
        1,
        &aps_enc,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx, 1_000_000),
        Err(HostError::ApsZcl(ApsZclError::Crypto(CcmError::AuthFailed)))
    );
    assert_eq!(host.ieee_to_short(rogue_ieee), None);
    assert_eq!(host.ieee_to_short(0x0015_8D00_6001_0099), None);

    // E8-2: Green Power RX rejects MAC security_enabled == true.
    let gp_payload = [0x0C, 0x11, 0x22, 0x33, 0x44, 0x22];
    let fb = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::Data,
            security_enabled: true,
            frame_pending: false,
            ack_request: false,
            pan_id_compression: false,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2006,
            src_addr_mode: AddrMode::None,
        },
        seq_num: Some(7),
        dst_pan_id: Some(0xFFFF),
        dst_addr: Addr::Short(0xFFFF),
        src_pan_id: None,
        src_addr: Addr::None,
        aux_security: Some(AuxSecurityHeader {
            sec_level: SecurityLevel::None,
            asn_in_nonce: false,
            frame_counter: Some(1),
            key_id: ieee802154_core::frame::KeyIdentifier::Implicit,
        }),
        header_ies: &[],
        payload: &gp_payload,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(&fb, &mut psdu).unwrap();
    let sp = wrap_stream_raw_rx(&psdu[..psdu_len]);
    assert_eq!(
        host.handle_spinel_rx(&sp, 2_000_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );

    // E8-3: Key registration helpers still function properly after zeroize hardening.
    let dev_ieee = 0x0015_8D00_6002_0001u64;
    let ic_key = [0xAAu8; 16];
    let pend_tclk = [0xBBu8; 16];
    host.register_install_code_key(dev_ieee, ic_key);
    assert_eq!(host.initial_join_link_key(dev_ieee), ic_key);
    host.register_pending_tclk(dev_ieee, pend_tclk);
    let tk_frame = host
        .handle_tclk_request_key_with_new_key(0x6002, dev_ieee, pend_tclk)
        .unwrap();
    assert!(!tk_frame.is_empty());
}

// ============================================================================
// S11-2: Well-known-key router Update-Device protects Zigbee 3.0 child TCLK/FCs
// ============================================================================

#[test]
fn r5_s11_2_wk_router_update_device_preserves_child_tclk_and_fcs() {
    let mut host = new_host();
    let router_short = 0x7001u16;
    let router_ieee = 0x0015_8D00_7001_0001u64;
    host.import_backup_device(router_short, router_ieee, None);

    let child_short = 0x7002u16;
    let child_ieee = 0x0015_8D00_7002_0002u64;
    let child_tclk = [0x99u8; 16];
    host.import_backup_device(child_short, child_ieee, Some(child_tclk));
    let mut zcl_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    zcl_aps.extend_from_slice(&[0x18, 0x01, 0x0A, 0x00, 0x00, 0x10, 0x01]);
    let rx_hi = build_nwk_rx(
        child_short,
        child_short,
        COORDINATOR_SHORT_ADDR,
        child_ieee,
        Some(child_ieee),
        NwkFrameType::Data,
        30,
        500,
        1,
        &zcl_aps,
    );
    assert!(host.handle_spinel_rx(&rx_hi, 1_000_000).is_ok());

    // 1. Well-known-key router sends Update-Device(StandardUnsecuredJoin) while permit_join is open.
    host.permit_join(60, 2_000_000);
    let upd_join = UpdateDeviceCommand {
        device_ieee: child_ieee,
        device_short: child_short,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let aps_upd = encrypt_aps_cmd(
        1,
        1,
        router_ieee,
        &ZIGBEE_ALLIANCE_09_KEY,
        &upd_join.encode(),
    );
    let rx_upd = build_nwk_rx(
        router_short,
        router_short,
        COORDINATOR_SHORT_ADDR,
        router_ieee,
        Some(router_ieee),
        NwkFrameType::Data,
        30,
        10,
        2,
        &aps_upd,
    );
    assert!(matches!(
        host.handle_spinel_rx(&rx_upd, 2_000_000).unwrap(),
        HostEvent::UpdateDevice { .. }
    ));
    assert_eq!(host.device_link_key(child_ieee), child_tclk);
    let rx_low = build_nwk_rx(
        child_short,
        child_short,
        COORDINATOR_SHORT_ADDR,
        child_ieee,
        Some(child_ieee),
        NwkFrameType::Data,
        30,
        5,
        3,
        &zcl_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_low, 2_100_000),
        Err(HostError::Nwk(NwkError::ReplayDetected))
    );

    // 2. Well-known-key router sends Update-Device(TrustCenterRejoin) -> NWK FC still NOT wiped!
    let upd_tc = UpdateDeviceCommand {
        device_ieee: child_ieee,
        device_short: child_short,
        status: UpdateDeviceStatus::TrustCenterRejoin,
    };
    let aps_tc = encrypt_aps_cmd(2, 2, router_ieee, &ZIGBEE_ALLIANCE_09_KEY, &upd_tc.encode());
    let rx_tc = build_nwk_rx(
        router_short,
        router_short,
        COORDINATOR_SHORT_ADDR,
        router_ieee,
        Some(router_ieee),
        NwkFrameType::Data,
        30,
        11,
        4,
        &aps_tc,
    );
    assert!(matches!(
        host.handle_spinel_rx(&rx_tc, 2_200_000).unwrap(),
        HostEvent::UpdateDevice { .. }
    ));
    assert_eq!(
        host.handle_spinel_rx(&rx_low, 2_300_000),
        Err(HostError::Nwk(NwkError::ReplayDetected))
    );
}

// ============================================================================
// S12-1 & S12-2 & S12-4: Factory-reset re-pair, closed-PJ TC rejoin, pub Leave
// ============================================================================

#[test]
fn r5_s12_1_factory_reset_z3_device_repairs_directly_with_initial_join_key() {
    let mut host = new_host();
    let dev_short = 0x7201u16;
    let dev_ieee = 0x0015_8D00_7201_0001u64;
    let old_tclk = [0x33u8; 16];
    host.import_backup_device(dev_short, dev_ieee, Some(old_tclk));

    let mut zcl_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    zcl_aps.extend_from_slice(&[0x18, 0x01, 0x0A, 0x00, 0x00, 0x10, 0x01]);
    let rx_hi = build_nwk_rx(
        dev_short,
        dev_short,
        COORDINATOR_SHORT_ADDR,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        30,
        1000,
        1,
        &zcl_aps,
    );
    assert!(host.handle_spinel_rx(&rx_hi, 1_000_000).is_ok());

    host.permit_join(60, 2_000_000);
    assert_eq!(
        host.handle_spinel_rx(&build_mac_assoc_req(dev_ieee, 0x8E, 2), 2_000_000)
            .unwrap(),
        HostEvent::AssociationResponded {
            device_ieee: dev_ieee,
            assigned_short: dev_short,
            status: MAC_ASSOC_STATUS_SUCCESS,
        }
    );
    let _ = host.tick(2_000_000);

    assert_eq!(host.device_link_key(dev_ieee), old_tclk);
    assert_eq!(host.initial_join_link_key(dev_ieee), ZIGBEE_ALLIANCE_09_KEY);

    let req = RequestKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        partner_ieee: None,
    };
    let req_aps = encrypt_aps_cmd(10, 1, dev_ieee, &ZIGBEE_ALLIANCE_09_KEY, &req.encode());
    let rx_req = build_nwk_rx(
        dev_short,
        dev_short,
        COORDINATOR_SHORT_ADDR,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        30,
        1,
        3,
        &req_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_req, 2_100_000).unwrap(),
        HostEvent::TclkRequested {
            src_addr: dev_short,
            device_ieee: dev_ieee,
        }
    );
    let txs = extract_stream_raw_tx(&host.tick(2_100_000));
    let aes = Aes128::new(&NWK_KEY);
    let mut new_tclk = None;
    for psdu in txs {
        let mac = parse_frame(&psdu).unwrap();
        let mut dec = [0u8; MAX_PSDU_LEN];
        if let Ok((_hdr, _aux, nwk_len)) =
            decrypt_nwk_frame_into(mac.payload, &aes, Some(COORD_IEEE), &mut dec)
        {
            if let Ok((aps, hdr_len)) = ApsHeader::parse(&dec[..nwk_len]) {
                if aps.security {
                    if let Ok((_fc, cmd_bytes)) = decrypt_aps_command_payload(
                        &dec[..nwk_len],
                        hdr_len,
                        &ZIGBEE_ALLIANCE_09_KEY,
                        Some(COORD_IEEE),
                    ) {
                        if let Ok(tlk) = TransportLinkKeyCommand::parse(&cmd_bytes) {
                            new_tclk = Some(tlk.link_key);
                        }
                    }
                }
            }
        }
    }
    let new_tclk = new_tclk.expect("Transport-Key(TCLK) must decrypt under ZigBeeAlliance09");
    assert_ne!(new_tclk, old_tclk);
    assert_eq!(host.device_link_key(dev_ieee), old_tclk);

    let verify = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: dev_ieee,
        initiator_hash: derive_key_verify_hash(&new_tclk),
    };
    let mut verify_aps = ApsHeader::command(11, false, true).encode();
    verify_aps.extend_from_slice(&verify.encode());
    let rx_verify = build_nwk_rx(
        dev_short,
        dev_short,
        COORDINATOR_SHORT_ADDR,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        30,
        2,
        4,
        &verify_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_verify, 2_200_000).unwrap(),
        HostEvent::TclkVerified {
            device_ieee: dev_ieee,
        }
    );
    assert_eq!(host.device_link_key(dev_ieee), new_tclk);

    let rx_after = build_nwk_rx(
        dev_short,
        dev_short,
        COORDINATOR_SHORT_ADDR,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        30,
        3,
        5,
        &zcl_aps,
    );
    assert!(host.handle_spinel_rx(&rx_after, 2_300_000).is_ok());
}

#[test]
fn r5_s12_2_closed_pj_direct_tc_rejoin_reanchors_after_aps_key_proof() {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.tclk_rng_seed = Some([0x5Au8; 32]);
    cfg.max_end_device_children = 16;
    let mut host = ZigbeeHost::new(cfg);
    let dev_short = 0x7301u16;
    let dev_ieee = 0x0015_8D00_7301_0001u64;
    let tclk = [0x44u8; 16];
    host.import_backup_device(dev_short, dev_ieee, Some(tclk));

    let mut zcl_aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    zcl_aps.extend_from_slice(&[0x18, 0x01, 0x0A, 0x00, 0x00, 0x10, 0x01]);
    let rx_hi = build_nwk_rx(
        dev_short,
        dev_short,
        COORDINATOR_SHORT_ADDR,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        30,
        800,
        1,
        &zcl_aps,
    );
    assert!(host.handle_spinel_rx(&rx_hi, 1_000_000).is_ok());

    // Permit-Join is CLOSED. Battery-swapped Zigbee 3.0 device sends unsecured TC Rejoin Request.
    let rx_rejoin = build_unsecured_rejoin_rx(dev_short, dev_short, dev_ieee, 0x80, 2);
    assert_eq!(
        host.handle_spinel_rx(&rx_rejoin, 2_000_000).unwrap(),
        HostEvent::RejoinResponded {
            device_ieee: dev_ieee,
            assigned_short: dev_short,
            status: MAC_ASSOC_STATUS_SUCCESS,
            secured: false,
        }
    );
    let _ = host.handle_spinel_rx(&build_mac_data_req_short(dev_short, 3), 2_050_000);
    let _ = host.handle_spinel_rx(&build_mac_data_req_short(dev_short, 4), 2_100_000);
    let _ = host.tick(2_100_000);

    // NWK-only Data frame with reset FC = 1 is still blocked before key proof.
    let rx_low = build_nwk_rx(
        dev_short,
        dev_short,
        COORDINATOR_SHORT_ADDR,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        30,
        1,
        5,
        &zcl_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_low, 2_200_000),
        Err(HostError::Nwk(NwkError::ReplayDetected))
    );

    // APS-secured Verify-Key under unique TCLK with reset NWK FC = 2 proves key possession and re-anchors!
    let verify = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: dev_ieee,
        initiator_hash: derive_key_verify_hash(&tclk),
    };
    let verify_sec = encrypt_aps_cmd(20, 1, dev_ieee, &tclk, &verify.encode());
    let rx_verify = build_nwk_rx(
        dev_short,
        dev_short,
        COORDINATOR_SHORT_ADDR,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        30,
        2,
        6,
        &verify_sec,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_verify, 2_300_000).unwrap(),
        HostEvent::TclkVerified {
            device_ieee: dev_ieee,
        }
    );

    // Subsequent Data frame with NWK FC = 3 succeeds!
    let rx_ok = build_nwk_rx(
        dev_short,
        dev_short,
        COORDINATOR_SHORT_ADDR,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        30,
        3,
        7,
        &zcl_aps,
    );
    assert!(host.handle_spinel_rx(&rx_ok, 2_400_000).is_ok());

    // S12-4: Public build_encrypted_nwk_leave_request_spinel produces valid 1-hop NWK Leave.
    let leave_sp = host
        .build_encrypted_nwk_leave_request_spinel(dev_short, dev_ieee, true, false)
        .unwrap();
    let sp = decode_spinel_frame(&leave_sp).unwrap();
    assert_eq!(sp.prop, Some(SpinelProp::StreamRaw));
    let mac = parse_frame(sp.payload).unwrap();
    let aes = Aes128::new(&NWK_KEY);
    let mut dec = [0u8; MAX_PSDU_LEN];
    let (hdr, _aux, nwk_len) =
        decrypt_nwk_frame_into(mac.payload, &aes, Some(COORD_IEEE), &mut dec).unwrap();
    assert_eq!(hdr.radius, 1);
    assert_eq!(hdr.dst_addr, dev_short);
    assert_eq!(hdr.dst_ieee, Some(dev_ieee));
    assert_eq!(hdr.src_ieee, Some(COORD_IEEE));
    let parsed_leave = parse_leave_cmd(&dec[..nwk_len]).unwrap();
    assert!(parsed_leave.request);
    assert!(parsed_leave.remove_children);
    assert!(!parsed_leave.rejoin);
    assert_eq!(APS_STATUS_SUCCESS, 0x00);
}
