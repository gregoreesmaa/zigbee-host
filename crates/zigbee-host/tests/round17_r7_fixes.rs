//! Round 7 consolidated regression tests for `zigbee-host`.
//!
//! Covers:
//! - S11-1: Reject `auth_src_ieee == 0 || u64::MAX`; never overwrite existing `short_to_ieee` / `ieee_to_short` binding from arbitrary 1-hop NWK aux IEEE
//! - S11-2: `ZDO_DEVICE_ANNCE` enforces origin match and refuses displacing bound TCLK / closed-PJ devices
//! - S11-3: Initial join-key fallback requires active `pending_tc_rejoin_fc_reset` & matching short; `Request-Key` never overwrites existing IEEE binding
//! - G8-1: `aps_fc_rollback` restored on duplicate APS command early return and general `Err` arm
//! - G8-2: Well-known-key router `Update-Device(StandardUnsecuredJoin)` preserves victim binding/roaming/dup/shaper state
//! - G6-1: `ZDO_IEEE_ADDR_REQ` `INV_REQUESTTYPE` echoes `(ieee_addr, nwk_addr_of_interest)`
//! - G7-1..G7-4: Delayed broadcast relay passive-ACK pre-population & cancel, `outgoing_cost > 0` filter, `NWK_STATUS_ADDRESS_CONFLICT` indirect queue cleanup, `relay_index == 0` coordinator check
//! - G5-1: `clear_aps_frag_slots_for` on device rebind & purge
//! - G4-1..G4-5: StormShaper unicast clears stale pending coalesce, `purge_device` cleans group membership, broadcast priority selection, `group_safe_two_pointer` in-flight check, `enqueue_coalesced_groupcast` full fallback
//! - S12-1..S12-2: Generalized `pending_tclk_cmd_retries` (Transport-Key & Confirm-Key) + 6 s `Verify-Key` retry grace window
//! - S12-6..S12-7: `ImmediateTxQueue` flat byte-arena + O(1) `export_link_key_at` / `export_aps_link_key_table_slice` / `export_direct_end_device_entry`

use ieee802154_core::aes_ccm::{ccm_star_encrypt_with_cipher, Aes128, SecurityLevel};
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    build_zcl_on_off, derive_key_load_key, derive_key_verify_hash, AddrRsp, ApsDeliveryMode,
    ApsExtendedHeader, ApsHeader, ApsZclError, DeviceAnnce, IeeeAddrReq, OnOffCmd,
    RequestKeyCommand, UpdateDeviceCommand, UpdateDeviceStatus, VerifyKeyCommand, CLUSTER_ON_OFF,
    PROFILE_HA, REQUEST_KEY_TYPE_TC_LINK_KEY, ZDO_DEVICE_ANNCE, ZDO_IEEE_ADDR_REQ,
    ZDO_IEEE_ADDR_RSP, ZDO_STATUS_INV_REQUESTTYPE, ZIGBEE_ALLIANCE_09_KEY,
};
use zigbee_host::nwk::{
    build_leave_cmd, build_link_status_cmd, build_zigbee_nonce, decrypt_nwk_frame_into,
    encrypt_nwk_frame_into, LeaveCmd, LinkStatusEntry, NwkAuxSecHeader, NwkDiscoverRoute,
    NwkFrameControl, NwkFrameType, NwkHeader, SourceRouteSubframe, ZigbeeKeyType,
    NWK_BROADCAST_ROUTERS, NWK_BROADCAST_RX_ON_IDLE, NWK_CMD_NETWORK_STATUS,
    NWK_PASSIVE_ACK_TIMEOUT_US, NWK_STATUS_ADDRESS_CONFLICT,
};
use zigbee_host::storm_shaper::{BroadcastTx, ScheduledTx, StormShaper, StormShaperConfig};
use zigbee_host::{HostError, HostEvent, ZigbeeHost, ZigbeeHostConfig};

const COORD_SHORT: u16 = 0x0000;
const PAN_ID: u16 = 0x1A62;
const COORD_IEEE: u64 = 0x0012_4B00_26B4_7777;
const NWK_KEY: [u8; 16] = [
    0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2A, 0x2B, 0x2C, 0x2D, 0x2E, 0x2F, 0x07,
];
const CHANNEL: u8 = 15;

fn new_host() -> ZigbeeHost {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.tclk_rng_seed = Some([0x77u8; 32]);
    cfg.passive_ack_retries = 2;
    ZigbeeHost::new(cfg)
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

#[allow(clippy::too_many_arguments)]
fn build_nwk_rx(
    mac_src: u16,
    nwk_src: u16,
    nwk_dst: u16,
    aux_ieee: u64,
    nwk_src_ieee: Option<u64>,
    frame_type: NwkFrameType,
    radius: u8,
    nwk_fc: u32,
    nwk_seq: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut fc = match frame_type {
        NwkFrameType::Data => NwkFrameControl::data_secured(),
        NwkFrameType::Command => NwkFrameControl::command_secured(),
    };
    fc.src_ieee = nwk_src_ieee.is_some();
    let hdr = NwkHeader {
        frame_ctrl: fc,
        dst_addr: nwk_dst,
        src_addr: nwk_src,
        radius,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: nwk_src_ieee,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, aux_ieee, 0);
    let aes = Aes128::new(&NWK_KEY);
    let mut nwk_buf = [0u8; MAX_PSDU_LEN];
    let nwk_len = encrypt_nwk_frame_into(&hdr, &aux, payload, &aes, &mut nwk_buf).unwrap();
    let mac_dst = if nwk_dst >= 0xFFF8 {
        0xFFFF
    } else {
        COORD_SHORT
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let mac_len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: mac_dst < 0xFFF8,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(nwk_seq),
            dst_pan_id: Some(PAN_ID),
            dst_addr: Addr::Short(mac_dst),
            src_pan_id: None,
            src_addr: Addr::Short(mac_src),
            aux_security: None,
            header_ies: &[],
            payload: &nwk_buf[..nwk_len],
        },
        &mut psdu,
    )
    .unwrap();
    wrap_stream_raw_rx(&psdu[..mac_len])
}

fn encrypt_aps_cmd(
    aps_counter: u8,
    aps_fc: u32,
    src_ieee: u64,
    link_key: &[u8; 16],
    cmd_payload: &[u8],
) -> Vec<u8> {
    let aps_hdr = ApsHeader::command(aps_counter, true, true).encode();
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
    let cipher = Aes128::new(link_key);
    let mut ct = cmd_payload.to_vec();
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

fn extract_stream_raw_tx(frames: &[Vec<u8>]) -> Vec<Vec<u8>> {
    frames
        .iter()
        .filter_map(|f| {
            let sp = decode_spinel_frame(f).ok()?;
            if sp.cmd == SpinelCmd::PropValueSet && sp.prop == Some(SpinelProp::StreamRaw) {
                Some(sp.payload.to_vec())
            } else {
                None
            }
        })
        .collect()
}

#[test]
fn r7_s11_1_rejects_zero_max_auth_ieee_and_protects_existing_bindings() {
    let mut host = new_host();
    let victim_short = 0x2001u16;
    let victim_ieee = 0x0015_8D00_7001_0001u64;
    let attacker_ieee = 0x0015_8D00_7001_9999u64;
    host.import_backup_device(victim_short, victim_ieee, Some([0x33u8; 16]));

    let aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    // 1. auth_src_ieee == 0 and u64::MAX must be ignored.
    for bad_ieee in [0u64, u64::MAX] {
        let rx = build_nwk_rx(
            0x2099,
            0x2099,
            COORD_SHORT,
            bad_ieee,
            None,
            NwkFrameType::Data,
            30,
            1,
            1,
            &aps,
        );
        assert_eq!(
            host.handle_spinel_rx(&rx, 10_000).unwrap(),
            HostEvent::IgnoredMacFrame(FrameType::Data)
        );
        assert_eq!(host.short_to_ieee(0x2099), None);
    }

    // 2. Arbitrary 1-hop NWK frame from victim_short with attacker aux_ieee must NOT overwrite binding.
    let spoof = build_nwk_rx(
        victim_short,
        victim_short,
        COORD_SHORT,
        attacker_ieee,
        None,
        NwkFrameType::Data,
        30,
        1,
        2,
        &aps,
    );
    let _ = host.handle_spinel_rx(&spoof, 20_000).unwrap();
    assert_eq!(host.short_to_ieee(victim_short), Some(victim_ieee));
    assert_eq!(host.ieee_to_short(attacker_ieee), None);
}

#[test]
fn r7_s11_2_device_annce_origin_and_displacement_guards() {
    let mut host = new_host();
    let victim_short = 0x2101u16;
    let victim_ieee = 0x0015_8D00_7002_0001u64;
    let other_short = 0x2102u16;
    let other_ieee = 0x0015_8D00_7002_0002u64;
    host.import_backup_device(victim_short, victim_ieee, Some([0x44u8; 16]));
    host.import_backup_device(other_short, other_ieee, None);

    let make_annce_aps = |nwk_addr: u16, ieee_addr: u64, aps_cnt: u8| {
        let mut aps =
            ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, aps_cnt, false).encode();
        aps.extend_from_slice(
            &DeviceAnnce {
                tsn: aps_cnt,
                nwk_addr,
                ieee_addr,
                capability: 0b0000_1110,
            }
            .encode(),
        );
        aps
    };

    // 1. Mismatched nwk_header.src_addr != annce.nwk_addr -> ignored.
    let bad_src = build_nwk_rx(
        other_short,
        other_short,
        NWK_BROADCAST_RX_ON_IDLE,
        other_ieee,
        None,
        NwkFrameType::Data,
        10,
        1,
        1,
        &make_annce_aps(victim_short, other_ieee, 1),
    );
    assert_eq!(
        host.handle_spinel_rx(&bad_src, 10_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
    assert_eq!(host.short_to_ieee(victim_short), Some(victim_ieee));

    // 2. Direct-hop mismatch (annce.ieee_addr != auth_src_ieee) -> ignored.
    let bad_ieee = build_nwk_rx(
        other_short,
        other_short,
        NWK_BROADCAST_RX_ON_IDLE,
        other_ieee,
        None,
        NwkFrameType::Data,
        10,
        2,
        2,
        &make_annce_aps(other_short, 0x0015_8D00_7002_8888, 2),
    );
    assert_eq!(
        host.handle_spinel_rx(&bad_ieee, 20_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
    assert_eq!(host.short_to_ieee(other_short), Some(other_ieee));
    assert_eq!(host.ieee_to_short(0x0015_8D00_7002_8888), None);

    // 3. Even with permit_join open, Device_annce cannot displace an existing bound IEEE with a verified TCLK.
    host.permit_join(180, 30_000);
    let displace_tclk = build_nwk_rx(
        victim_short,
        victim_short,
        NWK_BROADCAST_RX_ON_IDLE,
        other_ieee,
        None,
        NwkFrameType::Data,
        10,
        3,
        3,
        &make_annce_aps(victim_short, other_ieee, 3),
    );
    assert_eq!(
        host.handle_spinel_rx(&displace_tclk, 35_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
    assert_eq!(host.short_to_ieee(victim_short), Some(victim_ieee));
}

#[test]
fn r7_s11_3_initial_fallback_requires_pending_reset_and_matching_short() {
    let mut host = new_host();
    let victim_short = 0x2201u16;
    let victim_ieee = 0x0015_8D00_7003_0001u64;
    let tclk = [0x55u8; 16];
    host.import_backup_device(victim_short, victim_ieee, Some(tclk));
    host.permit_join(180, 100_000);

    let req = RequestKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        partner_ieee: None,
    };
    let req_aps = encrypt_aps_cmd(1, 1, victim_ieee, &ZIGBEE_ALLIANCE_09_KEY, &req.encode());

    // Without an active `pending_tc_rejoin_fc_reset` (e.g. from MAC assoc / Update-Device),
    // fallback to ZigBeeAlliance09 MUST be rejected even while permit_join is open!
    let rx = build_nwk_rx(
        victim_short,
        victim_short,
        COORD_SHORT,
        victim_ieee,
        Some(victim_ieee),
        NwkFrameType::Data,
        30,
        1,
        1,
        &req_aps,
    );
    assert!(matches!(
        host.handle_spinel_rx(&rx, 110_000),
        Err(HostError::ApsZcl(ApsZclError::Crypto(_)))
    ));
}

#[test]
fn r7_g8_1_g8_2_aps_fc_rollback_and_wk_router_unsecured_join_isolation() {
    let mut host = new_host();
    let router_short = 0x2301u16;
    let router_ieee = 0x0015_8D00_7004_0001u64;
    let victim_short = 0x2302u16;
    let victim_ieee = 0x0015_8D00_7004_0002u64;
    let victim_tclk = [0x66u8; 16];
    host.import_backup_device(router_short, router_ieee, None);
    host.import_backup_device(victim_short, victim_ieee, Some(victim_tclk));
    host.permit_join(180, 100_000);

    // G8-2: Well-known-key router sends Update-Device(StandardUnsecuredJoin) for victim with new short 0x2399.
    // Must NOT overwrite victim's short_to_ieee binding!
    let upd = UpdateDeviceCommand {
        device_ieee: victim_ieee,
        device_short: 0x2399,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let upd_aps = encrypt_aps_cmd(5, 10, router_ieee, &ZIGBEE_ALLIANCE_09_KEY, &upd.encode());
    let rx_upd = build_nwk_rx(
        router_short,
        router_short,
        COORD_SHORT,
        router_ieee,
        Some(router_ieee),
        NwkFrameType::Data,
        30,
        1,
        1,
        &upd_aps,
    );
    host.handle_spinel_rx(&rx_upd, 110_000).unwrap();
    assert_eq!(host.ieee_to_short(victim_ieee), Some(victim_short));
    assert_eq!(host.short_to_ieee(0x2399), None);

    // G8-1: Malformed APS command (truncated Update-Device payload -> Err) with high aps_fc=500
    // MUST roll back `incoming_aps_fc` so a subsequent legitimate command with aps_fc=20 succeeds!
    let bad_aps = encrypt_aps_cmd(6, 500, router_ieee, &ZIGBEE_ALLIANCE_09_KEY, &[0x06, 0x01]);
    let rx_bad = build_nwk_rx(
        router_short,
        router_short,
        COORD_SHORT,
        router_ieee,
        Some(router_ieee),
        NwkFrameType::Data,
        30,
        2,
        2,
        &bad_aps,
    );
    assert!(host.handle_spinel_rx(&rx_bad, 120_000).is_err());

    // Subsequent valid APS command with aps_fc=20 (< 500, > 10) must NOT fail ReplayDetected!
    let upd2 = UpdateDeviceCommand {
        device_ieee: 0x0015_8D00_7004_0099,
        device_short: 0x2398,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let good_aps = encrypt_aps_cmd(7, 20, router_ieee, &ZIGBEE_ALLIANCE_09_KEY, &upd2.encode());
    let rx_good = build_nwk_rx(
        router_short,
        router_short,
        COORD_SHORT,
        router_ieee,
        Some(router_ieee),
        NwkFrameType::Data,
        30,
        3,
        3,
        &good_aps,
    );
    host.handle_spinel_rx(&rx_good, 130_000).unwrap();
}

#[test]
fn r7_g6_1_ieee_addr_req_inv_requesttype_echoes_target() {
    let mut host = new_host();
    let child_short = 0x2401u16;
    let child_ieee = 0x0015_8D00_7005_0001u64;
    let req_short = 0x2402u16;
    let req_ieee = 0x0015_8D00_7005_0002u64;
    host.import_backup_device(child_short, child_ieee, None);
    assert!(host.mark_backup_end_device(child_short, true));
    host.import_backup_device(req_short, req_ieee, None);

    let mut zdo_aps =
        ApsHeader::zdo(ApsDeliveryMode::Unicast, ZDO_IEEE_ADDR_REQ, 1, false).encode();
    zdo_aps.extend_from_slice(
        &IeeeAddrReq {
            tsn: 42,
            nwk_addr_of_interest: child_short,
            request_type: 0x02, // invalid request_type
            start_index: 0,
        }
        .encode(),
    );
    let rx = build_nwk_rx(
        req_short,
        req_short,
        COORD_SHORT,
        req_ieee,
        None,
        NwkFrameType::Data,
        30,
        1,
        1,
        &zdo_aps,
    );
    let _ = host.handle_spinel_rx(&rx, 10_000).unwrap();
    let tx = extract_stream_raw_tx(&host.tick(10_000));
    assert_eq!(tx.len(), 1);
    let mac = parse_frame(&tx[0]).unwrap();
    let aes = Aes128::new(&NWK_KEY);
    let mut dec = [0u8; MAX_PSDU_LEN];
    let (_, _, n) = decrypt_nwk_frame_into(mac.payload, &aes, Some(COORD_IEEE), &mut dec).unwrap();
    let (aps, aps_len) = ApsHeader::parse(&dec[..n]).unwrap();
    assert_eq!(aps.cluster_id, Some(ZDO_IEEE_ADDR_RSP));
    let rsp = AddrRsp::parse(&dec[aps_len..n]).unwrap();
    assert_eq!(rsp.status, ZDO_STATUS_INV_REQUESTTYPE);
    assert_eq!(rsp.ieee_addr, child_ieee);
    assert_eq!(rsp.nwk_addr, child_short);
}

#[test]
fn r7_g7_1_g7_2_g7_3_g7_4_passive_ack_delay_bidir_conflict_and_relay_idx0() {
    let mut host = new_host();
    let r1_short = 0x2501u16;
    let r1_ieee = 0x0015_8D00_7006_0001u64;
    let r2_short = 0x2502u16;
    let r2_ieee = 0x0015_8D00_7006_0002u64;

    // G7-2: r1 has outgoing_cost == 0 (unidirectional), r2 has outgoing_cost == 1 (bidirectional).
    let ls_unidir = build_link_status_cmd(&[], true, true);
    let ls_bidir = build_link_status_cmd(
        &[LinkStatusEntry {
            neighbor_addr: COORD_SHORT,
            incoming_cost: 1,
            outgoing_cost: 1,
        }],
        true,
        true,
    );
    host.handle_spinel_rx(
        &build_nwk_rx(
            r1_short,
            r1_short,
            NWK_BROADCAST_ROUTERS,
            r1_ieee,
            None,
            NwkFrameType::Command,
            1,
            1,
            1,
            &ls_unidir,
        ),
        10_000,
    )
    .unwrap();
    host.handle_spinel_rx(
        &build_nwk_rx(
            r2_short,
            r2_short,
            NWK_BROADCAST_ROUTERS,
            r2_ieee,
            None,
            NwkFrameType::Command,
            1,
            1,
            2,
            &ls_bidir,
        ),
        20_000,
    )
    .unwrap();

    // G7-1: Broadcast from r1 (radius=10) queues DelayedBroadcastRelay expecting ONLY r2 (bidirectional).
    // Before jitter fires, r2 rebroadcasts -> pre-populated expected_relayers becomes empty -> NO passive-ACK retry!
    host.import_backup_device(r1_short, r1_ieee, None);
    host.import_backup_device(r2_short, r2_ieee, None);
    let bcast_payload = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    host.handle_spinel_rx(
        &build_nwk_rx(
            r1_short,
            r1_short,
            NWK_BROADCAST_RX_ON_IDLE,
            r1_ieee,
            None,
            NwkFrameType::Data,
            10,
            2,
            77,
            &bcast_payload,
        ),
        100_000,
    )
    .unwrap();
    // r2 echoes immediately at 105_000 (while coordinator's relay is still in delayed_broadcast_relays).
    host.handle_spinel_rx(
        &build_nwk_rx(
            r2_short,
            r1_short,
            NWK_BROADCAST_RX_ON_IDLE,
            r2_ieee,
            None,
            NwkFrameType::Data,
            9,
            2,
            77,
            &bcast_payload,
        ),
        105_000,
    )
    .unwrap();
    // Relay fires at 200_000; NO passive-ACK retry should fire at 200_000 + NWK_PASSIVE_ACK_TIMEOUT_US!
    let relay_tx = extract_stream_raw_tx(&host.tick(200_000));
    assert_eq!(relay_tx.len(), 1);
    let retry_tx = extract_stream_raw_tx(&host.tick(200_000 + NWK_PASSIVE_ACK_TIMEOUT_US + 1_000));
    assert!(
        retry_tx.is_empty(),
        "G7-1/G7-2: overheard echo during jitter window must cancel passive-ACK enrollment"
    );

    // G7-3: NWK_STATUS_ADDRESS_CONFLICT clears stale indirect_tx_queue for sleepy child before Rejoin Response.
    let child_short = 0x2550u16;
    let child_ieee = 0x0015_8D00_7006_0050u64;
    host.import_backup_device(child_short, child_ieee, None);
    assert!(host.mark_backup_end_device(child_short, false));
    host.enqueue_indirect_tx_at(child_ieee, vec![0xAA, 0xBB], 300_000);
    let _ = host.tick(300_000);
    assert_eq!(host.indirect_tx_len(child_ieee), 1);

    let mut status_cmd = [0u8; 4];
    status_cmd[0] = NWK_CMD_NETWORK_STATUS;
    status_cmd[1] = NWK_STATUS_ADDRESS_CONFLICT;
    status_cmd[2..4].copy_from_slice(&child_short.to_le_bytes());
    host.handle_spinel_rx(
        &build_nwk_rx(
            r2_short,
            r2_short,
            COORD_SHORT,
            r2_ieee,
            None,
            NwkFrameType::Command,
            10,
            3,
            80,
            &status_cmd,
        ),
        310_000,
    )
    .unwrap();
    // Stale frame was cleared; only the new unsolicited Rejoin Response (len 1) is queued.
    assert_eq!(host.indirect_tx_len(child_ieee), 1);

    // G7-4: Forwarded source-routed unicast with relay_index == 0 MUST check relays[0] == 0x0000.
    let mut fc = NwkFrameControl::data_secured();
    fc.source_route = true;
    fc.discover_route = NwkDiscoverRoute::Suppress;
    let hdr = NwkHeader {
        frame_ctrl: fc,
        dst_addr: 0x2599,
        src_addr: r2_short,
        radius: 10,
        seq_num: 81,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: Some(SourceRouteSubframe {
            relay_index: 0,
            relays: vec![0x7777], // NOT COORDINATOR_SHORT_ADDR!
        }),
    };
    let aux = NwkAuxSecHeader::network_key(4, r2_ieee, 0);
    let aes = Aes128::new(&NWK_KEY);
    let mut nwk_buf = [0u8; MAX_PSDU_LEN];
    let nwk_len = encrypt_nwk_frame_into(&hdr, &aux, &[0x00, 0x01], &aes, &mut nwk_buf).unwrap();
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
            seq_num: Some(81),
            dst_pan_id: Some(PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr: Addr::Short(r2_short),
            aux_security: None,
            header_ies: &[],
            payload: &nwk_buf[..nwk_len],
        },
        &mut psdu,
    )
    .unwrap();
    let ev = host
        .handle_spinel_rx(&wrap_stream_raw_rx(&psdu[..mac_len]), 320_000)
        .unwrap();
    assert_eq!(ev, HostEvent::IgnoredMacFrame(FrameType::Data));
    assert!(extract_stream_raw_tx(&host.tick(320_000)).is_empty());
}

#[test]
fn r7_g5_1_aps_frag_slots_cleared_on_purge_and_rebind() {
    let mut host = new_host();
    let dev_short = 0x2601u16;
    let dev_ieee = 0x0015_8D00_7007_0001u64;
    host.import_backup_device(dev_short, dev_ieee, None);

    // Send fragment 0 of 2 from dev_short.
    let mut frag0 = ApsHeader {
        frame_type: zigbee_host::aps_zcl::ApsFrameType::Data,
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
        aps_counter: 9,
        ext_hdr: Some(ApsExtendedHeader {
            fragmentation: 0x01,
            block_number: Some(2),
            ack_bitfield: None,
        }),
    }
    .encode();
    frag0.extend_from_slice(&[0x11, 0x01, 0x01]);
    let rx0 = build_nwk_rx(
        dev_short,
        dev_short,
        COORD_SHORT,
        dev_ieee,
        None,
        NwkFrameType::Data,
        30,
        1,
        1,
        &frag0,
    );
    assert!(matches!(
        host.handle_spinel_rx(&rx0, 10_000).unwrap(),
        HostEvent::ApsFragmentReceived {
            block_number: 0,
            total_blocks: 2,
            ..
        }
    ));
    let _ = host.tick(10_000);

    // Device leaves (rejoin=false) -> purge_device_state clears APS fragmentation slot so
    // subsequent block 1 is rejected!
    let leave_cmd = build_leave_cmd(&LeaveCmd {
        rejoin: false,
        request: false,
        remove_children: false,
    });
    let rx_leave = build_nwk_rx(
        dev_short,
        dev_short,
        COORD_SHORT,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Command,
        1,
        2,
        2,
        &leave_cmd,
    );
    host.handle_spinel_rx(&rx_leave, 15_000).unwrap();
    let _ = host.tick(15_000);
    host.import_backup_device(dev_short, dev_ieee, None);
    let mut frag1 = ApsHeader {
        frame_type: zigbee_host::aps_zcl::ApsFrameType::Data,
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
        aps_counter: 9,
        ext_hdr: Some(ApsExtendedHeader {
            fragmentation: 0x02,
            block_number: Some(1),
            ack_bitfield: None,
        }),
    }
    .encode();
    frag1.extend_from_slice(&[0x00]);
    let rx1 = build_nwk_rx(
        dev_short,
        dev_short,
        COORD_SHORT,
        dev_ieee,
        None,
        NwkFrameType::Data,
        30,
        3,
        3,
        &frag1,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx1, 20_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
}

#[test]
fn r7_g4_1_to_g4_5_storm_shaper_coalesce_purge_priority_inflight_and_fallback() {
    // G4-1: enqueue_unicast_with_options clears stale pending_on_off for dst_addr.
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    shaper.register_group(0x1001, [0x3001, 0x3002]);
    assert!(shaper.enqueue_light_on_off(0x3001, true, 0));
    assert!(shaper.enqueue_unicast(
        0x3001,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        build_zcl_on_off(1, OnOffCmd::Off),
    ));
    let txs = shaper.tick(200_000);
    assert_eq!(txs.len(), 1);
    assert!(
        matches!(&txs[0], ScheduledTx::Unicast(u) if u.dst_addr == 0x3001 && u.payload[2] == 0x00)
    );

    // G4-2: purge_device cleans member_to_groups and groups.
    shaper.purge_device(0x3001);
    assert!(!shaper.is_in_registered_group(0x3001));
    assert!(shaper.is_in_registered_group(0x3002));
    shaper.purge_device(0x3002);
    assert!(!shaper.is_in_registered_group(0x3002));

    // G4-3: broadcast_queue selects minimum class_rank (General before LinkStatus1Hop).
    let mut shaper_p = StormShaper::new(StormShaperConfig::default());
    assert!(shaper_p.enqueue_broadcast(BroadcastTx {
        dst_addr: NWK_BROADCAST_ROUTERS,
        is_nwk_command: true,
        radius: 1,
        payload: vec![0x08, 0x60], // LinkStatus1Hop (rank 3)
    }));
    assert!(shaper_p.enqueue_broadcast(BroadcastTx {
        dst_addr: NWK_BROADCAST_RX_ON_IDLE,
        is_nwk_command: false,
        radius: 30,
        payload: vec![0x00, 0x01, 0x02], // General (rank 2)
    }));
    let first = shaper_p.tick(0);
    assert!(matches!(&first[0], ScheduledTx::Broadcast(b) if !b.is_nwk_command));

    // G4-4: group_safe_two_pointer refuses partial-group coalescing when non-targeted member
    // has ANY in-flight state-mutating OnOff/Level command, even with last_tx_us < updated_at_us.
    let mut shaper_g = StormShaper::new(StormShaperConfig::default());
    shaper_g.register_group(0x1002, [0x4001, 0x4002, 0x4003]);
    shaper_g.enqueue_unicast(
        0x4001,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        build_zcl_on_off(1, OnOffCmd::On),
    );
    assert_eq!(shaper_g.tick(0).len(), 1); // 0x4001 On is in-flight at last_tx_us=0
    shaper_g.update_light_state_at(0x4001, false, 50_000);
    assert!(shaper_g.enqueue_light_on_off(0x4002, false, 50_000));
    assert!(shaper_g.enqueue_light_on_off(0x4003, false, 52_000));
    let res = shaper_g.tick(160_000);
    assert!(
        matches!(&res[0], ScheduledTx::Unicast(u) if u.dst_addr == 0x4002),
        "G4-4: must fall back to unicast instead of unsafe partial groupcast"
    );

    // G4-5: When pending_groupcasts is full, coalescing breaks out and falls back to paced unicasts.
    let mut cfg = StormShaperConfig::default();
    cfg.max_broadcast_queue = 1;
    let mut shaper_f = StormShaper::new(cfg);
    shaper_f.register_group(0x2001, [0x5001, 0x5002]);
    shaper_f.register_group(0x2002, [0x5003, 0x5004]);
    assert!(shaper_f.enqueue_light_on_off(0x5001, true, 0));
    assert!(shaper_f.enqueue_light_on_off(0x5002, true, 1_000));
    assert!(shaper_f.enqueue_light_on_off(0x5003, true, 2_000));
    assert!(shaper_f.enqueue_light_on_off(0x5004, true, 3_000));
    let out1 = shaper_f.tick(110_000);
    // Group 1 coalesced into pending_groupcasts (cap=1); Group 2 fell back to unicasts!
    assert_eq!(shaper_f.stats().coalesced_groupcasts, 1);
    assert_eq!(out1.len(), 2); // 1 groupcast + 1 unicast
}

#[test]
fn r7_s12_1_s12_2_transport_key_retries_and_verify_key_6s_grace_window() {
    let mut host = new_host();
    let dev_short = 0x2701u16;
    let dev_ieee = 0x0015_8D00_7008_0001u64;
    host.permit_join(180, 100_000);

    // 1. Request-Key -> Transport-Key(TCLK) gets 2x 800 ms retries unless ACKed (S12-1).
    let req = RequestKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        partner_ieee: None,
    };
    let req_aps = encrypt_aps_cmd(1, 1, dev_ieee, &ZIGBEE_ALLIANCE_09_KEY, &req.encode());
    host.handle_spinel_rx(
        &build_nwk_rx(
            dev_short,
            dev_short,
            COORD_SHORT,
            dev_ieee,
            Some(dev_ieee),
            NwkFrameType::Data,
            30,
            1,
            1,
            &req_aps,
        ),
        100_000,
    )
    .unwrap();
    let init_tx = extract_stream_raw_tx(&host.tick(100_000));
    assert_eq!(init_tx.len(), 2); // APS ACK + Transport-Key(TCLK)

    // Retry 1 at +800 ms.
    let retry1 = extract_stream_raw_tx(&host.tick(900_000));
    assert_eq!(
        retry1.len(),
        1,
        "S12-1: Transport-Key(TCLK) retry 1 at +800 ms"
    );

    // Extract staged TCLK and send Verify-Key -> promotes TCLK & starts Confirm-Key retries.
    let aes = Aes128::new(&NWK_KEY);
    let mut dec = [0u8; MAX_PSDU_LEN];
    let mac = parse_frame(&retry1[0]).unwrap();
    let (_, _, n) = decrypt_nwk_frame_into(mac.payload, &aes, Some(COORD_IEEE), &mut dec).unwrap();
    let (_aps, aps_len) = ApsHeader::parse(&dec[..n]).unwrap();
    let klk = Aes128::new(&derive_key_load_key(&ZIGBEE_ALLIANCE_09_KEY));
    let mut pt = [0u8; MAX_PSDU_LEN];
    let (_, pt_len) = zigbee_host::aps_zcl::decrypt_aps_command_payload_with_cipher_into(
        &dec[..n],
        aps_len,
        &klk,
        ZigbeeKeyType::KeyLoadKey,
        Some(COORD_IEEE),
        &mut pt,
    )
    .unwrap();
    let tlk = zigbee_host::aps_zcl::TransportLinkKeyCommand::parse(&pt[..pt_len]).unwrap();

    let verify = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: dev_ieee,
        initiator_hash: derive_key_verify_hash(&tlk.link_key),
    };
    let mut verify_aps = ApsHeader::command(2, false, true).encode();
    verify_aps.extend_from_slice(&verify.encode());
    assert_eq!(
        host.handle_spinel_rx(
            &build_nwk_rx(
                dev_short,
                dev_short,
                COORD_SHORT,
                dev_ieee,
                Some(dev_ieee),
                NwkFrameType::Data,
                30,
                2,
                2,
                &verify_aps,
            ),
            1_000_000,
        )
        .unwrap(),
        HostEvent::TclkVerified {
            device_ieee: dev_ieee
        }
    );
    let _ = host.tick(1_000_000);
    // Exhaust the 2x 800 ms Confirm-Key retries (at 1.8 s and 2.6 s).
    assert_eq!(extract_stream_raw_tx(&host.tick(1_800_000)).len(), 1);
    assert_eq!(extract_stream_raw_tx(&host.tick(2_600_000)).len(), 1);

    // S12-2: Late Verify-Key retry at 4.2 s (within 6 s post-promotion grace window) MUST NOT
    // be dropped as DuplicateApsFrame even after pending_tclk_cmd_retries drained!
    assert_eq!(
        host.handle_spinel_rx(
            &build_nwk_rx(
                dev_short,
                dev_short,
                COORD_SHORT,
                dev_ieee,
                Some(dev_ieee),
                NwkFrameType::Data,
                30,
                3,
                3,
                &verify_aps,
            ),
            4_200_000,
        )
        .unwrap(),
        HostEvent::TclkVerified {
            device_ieee: dev_ieee
        }
    );
}

#[test]
fn r7_s12_6_s12_7_immediate_tx_arena_and_o1_nv_export_slicing() {
    let mut host = new_host();
    let k1 = [0xA1u8; 16];
    let k2 = [0xB2u8; 16];
    host.import_backup_device(0x3002, 0x0015_8D00_8000_0002, Some(k2));
    host.import_backup_device(0x3001, 0x0015_8D00_8000_0001, None);
    host.import_backup_device(0x3003, 0x0015_8D00_8000_0003, Some(k1));
    assert!(host.mark_backup_end_device(0x3002, false));

    // O(1) export_link_key_at matches IEEE-sorted order (0x...0002 -> k2, 0x...0003 -> k1).
    assert_eq!(host.export_link_key_at(0), Some(&k2));
    assert_eq!(host.export_link_key_at(1), Some(&k1));
    assert_eq!(host.export_link_key_at(2), None);

    // export_direct_end_device_entry uses binary_search on sorted_export_ieees -> ami_idx = 1.
    assert_eq!(
        host.export_direct_end_device_entry(0),
        Some((0x3002, 1, false))
    );

    // export_aps_link_key_table_slice writes header (cap=64) + slot0(ami=1,key=0) + slot1(ami=2,key=1).
    let mut slice = [0u8; 12];
    assert_eq!(
        host.export_aps_link_key_table_slice(0, 64, &mut slice),
        Some(12)
    );
    assert_eq!(u16::from_le_bytes([slice[0], slice[1]]), 64);
    assert_eq!(u16::from_le_bytes([slice[2], slice[3]]), 1);
    assert_eq!(u16::from_le_bytes([slice[4], slice[5]]), 0);
    assert_eq!(u16::from_le_bytes([slice[7], slice[8]]), 2);
    assert_eq!(u16::from_le_bytes([slice[9], slice[10]]), 1);

    // S12-6: Zero-alloc APS ACK via ImmediateTxQueue emits valid Spinel frame.
    let aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 11, true).encode();
    host.handle_spinel_rx(
        &build_nwk_rx(
            0x3001,
            0x3001,
            COORD_SHORT,
            0x0015_8D00_8000_0001,
            None,
            NwkFrameType::Data,
            30,
            1,
            1,
            &aps,
        ),
        10_000,
    )
    .unwrap();
    let acks = extract_stream_raw_tx(&host.tick(10_000));
    assert_eq!(acks.len(), 1);
}
