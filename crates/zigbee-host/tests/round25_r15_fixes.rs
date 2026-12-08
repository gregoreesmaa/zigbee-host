//! Targeted regression tests for Round 15 consolidated audit fixes
//! (`S11-1`, `S11-2`, `S12-1`).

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
    derive_key_verify_hash, ApsDeliveryMode, ApsZclError, DeviceAnnce, UpdateDeviceCommand,
    UpdateDeviceStatus, VerifyKeyCommand, REQUEST_KEY_TYPE_TC_LINK_KEY, ZDO_DEVICE_ANNCE,
    ZIGBEE_ALLIANCE_09_KEY,
};
use zigbee_host::nwk::{
    build_zigbee_nonce, ZigbeeKeyType, NWK_BROADCAST_RX_ON_IDLE, NWK_CMD_ROUTE_RECORD,
    NWK_CMD_ROUTE_REQUEST,
};
use zigbee_host::{
    decrypt_nwk_frame, encrypt_nwk_frame, ApsHeader, HostError, HostEvent, NwkAuxSecHeader,
    NwkFrameControl, NwkFrameType, NwkHeader, ZigbeeHost, ZigbeeHostConfig, MAX_DEVICES,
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
    cfg.tclk_rng_seed = Some([0x55u8; 32]);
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
fn build_secured_nwk_psdu(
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
    payload: &[u8],
) -> Vec<u8> {
    let mut fcf = match frame_type {
        NwkFrameType::Data => NwkFrameControl::data_secured(),
        NwkFrameType::Command => NwkFrameControl::command_secured(),
    };
    fcf.src_ieee = nwk_src_ieee.is_some();
    let nwk_hdr = NwkHeader {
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
    let aux = NwkAuxSecHeader {
        key_type: ZigbeeKeyType::NetworkKey,
        extended_nonce: true,
        sec_ctrl_upper: 0,
        frame_counter: nwk_fc,
        source_ieee: Some(aux_src_ieee),
        key_seq_num: Some(0),
    };
    let nwk_bytes = encrypt_nwk_frame(&nwk_hdr, &aux, payload, &NWK_KEY).unwrap();
    let builder = FrameBuilder {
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
            src_addr_mode: match mac_src {
                Addr::Short(_) => AddrMode::Short,
                Addr::Extended(_) => AddrMode::Extended,
                Addr::None => AddrMode::None,
            },
        },
        seq_num: Some(mac_seq),
        dst_pan_id: Some(PAN_ID),
        dst_addr: mac_dst,
        src_pan_id: None,
        src_addr: mac_src,
        aux_security: None,
        header_ies: &[],
        payload: &nwk_bytes,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&builder, &mut psdu).unwrap();
    psdu[..len].to_vec()
}

fn build_mac_assoc_req_psdu(device_ieee: u64, capability: u8, mac_seq: u8) -> Vec<u8> {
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
        seq_num: Some(mac_seq),
        dst_pan_id: Some(PAN_ID),
        dst_addr: Addr::Short(COORD_SHORT),
        src_pan_id: Some(0xFFFF),
        src_addr: Addr::Extended(device_ieee),
        aux_security: None,
        header_ies: &[],
        payload: &payload,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&builder, &mut psdu).unwrap();
    psdu[..len].to_vec()
}

#[test]
fn r15_s11_1_install_code_blocks_device_annce_bind_and_open_pj_evicts_bound_tier2() {
    // Part A: With join_uses_install_code_key = true, ZDO_DEVICE_ANNCE from an unknown IEEE
    // MUST NOT bind it into short_to_ieee/devices, even across repeated frames.
    let mut host = make_host();
    host.set_join_uses_install_code_key(true);
    let rogue_short = 0x5555u16;
    let rogue_ieee = 0x0015_8D00_DEAD_5555u64;

    for seq in 1u8..=2 {
        let annce = DeviceAnnce {
            tsn: seq,
            nwk_addr: rogue_short,
            ieee_addr: rogue_ieee,
            capability: 0x8E,
        };
        let mut aps =
            ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, seq, false).encode();
        aps.extend_from_slice(&annce.encode());
        let psdu = build_secured_nwk_psdu(
            Addr::Short(rogue_short),
            Addr::Short(0xFFFF),
            rogue_short,
            NWK_BROADCAST_RX_ON_IDLE,
            Some(rogue_ieee),
            rogue_ieee,
            u32::from(seq),
            seq,
            seq,
            NwkFrameType::Data,
            &aps,
        );
        let _ = host
            .handle_mac_psdu_rx_raw(&psdu, None, 1_000 * u64::from(seq))
            .unwrap();
        assert_eq!(
            host.short_to_ieee(rogue_short),
            None,
            "S11-1: unknown IEEE must not bind via Device_annce under install-code policy (frame {seq})"
        );
        assert_eq!(host.ieee_to_short(rogue_ieee), None);
    }

    // Part B: Fill self.devices to MAX_DEVICES with non-TCLK non-neighbor bound entries.
    // Opening permit_join MUST allow a new device to join via MAC Association AND via
    // Update-Device(StandardUnsecuredJoin) by evicting LRU Tier-2 entries instead of PAN_AT_CAPACITY.
    let mut host = make_host();
    let router_short = 0x1001u16;
    let router_ieee = 0x0015_8D00_AA00_0001u64;
    // Give router a verified TCLK so it is protected from Tier-2 eviction.
    host.import_backup_device(router_short, router_ieee, Some([0x77u8; 16]));
    for i in 1..MAX_DEVICES {
        let s = 0x2000u16 + i as u16;
        let ieee = 0x0015_8D00_BB00_0000u64 + i as u64;
        host.import_backup_device(s, ieee, None);
    }
    assert_eq!(host.short_to_ieee(router_short), Some(router_ieee));
    assert_eq!(host.short_to_ieee(0x2001), Some(0x0015_8D00_BB00_0001));

    let t0 = 10_000_000u64;
    host.permit_join(60, t0);

    // B1: MAC Association Request from a brand-new FFD succeeds (status 0x00, not PAN_AT_CAPACITY).
    let assoc_ieee = 0x0015_8D00_CC00_0001u64;
    let assoc_psdu = build_mac_assoc_req_psdu(assoc_ieee, 0x8E, 1);
    let (ev, _) = host
        .handle_mac_psdu_rx_raw(&assoc_psdu, None, t0 + 1_000)
        .unwrap();
    match ev {
        HostEvent::AssociationResponded {
            device_ieee,
            assigned_short,
            status,
        } => {
            assert_eq!(device_ieee, assoc_ieee);
            assert_eq!(
                status, 0x00,
                "S11-1: open PJ MAC Association must evict LRU Tier-2 entry, not fail PAN_AT_CAPACITY"
            );
            assert_ne!(assigned_short, 0xFFFF);
            assert_eq!(host.ieee_to_short(assoc_ieee), Some(assigned_short));
        }
        other => panic!("expected AssociationResponded, got {other:?}"),
    }
    let _ = host.tick(t0 + 1_000);

    // B2: Update-Device(StandardUnsecuredJoin) from known router also evicts LRU Tier-2 entry.
    let child_short = 0x6001u16;
    let child_ieee = 0x0015_8D00_CC00_0002u64;
    let upd = UpdateDeviceCommand {
        device_ieee: child_ieee,
        device_short: child_short,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let aps = encrypt_aps_cmd(1, 1, router_ieee, &[0x77u8; 16], &upd.encode());
    let upd_psdu = build_secured_nwk_psdu(
        Addr::Short(router_short),
        Addr::Short(COORD_SHORT),
        router_short,
        COORD_SHORT,
        Some(router_ieee),
        router_ieee,
        1,
        1,
        2,
        NwkFrameType::Data,
        &aps,
    );
    let (ev2, _) = host
        .handle_mac_psdu_rx_raw(&upd_psdu, None, t0 + 2_000)
        .unwrap();
    assert_eq!(
        ev2,
        HostEvent::UpdateDevice {
            parent_short: router_short,
            cmd: upd,
        }
    );
    assert_eq!(host.ieee_to_short(child_ieee), Some(child_short));
    let tx = host.tick(t0 + 2_000);
    assert!(
        !tx.is_empty(),
        "S11-1: Update-Device(StandardUnsecuredJoin) must emit tunneled Transport-Key"
    );
}

#[test]
fn r15_s11_2_unknown_originator_update_device_rejected_e2e_via_mac_psdu_rx() {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.allow_rejoins_with_well_known_key = true;
    let mut host = ZigbeeHost::new(cfg);
    assert!(!host.is_permit_join_open(10_000));

    let victim_short = 0x3333u16;
    let victim_ieee = 0x0015_8D00_3333_0001u64;
    host.import_backup_device(victim_short, victim_ieee, None);
    host.restore_incoming_frame_counters(&[(victim_ieee, 50)]);

    // 1. Unknown fabricated originator sends 1-hop NWK-encrypted APS_CMD_UPDATE_DEVICE(DeviceLeft)
    //    (APS-encrypted with ZigBeeAlliance09) via handle_mac_psdu_rx.
    let fab1_short = 0x7001u16;
    let fab1_ieee = 0x0015_8D00_BAD1_0001u64;
    let left_cmd = UpdateDeviceCommand {
        device_ieee: victim_ieee,
        device_short: victim_short,
        status: UpdateDeviceStatus::DeviceLeft,
    };
    let left_aps = encrypt_aps_cmd(1, 1, fab1_ieee, &ZIGBEE_ALLIANCE_09_KEY, &left_cmd.encode());
    let left_psdu = build_secured_nwk_psdu(
        Addr::Short(fab1_short),
        Addr::Short(COORD_SHORT),
        fab1_short,
        COORD_SHORT,
        Some(fab1_ieee),
        fab1_ieee,
        1,
        1,
        1,
        NwkFrameType::Data,
        &left_aps,
    );
    assert_eq!(
        host.handle_mac_psdu_rx_raw(&left_psdu, None, 10_000),
        Err(HostError::ApsZcl(ApsZclError::Crypto(CcmError::AuthFailed))),
        "S11-2: unknown originator Update-Device(DeviceLeft) must be rejected with AuthFailed"
    );
    assert_eq!(
        host.short_to_ieee(victim_short),
        Some(victim_ieee),
        "S11-2: victim device must NOT be purged"
    );
    assert!(host.tick(10_000).is_empty());

    // 2. Unknown fabricated originator sends 1-hop NWK-encrypted APS_CMD_UPDATE_DEVICE(TrustCenterRejoin).
    let fab2_short = 0x7002u16;
    let fab2_ieee = 0x0015_8D00_BAD2_0002u64;
    let tcr_cmd = UpdateDeviceCommand {
        device_ieee: victim_ieee,
        device_short: victim_short,
        status: UpdateDeviceStatus::TrustCenterRejoin,
    };
    let tcr_aps = encrypt_aps_cmd(2, 1, fab2_ieee, &ZIGBEE_ALLIANCE_09_KEY, &tcr_cmd.encode());
    let tcr_psdu = build_secured_nwk_psdu(
        Addr::Short(fab2_short),
        Addr::Short(COORD_SHORT),
        fab2_short,
        COORD_SHORT,
        Some(fab2_ieee),
        fab2_ieee,
        1,
        2,
        2,
        NwkFrameType::Data,
        &tcr_aps,
    );
    assert_eq!(
        host.handle_mac_psdu_rx_raw(&tcr_psdu, None, 20_000),
        Err(HostError::ApsZcl(ApsZclError::Crypto(CcmError::AuthFailed))),
        "S11-2: unknown originator Update-Device(TrustCenterRejoin) must be rejected with AuthFailed"
    );
    assert!(
        host.tick(20_000).is_empty(),
        "S11-2: rejected TrustCenterRejoin must NOT transmit Tunnel-Data"
    );
}

#[test]
fn r15_s12_1_pending_tclk_retry_preserves_sole_parent_route_and_promotes_backup() {
    // Part A: Multi-hop SED behind router R with ONLY the single parent-seeded route [R].
    // Retry #2 of PendingTclkCmdRetry must KEEP source_routes[sed] == Some(&[R])
    // (transmitting via R, not direct 1-hop) and trigger a failover MTORR.
    let mut host = make_host();
    let router_r = 0x2001u16;
    let router_r_ieee = 0x0015_8D00_2001_0001u64;
    let sed_short = 0x4100u16;
    let sed_ieee = 0x0015_8D00_4100_0001u64;
    let tclk = [0x42u8; 16];
    host.import_backup_device(router_r, router_r_ieee, None);
    host.import_backup_device(sed_short, sed_ieee, None);
    host.register_pending_tclk(sed_ieee, tclk);

    // Seed sole parent route [R] via a 1-relay Route Record from sed_short relayed by router_r.
    let t0 = 5_000_000u64;
    let rr_payload = [
        NWK_CMD_ROUTE_RECORD,
        1,
        (router_r & 0xFF) as u8,
        (router_r >> 8) as u8,
    ];
    let rr_psdu = build_secured_nwk_psdu(
        Addr::Short(router_r),
        Addr::Short(COORD_SHORT),
        sed_short,
        COORD_SHORT,
        Some(sed_ieee),
        router_r_ieee,
        1,
        1,
        1,
        NwkFrameType::Command,
        &rr_payload,
    );
    let _ = host
        .handle_spinel_rx(&wrap_psdu_spinel(&rr_psdu), t0)
        .unwrap();
    assert_eq!(
        host.source_routes().get_relays(sed_short),
        Some(&[router_r][..])
    );

    // Receive Verify-Key from sed_short relayed by router_r -> arms PendingTclkCmdRetry.
    let verify = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: sed_ieee,
        initiator_hash: derive_key_verify_hash(&tclk),
    };
    let mut aps_verify = ApsHeader::command(1, false, false).encode();
    aps_verify.extend_from_slice(&verify.encode());
    let verify_psdu = build_secured_nwk_psdu(
        Addr::Short(router_r),
        Addr::Short(COORD_SHORT),
        sed_short,
        COORD_SHORT,
        Some(sed_ieee),
        router_r_ieee,
        2,
        2,
        2,
        NwkFrameType::Data,
        &aps_verify,
    );
    assert_eq!(
        host.handle_spinel_rx(&wrap_psdu_spinel(&verify_psdu), t0 + 1_000)
            .unwrap(),
        HostEvent::TclkVerified {
            device_ieee: sed_ieee
        }
    );
    let init_tx = host.tick(t0 + 1_000);
    assert_eq!(init_tx.len(), 1);

    // Retry #1 at +800 ms.
    let r1 = host.tick(t0 + 801_000);
    assert_eq!(r1.len(), 1);

    // Retry #2 at +1600 ms: MUST preserve sole route [R], transmit Confirm-Key via R,
    // AND emit a failover MTORR (NWK_CMD_ROUTE_REQUEST broadcast).
    let r2 = host.tick(t0 + 1_601_000);
    assert_eq!(
        host.source_routes().get_relays(sed_short),
        Some(&[router_r][..]),
        "S12-1: sole parent-seeded route [R] must NOT be wiped on TCLK retry #2"
    );
    let mut saw_confirm_via_r = false;
    let mut saw_mtorr = false;
    for sp_bytes in &r2 {
        let sp = decode_spinel_frame(sp_bytes).unwrap();
        if sp.prop != Some(SpinelProp::StreamRaw) {
            continue;
        }
        let mac = parse_frame(sp.payload).unwrap();
        let dec = decrypt_nwk_frame(mac.payload, &NWK_KEY, Some(COORD_IEEE)).unwrap();
        if dec.header.frame_ctrl.frame_type == NwkFrameType::Command
            && dec.payload.first() == Some(&NWK_CMD_ROUTE_REQUEST)
        {
            saw_mtorr = true;
        } else if dec.header.dst_addr == sed_short {
            assert_eq!(
                mac.prefix.dst_addr,
                Addr::Short(router_r),
                "S12-1: Confirm-Key retry #2 must route via parent R, not direct 1-hop"
            );
            saw_confirm_via_r = true;
        }
    }
    assert!(saw_confirm_via_r, "expected Confirm-Key retry #2 via R");
    assert!(
        saw_mtorr,
        "expected failover MTORR when no backup route exists"
    );

    // Part B: When a backup route [R2] exists, retry #2 promotes [R2] and routes via R2.
    let router_r2 = 0x2002u16;
    let router_r2_ieee = 0x0015_8D00_2002_0002u64;
    let sed2_short = 0x4102u16;
    let sed2_ieee = 0x0015_8D00_4102_0002u64;
    let tclk2 = [0x43u8; 16];
    host.import_backup_device(router_r2, router_r2_ieee, None);
    host.import_backup_device(sed2_short, sed2_ieee, None);
    host.register_pending_tclk(sed2_ieee, tclk2);

    // Seed backup route [R2] first, then primary route [R] (newest becomes primary).
    let t1 = 20_000_000u64;
    let rr_r2 = [
        NWK_CMD_ROUTE_RECORD,
        1,
        (router_r2 & 0xFF) as u8,
        (router_r2 >> 8) as u8,
    ];
    let rr_r2_psdu = build_secured_nwk_psdu(
        Addr::Short(router_r2),
        Addr::Short(COORD_SHORT),
        sed2_short,
        COORD_SHORT,
        Some(sed2_ieee),
        router_r2_ieee,
        1,
        1,
        1,
        NwkFrameType::Command,
        &rr_r2,
    );
    let _ = host
        .handle_spinel_rx(&wrap_psdu_spinel(&rr_r2_psdu), t1)
        .unwrap();
    let rr_r1_psdu = build_secured_nwk_psdu(
        Addr::Short(router_r),
        Addr::Short(COORD_SHORT),
        sed2_short,
        COORD_SHORT,
        Some(sed2_ieee),
        router_r_ieee,
        3,
        3,
        3,
        NwkFrameType::Command,
        &rr_payload,
    );
    let _ = host
        .handle_spinel_rx(&wrap_psdu_spinel(&rr_r1_psdu), t1 + 1_000)
        .unwrap();
    assert_eq!(
        host.source_routes().get_relays(sed2_short),
        Some(&[router_r][..])
    );

    let verify2 = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: sed2_ieee,
        initiator_hash: derive_key_verify_hash(&tclk2),
    };
    let mut aps_verify2 = ApsHeader::command(2, false, false).encode();
    aps_verify2.extend_from_slice(&verify2.encode());
    let verify2_psdu = build_secured_nwk_psdu(
        Addr::Short(router_r),
        Addr::Short(COORD_SHORT),
        sed2_short,
        COORD_SHORT,
        Some(sed2_ieee),
        router_r_ieee,
        4,
        4,
        4,
        NwkFrameType::Data,
        &aps_verify2,
    );
    let _ = host
        .handle_spinel_rx(&wrap_psdu_spinel(&verify2_psdu), t1 + 2_000)
        .unwrap();
    let _ = host.tick(t1 + 2_000);
    let _ = host.tick(t1 + 802_000);
    let r2_b = host.tick(t1 + 1_602_000);
    assert_eq!(
        host.source_routes().get_relays(sed2_short),
        Some(&[router_r2][..]),
        "S12-1: backup route [R2] must be promoted on retry #2"
    );
    let mut saw_confirm_via_r2 = false;
    for sp_bytes in &r2_b {
        let sp = decode_spinel_frame(sp_bytes).unwrap();
        if sp.prop != Some(SpinelProp::StreamRaw) {
            continue;
        }
        let mac = parse_frame(sp.payload).unwrap();
        if mac.prefix.dst_addr == Addr::Short(router_r2) {
            saw_confirm_via_r2 = true;
        }
    }
    assert!(
        saw_confirm_via_r2,
        "expected Confirm-Key retry #2 via promoted backup R2"
    );
}
