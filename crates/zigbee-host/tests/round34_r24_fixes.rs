//! Targeted regression tests for Round 24 consolidated audit fixes in `zigbee-host`
//! (`CC1-1`, `CC1-2`, `CC2-1`, `CC2-2`, `CC4-1`, `CC4-2`, `CC7-1`, `CC7-2`).

#![forbid(unsafe_code)]

use ieee802154_core::aes_ccm::{ccm_star_encrypt, SecurityLevel};
use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    derive_key_verify_hash, ApsDeliveryMode, DeviceAnnce, RequestKeyCommand, UpdateDeviceCommand,
    UpdateDeviceStatus, VerifyKeyCommand, REQUEST_KEY_TYPE_TC_LINK_KEY,
};
use zigbee_host::green_power::{GpAppId, GpError, GpReplayTable};
use zigbee_host::nwk::{
    build_rejoin_request_cmd, NwkDiscoverRoute, RejoinRequestCmd, NWK_BROADCAST_RX_ON_IDLE,
};
use zigbee_host::{
    encrypt_nwk_frame, ApsHeader, HostEvent, NwkAuxSecHeader, NwkFrameControl, NwkHeader,
    ZigbeeHost, ZigbeeHostConfig, MAC_ASSOC_STATUS_PAN_AT_CAPACITY, MAC_ASSOC_STATUS_SUCCESS,
    MAX_PENDING_JOIN_INDIRECT_DEVICES,
};

const PAN_ID: u16 = 0x1A62;
const CHANNEL: u8 = 15;
const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_1122_3344;
const NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];
const MAC_CMD_ASSOC_REQ: u8 = 0x01;

fn make_host() -> ZigbeeHost {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.max_end_device_children = 32;
    let mut host = ZigbeeHost::new(cfg);
    host.set_tclk_rng_seed([0x24; 32]);
    host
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
    cmd_payload: &[u8],
    key: &[u8; 16],
) -> Vec<u8> {
    let hdr = ApsHeader::command(aps_counter, true, true).encode();
    let aux_sec_ctrl: u8 = 0x20;
    let mut aux = Vec::with_capacity(13);
    aux.push(aux_sec_ctrl);
    aux.extend_from_slice(&aps_fc.to_le_bytes());
    aux.extend_from_slice(&src_ieee.to_le_bytes());
    let mut aad = Vec::with_capacity(hdr.len() + aux.len());
    aad.extend_from_slice(&hdr);
    aad.extend_from_slice(&aux);
    aad[hdr.len()] = aux_sec_ctrl | 0x05;
    let mut nonce = [0u8; 13];
    nonce[0..8].copy_from_slice(&src_ieee.to_le_bytes());
    nonce[8..12].copy_from_slice(&aps_fc.to_le_bytes());
    nonce[12] = aux_sec_ctrl | 0x05;
    let mut cipher = cmd_payload.to_vec();
    let mut mic = [0u8; 4];
    let mic_len = ccm_star_encrypt(
        key,
        &nonce,
        &aad,
        &mut cipher,
        SecurityLevel::EncMic32,
        &mut mic,
    )
    .unwrap();
    let mut frame = hdr;
    frame.extend_from_slice(&aux);
    frame.extend_from_slice(&cipher);
    frame.extend_from_slice(&mic[..mic_len]);
    frame
}

fn build_mac_assoc_req_spinel(src_ieee: u64, capability: u8, seq: u8) -> Vec<u8> {
    let payload = [MAC_CMD_ASSOC_REQ, capability];
    let fb = FrameBuilder {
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
        dst_addr: Addr::Short(COORD_SHORT),
        src_pan_id: Some(0xFFFF),
        src_addr: Addr::Extended(src_ieee),
        aux_security: None,
        header_ies: &[],
        payload: &payload,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&fb, &mut psdu).unwrap();
    wrap_psdu_spinel(&psdu[..len])
}

fn build_unsecured_rejoin_req_spinel(
    src_short: u16,
    src_ieee: u64,
    capability: u8,
    seq: u8,
) -> Vec<u8> {
    let cmd = build_rejoin_request_cmd(&RejoinRequestCmd { capability });
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl {
            frame_type: zigbee_host::NwkFrameType::Command,
            protocol_version: 2,
            discover_route: NwkDiscoverRoute::Suppress,
            multicast: false,
            security: false,
            source_route: false,
            dst_ieee: false,
            src_ieee: true,
            end_device_initiator: false,
        },
        dst_addr: COORD_SHORT,
        src_addr: src_short,
        radius: 1,
        seq_num: seq,
        dst_ieee: None,
        src_ieee: Some(src_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let mut nwk = nwk_hdr.encode();
    nwk.extend_from_slice(&cmd);
    let fb = FrameBuilder {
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
        dst_addr: Addr::Short(COORD_SHORT),
        src_pan_id: None,
        src_addr: Addr::Short(src_short),
        aux_security: None,
        header_ies: &[],
        payload: &nwk,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&fb, &mut psdu).unwrap();
    wrap_psdu_spinel(&psdu[..len])
}

fn build_nwk_data_spinel(
    mac_src: u16,
    nwk_src: u16,
    nwk_dst: u16,
    nwk_sec_ieee: u64,
    nwk_fc: u32,
    aps_bytes: &[u8],
    seq: u8,
) -> Vec<u8> {
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: nwk_dst,
        src_addr: nwk_src,
        radius: 5,
        seq_num: seq,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, nwk_sec_ieee, 0);
    let enc = encrypt_nwk_frame(&nwk_hdr, &aux, aps_bytes, &NWK_KEY).unwrap();
    let fb = FrameBuilder {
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
        dst_addr: Addr::Short(COORD_SHORT),
        src_pan_id: None,
        src_addr: Addr::Short(mac_src),
        aux_security: None,
        header_ies: &[],
        payload: &enc,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&fb, &mut psdu).unwrap();
    wrap_psdu_spinel(&psdu[..len])
}

fn build_update_device_spinel(
    router_short: u16,
    router_ieee: u64,
    router_tclk: &[u8; 16],
    upd: &UpdateDeviceCommand,
    nwk_fc: u32,
    aps_fc: u32,
    seq: u8,
) -> Vec<u8> {
    let aps_cmd = encrypt_aps_cmd(seq, aps_fc, router_ieee, &upd.encode(), router_tclk);
    build_nwk_data_spinel(
        router_short,
        router_short,
        COORD_SHORT,
        router_ieee,
        nwk_fc,
        &aps_cmd,
        seq,
    )
}

fn build_device_annce_spinel(
    mac_src: u16,
    dev_short: u16,
    dev_ieee: u64,
    nwk_sec_ieee: u64,
    capability: u8,
    nwk_fc: u32,
    seq: u8,
) -> Vec<u8> {
    let annce = DeviceAnnce {
        tsn: seq,
        nwk_addr: dev_short,
        ieee_addr: dev_ieee,
        capability,
    };
    let mut aps = ApsHeader::zdo(ApsDeliveryMode::Broadcast, 0x0013, seq, false).encode();
    aps.extend_from_slice(&annce.encode());
    build_nwk_data_spinel(
        mac_src,
        dev_short,
        NWK_BROADCAST_RX_ON_IDLE,
        nwk_sec_ieee,
        nwk_fc,
        &aps,
        seq,
    )
}

fn count_src_match_ext_remove(frames: &[Vec<u8>], target_ieee: u64) -> usize {
    let want = target_ieee.to_be_bytes();
    frames
        .iter()
        .filter(|raw| {
            decode_spinel_frame(raw).is_ok_and(|f| {
                f.cmd == SpinelCmd::PropValueRemove
                    && f.prop == Some(SpinelProp::MacSrcMatchExtEntries)
                    && f.payload == want
            })
        })
        .count()
}

// =========================================================================
// CC1-1: Unsecured NWK Rejoin passes `will_arm_pending_join = true` to
// `precheck_pending_join_indirect_slot` so it respects
// `MAX_PENDING_JOIN_INDIRECT_DEVICES` and never leaks `MacSrcMatch`.
// =========================================================================

#[test]
fn cc1_1_unsecured_nwk_rejoin_respects_pending_join_indirect_cap() {
    let mut host = make_host();
    let now_us = 10_000_000u64;
    host.permit_join(120, now_us);

    // Fill MAX_PENDING_JOIN_INDIRECT_DEVICES with pending-join sleepy associations.
    for i in 0..MAX_PENDING_JOIN_INDIRECT_DEVICES {
        let ieee = 0x0012_4B00_CC11_0001u64 + i as u64;
        let frame = build_mac_assoc_req_spinel(ieee, 0x80, (i + 1) as u8);
        let ev = host
            .handle_spinel_rx(&frame, now_us + (i as u64) * 100_000)
            .unwrap();
        assert!(matches!(
            ev,
            HostEvent::AssociationResponded {
                status: MAC_ASSOC_STATUS_SUCCESS,
                ..
            }
        ));
        assert!(host.indirect_tx_len(ieee) > 0);
    }

    // Now send an unsecured NWK Rejoin Request from a new unknown sleepy device.
    // Because `will_arm_pending_join = true`, it MUST be rejected with PAN_AT_CAPACITY
    // rather than admitting a device whose indirect response cannot be queued.
    let extra_ieee = 0x0012_4B00_CC11_00FFu64;
    let rejoin = build_unsecured_rejoin_req_spinel(0x2222, extra_ieee, 0x80, 50);
    let ev = host
        .handle_spinel_rx(&rejoin, now_us + 2_000_000)
        .unwrap();
    assert!(
        matches!(
            ev,
            HostEvent::RejoinResponded {
                device_ieee,
                status: MAC_ASSOC_STATUS_PAN_AT_CAPACITY,
                secured: false,
                ..
            } if device_ieee == extra_ieee
        ),
        "expected PAN_AT_CAPACITY when pending-join indirect cap is full, got {ev:?}"
    );
    assert!(
        host.ieee_to_short(extra_ieee).is_none(),
        "rejected unsecured rejoin must not bind short_to_ieee"
    );
}

// =========================================================================
// CC1-2: `preserve_verified_existing` MAC Assoc prechecks against
// `MAX_DENIED_ASSOC_INDIRECT_DEVICES`, evicting oldest non-verified denied
// entry or rejecting with PAN_AT_CAPACITY if all slots are verified-TCLK.
// =========================================================================

#[test]
fn cc1_2_preserve_verified_existing_assoc_prechecks_denied_indirect_cap() {
    let mut host = make_host();
    let tclk = [0xAA; 16];
    let verified_ieee = 0x0012_4B00_CC12_0001u64;
    host.import_backup_device(0x2001, verified_ieee, Some(tclk));

    // Fill MAX_DENIED_ASSOC_INDIRECT_DEVICES (4) with denied indirect entries from
    // non-verified devices while Permit-Join is closed.
    let mut t = 10_000_000u64;
    let oldest_denied_ieee = 0x0012_4B00_CC12_1000u64;
    for i in 0..4u64 {
        let denied_ieee = oldest_denied_ieee + i;
        let frame = build_mac_assoc_req_spinel(denied_ieee, 0x80, (i + 1) as u8);
        let _ = host.handle_spinel_rx(&frame, t).unwrap();
        assert_eq!(host.indirect_tx_len(denied_ieee), 1);
        t += 100_000;
    }
    let _ = host.tick(t);

    // Open Permit-Join and send MAC Assoc Req from the verified-TCLK device.
    // It should evict `oldest_denied_ieee` (emitting MacSrcMatchExtRemove) and
    // succeed with its own Assoc Response queued.
    host.permit_join(120, t);
    let assoc = build_mac_assoc_req_spinel(verified_ieee, 0x80, 20);
    let ev = host.handle_spinel_rx(&assoc, t + 10_000).unwrap();
    assert!(matches!(
        ev,
        HostEvent::AssociationResponded {
            device_ieee,
            status: MAC_ASSOC_STATUS_SUCCESS,
            ..
        } if device_ieee == verified_ieee
    ));
    let tx = host.tick(t + 10_000);
    assert_eq!(
        host.indirect_tx_len(oldest_denied_ieee),
        0,
        "oldest non-verified denied entry should be evicted"
    );
    assert_eq!(
        count_src_match_ext_remove(&tx, oldest_denied_ieee),
        1,
        "evicted denied entry must emit MacSrcMatchExtRemove"
    );
    assert_eq!(
        host.indirect_tx_len(verified_ieee),
        1,
        "verified-TCLK preserve_verified_existing Assoc Response must be enqueued"
    );

    // Now fill all 4 denied slots with verified-TCLK `preserve_verified_existing` entries.
    let mut host2 = make_host();
    let mut t2 = 20_000_000u64;
    host2.permit_join(120, t2);
    for i in 0..4u16 {
        let ieee = 0x0012_4B00_CC12_2000u64 + u64::from(i);
        host2.import_backup_device(0x3000 + i, ieee, Some([0xBB; 16]));
        let assoc = build_mac_assoc_req_spinel(ieee, 0x80, (i + 1) as u8);
        let ev = host2.handle_spinel_rx(&assoc, t2).unwrap();
        assert!(matches!(
            ev,
            HostEvent::AssociationResponded {
                status: MAC_ASSOC_STATUS_SUCCESS,
                ..
            }
        ));
        assert_eq!(host2.indirect_tx_len(ieee), 1);
        t2 += 100_000;
    }
    // A 5th verified-TCLK `preserve_verified_existing` device cannot evict any verified
    // entry and must be rejected with PAN_AT_CAPACITY.
    let fifth_ieee = 0x0012_4B00_CC12_2009u64;
    host2.import_backup_device(0x3009, fifth_ieee, Some([0xCC; 16]));
    let fifth_assoc = build_mac_assoc_req_spinel(fifth_ieee, 0x80, 30);
    let ev = host2.handle_spinel_rx(&fifth_assoc, t2).unwrap();
    assert!(
        matches!(
            ev,
            HostEvent::AssociationResponded {
                device_ieee,
                status: MAC_ASSOC_STATUS_PAN_AT_CAPACITY,
                ..
            } if device_ieee == fifth_ieee
        ),
        "5th verified-TCLK assoc when all denied slots are verified must return PAN_AT_CAPACITY, got {ev:?}"
    );
}

// =========================================================================
// CC2-1: `pending_tc_rejoin_fc_reset` checks `was_relayed` BEFORE mutating
// and preserves `tc_rejoin_new_short` (setting `allow_fc_reset = false`)
// when consuming the NWK FC reset.
// =========================================================================

#[test]
fn cc2_1_pending_tc_rejoin_preserves_new_short_across_aps_cmds() {
    let mut host = make_host();
    let router_short = 0x1001u16;
    let router_ieee = 0x0012_4B00_CC21_0001u64;
    let router_tclk = [0x11; 16];
    let dev_old_short = 0x2001u16;
    let dev_new_short = 0x2002u16;
    let dev_ieee = 0x0012_4B00_CC21_0002u64;
    let dev_tclk = [0x22; 16];

    host.import_backup_device(router_short, router_ieee, Some(router_tclk));
    host.import_backup_device(dev_old_short, dev_ieee, Some(dev_tclk));

    let t0 = 10_000_000u64;
    // Establish initial NWK FC = 100 for dev_ieee via a direct Device_annce.
    let init_annce = build_device_annce_spinel(
        dev_old_short,
        dev_old_short,
        dev_ieee,
        dev_ieee,
        0x8E,
        100,
        1,
    );
    let _ = host.handle_spinel_rx(&init_annce, t0).unwrap();

    // Router sends Update-Device(TrustCenterRejoin) for dev_ieee with new short 0x2002.
    let upd = UpdateDeviceCommand {
        device_ieee: dev_ieee,
        device_short: dev_new_short,
        status: UpdateDeviceStatus::TrustCenterRejoin,
    };
    let upd_frame =
        build_update_device_spinel(router_short, router_ieee, &router_tclk, &upd, 10, 1, 2);
    let _ = host.handle_spinel_rx(&upd_frame, t0 + 100_000).unwrap();

    // 1) A direct (non-relayed) APS-secured Request-Key from dev_old_short with
    //    normal NWK FC = 101 must NOT destroy `pending_tc_rejoin_fc_reset`!
    let rk_payload = RequestKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        partner_ieee: None,
    }
    .encode();
    let direct_rk_aps = encrypt_aps_cmd(3, 1, dev_ieee, &rk_payload, &dev_tclk);
    let direct_rk_frame = build_nwk_data_spinel(
        dev_old_short,
        dev_old_short,
        COORD_SHORT,
        dev_ieee,
        101,
        &direct_rk_aps,
        3,
    );
    let _ = host
        .handle_spinel_rx(&direct_rk_frame, t0 + 200_000)
        .unwrap();

    // 2) Now a relayed APS-secured Request-Key from dev_new_short (relayed by router,
    //    so NWK aux is authenticated by router_ieee) consumes `allow_fc_reset` while
    //    preserving `tc_rejoin_new_short = Some((0x2002, router_short))`.
    let relayed_rk_aps = encrypt_aps_cmd(4, 2, dev_ieee, &rk_payload, &dev_tclk);
    let relayed_rk_frame = build_nwk_data_spinel(
        router_short,
        dev_new_short,
        COORD_SHORT,
        router_ieee,
        11,
        &relayed_rk_aps,
        4,
    );
    let _ = host
        .handle_spinel_rx(&relayed_rk_frame, t0 + 300_000)
        .unwrap();

    // 3) Now dev_ieee sends Device_annce with new short 0x2002 (relayed by router).
    //    Because `tc_rejoin_new_short` survived both APS commands, Device_annce
    //    MUST rebind dev_ieee -> 0x2002 even with Permit-Join closed!
    let annce_new = build_device_annce_spinel(
        router_short,
        dev_new_short,
        dev_ieee,
        router_ieee,
        0x8E,
        12,
        5,
    );
    let ev = host.handle_spinel_rx(&annce_new, t0 + 400_000).unwrap();
    assert!(
        matches!(ev, HostEvent::DeviceAnnounced(a) if a.nwk_addr == dev_new_short && a.ieee_addr == dev_ieee),
        "Device_annce for tc_rejoin_new_short must succeed after APS command, got {ev:?}"
    );
    assert_eq!(host.ieee_to_short(dev_ieee), Some(dev_new_short));
    assert_eq!(host.short_to_ieee(dev_new_short), Some(dev_ieee));
}

// =========================================================================
// CC2-2: `handle_aps_request_key_cmd` & `handle_tclk_verify_key_inner`
// must not overwrite an already-learned `Route Record` with the 1-hop join
// parent fallback route.
// =========================================================================

#[test]
fn cc2_2_tclk_request_and_verify_key_preserve_learned_route_record() {
    let mut host = make_host();
    let router1 = 0x1001u16;
    let router1_ieee = 0x0012_4B00_CC22_0001u64;
    let router1_tclk = [0x31; 16];
    let router2 = 0x1002u16;
    let dev_short = 0x2022u16;
    let dev_ieee = 0x0012_4B00_CC22_0002u64;

    host.import_backup_device(router1, router1_ieee, Some(router1_tclk));
    let t0 = 10_000_000u64;
    host.permit_join(120, t0);

    // Join dev via router1 (arms pending_join_timeouts with parent_short = router1).
    let upd = UpdateDeviceCommand {
        device_ieee: dev_ieee,
        device_short: dev_short,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let upd_frame =
        build_update_device_spinel(router1, router1_ieee, &router1_tclk, &upd, 1, 1, 1);
    let _ = host.handle_spinel_rx(&upd_frame, t0 + 10_000).unwrap();

    // Seed a 2-hop learned Route Record [router2, router1].
    host.seed_source_route(dev_short, &[router2, router1], t0 + 20_000);
    assert_eq!(
        host.source_routes().get_relays(dev_short),
        Some(&[router2, router1][..])
    );

    // Send relayed APS Request-Key (encrypted with initial join key).
    let init_key = host.initial_join_link_key(dev_ieee);
    let rk_payload = RequestKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        partner_ieee: None,
    }
    .encode();
    let rk_aps = encrypt_aps_cmd(2, 1, dev_ieee, &rk_payload, &init_key);
    let rk_frame = build_nwk_data_spinel(
        router2,
        dev_short,
        COORD_SHORT,
        dev_ieee,
        1,
        &rk_aps,
        2,
    );
    let ev = host.handle_spinel_rx(&rk_frame, t0 + 50_000).unwrap();
    assert!(matches!(ev, HostEvent::TclkRequested { .. }));
    assert_eq!(
        host.source_routes().get_relays(dev_short),
        Some(&[router2, router1][..]),
        "Request-Key must not clobber learned 2-hop Route Record"
    );

    // Register a deterministic pending TCLK and send relayed Verify-Key.
    let pending_key = [0x77; 16];
    host.register_pending_tclk(dev_ieee, pending_key);
    let hash = derive_key_verify_hash(&pending_key);
    let vk_payload = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: dev_ieee,
        initiator_hash: hash,
    }
    .encode();
    let vk_aps = encrypt_aps_cmd(3, 2, dev_ieee, &vk_payload, &pending_key);
    let vk_frame = build_nwk_data_spinel(
        router2,
        dev_short,
        COORD_SHORT,
        dev_ieee,
        2,
        &vk_aps,
        3,
    );
    let ev = host.handle_spinel_rx(&vk_frame, t0 + 80_000).unwrap();
    assert!(matches!(ev, HostEvent::TclkVerified { .. }));
    assert_eq!(
        host.source_routes().get_relays(dev_short),
        Some(&[router2, router1][..]),
        "Verify-Key must not clobber learned 2-hop Route Record"
    );
}

// =========================================================================
// CC4-1: Verified-TCLK direct sleepy child roaming via router-mediated
// TC Rejoin with the SAME short address still triggers
// `handle_direct_child_roamed` and fallback route seeding on `Device_annce`.
// =========================================================================

#[test]
fn cc4_1_verified_tclk_direct_child_roaming_with_same_short_addr() {
    let mut host = make_host();
    let router_short = 0x1001u16;
    let router_ieee = 0x0012_4B00_CC41_0001u64;
    let router_tclk = [0x41; 16];
    let child_ieee = 0x0012_4B00_CC41_0002u64;
    let child_tclk = [0x42; 16];

    host.import_backup_device(router_short, router_ieee, Some(router_tclk));

    // Join child directly as a sleepy end device while PJ is open.
    let t0 = 10_000_000u64;
    host.permit_join(120, t0);
    let assoc = build_mac_assoc_req_spinel(child_ieee, 0x80, 1);
    let child_short = match host.handle_spinel_rx(&assoc, t0 + 10_000).unwrap() {
        HostEvent::AssociationResponded {
            assigned_short,
            status: MAC_ASSOC_STATUS_SUCCESS,
            ..
        } => assigned_short,
        other => panic!("unexpected assoc event: {other:?}"),
    };
    assert!(host.is_sleepy_direct_neighbor(child_short));

    // Give child a verified TCLK and close Permit-Join.
    host.import_backup_device(child_short, child_ieee, Some(child_tclk));
    host.permit_join(0, t0 + 20_000);

    // Router sends Update-Device(TrustCenterRejoin) for child with the SAME short address.
    let upd = UpdateDeviceCommand {
        device_ieee: child_ieee,
        device_short: child_short,
        status: UpdateDeviceStatus::TrustCenterRejoin,
    };
    let upd_frame =
        build_update_device_spinel(router_short, router_ieee, &router_tclk, &upd, 1, 1, 2);
    let _ = host.handle_spinel_rx(&upd_frame, t0 + 30_000).unwrap();

    // Child sends relayed Device_annce with the SAME short address via router.
    let annce = build_device_annce_spinel(
        router_short,
        child_short,
        child_ieee,
        child_ieee,
        0x80,
        1,
        3,
    );
    let ev = host.handle_spinel_rx(&annce, t0 + 40_000).unwrap();
    assert!(matches!(ev, HostEvent::DeviceAnnounced(_)));
    assert!(
        !host.is_sleepy_direct_neighbor(child_short),
        "roamed direct sleepy child must be evicted from sleepy_neighbors even with same short addr"
    );
    assert_eq!(
        host.source_routes().get_relays(child_short),
        Some(&[router_short][..]),
        "roamed direct child must get fallback source route via new parent router"
    );
}

// =========================================================================
// CC4-2: `UpdateDeviceStatus::DeviceLeft` for verified-TCLK with `!owns_short`
// still clears IEEE-keyed pending join timeout & tunnel retry without
// disturbing the new owner of `upd.device_short`.
// =========================================================================

#[test]
fn cc4_2_update_device_left_verified_tclk_non_owner_clears_ieee_pending_state() {
    let mut host = make_host();
    let router_short = 0x1001u16;
    let router_ieee = 0x0012_4B00_CC42_0001u64;
    let router_tclk = [0x51; 16];
    let dev_a_ieee = 0x0012_4B00_CC42_0002u64;
    let dev_a_tclk = [0x52; 16];
    let dev_b_ieee = 0x0012_4B00_CC42_0003u64;
    let dev_b_tclk = [0x53; 16];
    let shared_short = 0x2042u16;

    host.import_backup_device(router_short, router_ieee, Some(router_tclk));
    host.import_backup_device(shared_short, dev_a_ieee, Some(dev_a_tclk));

    let t0 = 10_000_000u64;
    host.permit_join(120, t0);
    // Arm pending_join_timeouts for dev_a via MAC Assoc Req (`preserve_verified_existing`).
    let assoc_a = build_mac_assoc_req_spinel(dev_a_ieee, 0x80, 1);
    let _ = host.handle_spinel_rx(&assoc_a, t0 + 10_000).unwrap();

    // Now reassign `shared_short` to verified-TCLK device B (`!owns_short` for dev_a).
    host.import_backup_device(shared_short, dev_b_ieee, Some(dev_b_tclk));
    assert_eq!(host.short_to_ieee(shared_short), Some(dev_b_ieee));

    // Router reports DeviceLeft for (shared_short, dev_a_ieee).
    let upd_left = UpdateDeviceCommand {
        device_ieee: dev_a_ieee,
        device_short: shared_short,
        status: UpdateDeviceStatus::DeviceLeft,
    };
    let left_frame = build_update_device_spinel(
        router_short,
        router_ieee,
        &router_tclk,
        &upd_left,
        1,
        1,
        2,
    );
    let ev = host.handle_spinel_rx(&left_frame, t0 + 20_000).unwrap();
    assert!(matches!(
        ev,
        HostEvent::DeviceLeft {
            short_addr,
            ieee,
            rejoin: false
        } if short_addr == shared_short && ieee == dev_a_ieee
    ));

    // Device B's binding at `shared_short` must remain completely intact.
    assert_eq!(host.short_to_ieee(shared_short), Some(dev_b_ieee));
    // And advancing past PENDING_JOIN_TIMEOUT_US (60s) must NOT trigger a stale
    // pending-join timeout purge for dev_a.
    let _ = host.tick(t0 + 120_000_000);
    assert_eq!(host.short_to_ieee(shared_short), Some(dev_b_ieee));
}

// =========================================================================
// CC7-1 & CC7-2: `GpReplayTable` rejects shared-key overwrites of pinned
// individual-key entries, exposes `has_individual_ep`, and prevents
// shared-key entries from DoS-ing individual-key wildcard IEEE GPDs.
// =========================================================================

#[test]
fn cc7_1_gp_replay_rejects_shared_key_overwrite_of_individual_entry() {
    let mut tbl = GpReplayTable::new();

    // SrcId individual entry pinned at FC 10.
    tbl.check_and_update_ep_with_key_type(GpAppId::SrcId, 0x1122_3344, 0, 10, true)
        .unwrap();
    assert!(tbl.has_individual_ep(GpAppId::SrcId, 0x1122_3344, 0));
    assert_eq!(
        tbl.check_and_update_ep_with_key_type(GpAppId::SrcId, 0x1122_3344, 0, 100, false),
        Err(GpError::ReplayDetected)
    );
    assert_eq!(tbl.get_last_fc_ep(GpAppId::SrcId, 0x1122_3344, 0), Some(10));

    // IEEE specific endpoint individual entry pinned at FC 20.
    let ieee = 0x0012_4B00_CC71_0001u64;
    tbl.check_and_update_ep_with_key_type(GpAppId::Ieee, ieee, 1, 20, true)
        .unwrap();
    assert!(tbl.has_individual_ep(GpAppId::Ieee, ieee, 1));
    assert!(tbl.has_individual_ep(GpAppId::Ieee, ieee, 0xFF));
    assert!(!tbl.has_individual_ep(GpAppId::Ieee, ieee, 2));
    // Shared-key on same ep or wildcard ep must be rejected.
    assert_eq!(
        tbl.check_and_update_ep_with_key_type(GpAppId::Ieee, ieee, 1, 50, false),
        Err(GpError::ReplayDetected)
    );
    assert_eq!(
        tbl.check_and_update_ep_with_key_type(GpAppId::Ieee, ieee, 0xFF, 50, false),
        Err(GpError::ReplayDetected)
    );
    assert_eq!(tbl.get_last_fc_ep(GpAppId::Ieee, ieee, 1), Some(20));

    // IEEE wildcard endpoint individual entry pinned at FC 30.
    let ieee_w = 0x0012_4B00_CC71_0002u64;
    tbl.check_and_update_ep_with_key_type(GpAppId::Ieee, ieee_w, 0xFF, 30, true)
        .unwrap();
    assert!(tbl.has_individual_ep(GpAppId::Ieee, ieee_w, 1));
    assert!(tbl.has_individual_ep(GpAppId::Ieee, ieee_w, 0xFF));
    assert_eq!(
        tbl.check_and_update_ep_with_key_type(GpAppId::Ieee, ieee_w, 1, 90, false),
        Err(GpError::ReplayDetected)
    );
    assert_eq!(
        tbl.check_and_update_ep_with_key_type(GpAppId::Ieee, ieee_w, 0xFF, 90, false),
        Err(GpError::ReplayDetected)
    );
}

#[test]
fn cc7_2_gp_replay_shared_key_does_not_dos_individual_wildcard_ieee() {
    let mut tbl = GpReplayTable::new();
    let ieee = 0x0012_4B00_CC72_0001u64;

    // Attacker / shared-key frames seed high FCs on both specific ep 1 and wildcard ep 0xFF.
    tbl.check_and_update_ep_with_key_type(GpAppId::Ieee, ieee, 1, 500_000, false)
        .unwrap();
    tbl.check_and_update_ep_with_key_type(GpAppId::Ieee, ieee, 0xFF, 600_000, false)
        .unwrap();
    assert!(!tbl.has_individual_ep(GpAppId::Ieee, ieee, 0xFF));

    // Legitimate individual-key wildcard IEEE GPD with low FC = 5 MUST succeed!
    assert_eq!(
        tbl.check_and_update_ep_with_key_type(GpAppId::Ieee, ieee, 0xFF, 5, true),
        Ok(())
    );
    assert!(tbl.has_individual_ep(GpAppId::Ieee, ieee, 0xFF));
    assert_eq!(tbl.get_last_fc_ep(GpAppId::Ieee, ieee, 0xFF), Some(5));
}
