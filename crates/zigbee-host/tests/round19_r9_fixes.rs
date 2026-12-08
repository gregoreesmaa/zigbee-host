//! Targeted regression tests for Round 9 consolidated audit fixes
//! (`I2-1`, `I2-2`, `I4-1..I4-4`, `I5-3`, `I6-1`, `I7-1..I7-3`, `I8-1`, `S11-1..S11-2`, `S12-1`, `S12-3`).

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
    build_remove_device_aps, parse_remove_device_aps, RemoveDeviceCommand, RequestKeyCommand,
    UpdateDeviceCommand, UpdateDeviceStatus, REQUEST_KEY_TYPE_TC_LINK_KEY, ZDO_DEVICE_ANNCE,
    ZDO_NODE_DESC_REQ,
};
use zigbee_host::green_power::{GpAppId, GpDuplicateTable};
use zigbee_host::nwk::{
    build_route_request_cmd, RouteRequestCmd, NWK_BROADCAST_ROUTERS, NWK_BROADCAST_RX_ON_IDLE,
    NWK_CMD_ROUTE_REQUEST,
};
use zigbee_host::{
    build_zigbee_nonce, encrypt_nwk_frame, ApsDeliveryMode, ApsHeader, BroadcastTx,
    CoalescedZclCmd, DeviceAnnce, DeviceSnapshotEntry, HostEvent, NwkAuxSecHeader, NwkFrameControl,
    NwkFrameType, NwkHeader, ScheduledTx, StormShaper, StormShaperConfig, ZigbeeHost,
    ZigbeeHostConfig, ZigbeeKeyType, CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF,
    MAC_ASSOC_STATUS_SUCCESS, ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF, ZIGBEE_ALLIANCE_09_KEY,
};

const PAN_ID: u16 = 0x1A62;
const CHANNEL: u8 = 15;
const COORD_SHORT: u16 = 0x0000;
const MAC_BROADCAST_ADDR: u16 = 0xFFFF;
const COORD_IEEE: u64 = 0x0012_4B00_1122_3344;
const NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];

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

#[allow(clippy::too_many_arguments)]
fn build_secured_nwk_rx(
    mac_src: Addr,
    mac_dst: Addr,
    nwk_src: u16,
    nwk_dst: u16,
    aux_ieee: u64,
    nwk_src_ieee: Option<u64>,
    frame_type: NwkFrameType,
    end_device_initiator: bool,
    nwk_seq: u8,
    nwk_fc: u32,
    nwk_payload: &[u8],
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
        radius: 10,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: nwk_src_ieee,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, aux_ieee, 0);
    let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, nwk_payload, &NWK_KEY).unwrap();

    let src_addr_mode = match mac_src {
        Addr::Short(_) => AddrMode::Short,
        Addr::Extended(_) => AddrMode::Extended,
        Addr::None => AddrMode::None,
    };
    let dst_addr_mode = match mac_dst {
        Addr::Short(_) => AddrMode::Short,
        Addr::Extended(_) => AddrMode::Extended,
        Addr::None => AddrMode::None,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
                security_enabled: false,
                frame_pending: false,
                ack_request: mac_dst != Addr::Short(MAC_BROADCAST_ADDR),
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode,
            },
            seq_num: Some(nwk_seq),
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
    wrap_psdu_spinel(&psdu[..len])
}

fn encrypt_aps_command(
    aps_counter: u8,
    aps_fc: u32,
    src_ieee: u64,
    key: &[u8; 16],
    plaintext: &[u8],
) -> Vec<u8> {
    let aps_hdr = ApsHeader::command(aps_counter, true, true);
    let mut aad = [0u8; 32];
    let hdr_len = aps_hdr.encode_into(&mut aad);
    let aux = NwkAuxSecHeader {
        key_type: ZigbeeKeyType::DataKey,
        extended_nonce: true,
        sec_ctrl_upper: 0,
        frame_counter: aps_fc,
        source_ieee: Some(src_ieee),
        key_seq_num: None,
    };
    let mut aux_buf = [0u8; 14];
    let sec_ctrl_wire = ((aux.key_type as u8) << 3) | (1 << 5);
    let aux_len = aux.encode_into(sec_ctrl_wire, &mut aux_buf);
    aad[hdr_len..hdr_len + aux_len].copy_from_slice(&aux_buf[..aux_len]);
    let aad_len = hdr_len + aux_len;
    let mut out = vec![0u8; aad_len + plaintext.len() + 4];
    out[..aad_len].copy_from_slice(&aad[..aad_len]);
    // Zigbee PRO CCM* AAD sets security level bits (0..3) to 0x05 even though wire byte has 0.
    aad[hdr_len] = 0x05 | sec_ctrl_wire;
    let nonce = build_zigbee_nonce(src_ieee, aps_fc, 0x05 | sec_ctrl_wire);
    let mut buf = plaintext.to_vec();
    let mut mic = [0u8; 4];
    let mic_len = ccm_star_encrypt(
        key,
        &nonce,
        &aad[..aad_len],
        &mut buf,
        SecurityLevel::EncMic32,
        &mut mic,
    )
    .unwrap();
    out[aad_len..aad_len + buf.len()].copy_from_slice(&buf);
    out[aad_len + buf.len()..aad_len + buf.len() + mic_len].copy_from_slice(&mic[..mic_len]);
    out.truncate(aad_len + buf.len() + mic_len);
    out
}

#[test]
fn i2_1_gp_duplicate_table_keys_by_4_tuple() {
    let mut tbl = GpDuplicateTable::new();
    let src_id = 0x1122_3344u64;
    assert!(!tbl.is_duplicate_and_record(GpAppId::SrcId, src_id, 0, 10, 100_000));
    assert!(!tbl.is_duplicate_and_record(GpAppId::SrcId, src_id, 0, 11, 200_000));
    assert!(tbl.is_duplicate_and_record(GpAppId::SrcId, src_id, 0, 10, 300_000));
    assert!(tbl.is_duplicate_and_record(GpAppId::SrcId, src_id, 0, 11, 400_000));
    assert!(!tbl.is_duplicate_and_record(GpAppId::SrcId, src_id, 0, 10, 2_200_000));
}

#[test]
fn i2_2_parse_remove_device_aps_stack_decrypt_roundtrip() {
    let key = [0xA5u8; 16];
    let cmd = RemoveDeviceCommand {
        target_ieee: 0x0015_8D00_DEAD_BEEF,
    };
    let wire = build_remove_device_aps(&cmd, 7, 42, COORD_IEEE, &key).unwrap();
    let (hdr, fc, parsed) = parse_remove_device_aps(&wire, &key, None).unwrap();
    assert_eq!(hdr.aps_counter, 7);
    assert_eq!(fc, 42);
    assert_eq!(parsed, cmd);
}

#[test]
fn i4_1_priority_groupcast_does_not_overtake_group_state_mutation() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let group_id = 0x1234u16;
    shaper.register_group(group_id, [0x2001, 0x2002]);

    // 1. Enqueue a General groupcast carrying ZCL Groups/Scenes/OnOff state mutation:
    //    `MoveToLevelWithOnOff` or `RecallScene` (ZCL Scenes 0x0005 RecallScene 0x05) is classified
    //    as `group_state_mutation = Some((group_id, _))`? Let's use OnOff Toggle (0x02) on group_id
    //    which is classified as General + group_state_mutation!
    let mut toggle_aps = vec![0u8; 16];
    let n = ApsHeader::groupcast_ha(group_id, 1, CLUSTER_ON_OFF, 1).encode_into(&mut toggle_aps);
    toggle_aps.truncate(n);
    toggle_aps.extend_from_slice(&[0x01, 0x01, 0x02]); // ClusterSpecific Toggle (0x02)
    assert!(shaper.enqueue_broadcast_at(
        BroadcastTx {
            dst_addr: NWK_BROADCAST_RX_ON_IDLE,
            radius: 30,
            is_nwk_command: false,
            payload: toggle_aps.clone(),
        },
        1_000_000,
    ));

    // 2. Enqueue a Priority Off groupcast for the same group via broadcast_queue.
    let mut off_aps = vec![0u8; 16];
    let hdr_len = ApsHeader::groupcast_ha(group_id, 1, CLUSTER_ON_OFF, 2).encode_into(&mut off_aps);
    off_aps.truncate(hdr_len);
    off_aps.extend_from_slice(&[0x01, 0x02, 0x00]); // ClusterSpecific Off (0x00)
    assert!(shaper.enqueue_broadcast_at(
        BroadcastTx {
            dst_addr: NWK_BROADCAST_RX_ON_IDLE,
            radius: 30,
            is_nwk_command: false,
            payload: off_aps,
        },
        1_001_000,
    ));

    // 3. Also coalesce a Priority Off into `pending_groupcasts` for the same group.
    shaper.enqueue_light_on_off(0x2001, false, 1_002_000);
    shaper.enqueue_light_on_off(0x2002, false, 1_002_000);

    let out = shaper.tick(2_000_000);
    assert_eq!(out.len(), 1);
    match &out[0] {
        ScheduledTx::Broadcast(tx) => {
            assert_eq!(
                tx.payload, toggle_aps,
                "group_state_mutation must emit before Off"
            );
        }
        other => panic!("expected group_state_mutation broadcast first, got {other:?}"),
    }
}

#[test]
fn i4_2_enqueue_coalesced_groupcast_prechecks_capacity_before_mutating() {
    let mut cfg = StormShaperConfig::default();
    cfg.coalesce_window_us = 10_000;
    cfg.max_broadcast_queue = 1;
    let mut shaper = StormShaper::new(cfg);
    shaper.register_group(0x1001, [0x2001, 0x2002]);
    shaper.register_group(0x1002, [0x2003, 0x2004]);
    shaper.register_group(0x1003, [0x2005, 0x2006]);

    // 1. Emit 0x1001 at t=20_000 to start the BTT spacing window.
    shaper.enqueue_light_on_off(0x2001, true, 10_000);
    shaper.enqueue_light_on_off(0x2002, true, 10_000);
    let out = shaper.tick(20_000);
    assert_eq!(out.len(), 1);

    // 2. Fill pending_groupcasts to max_broadcast_queue=1 with 0x1002 (cannot emit yet at t=35_000).
    shaper.enqueue_light_on_off(0x2003, true, 22_000);
    shaper.enqueue_light_on_off(0x2004, true, 22_000);
    assert!(shaper.tick(35_000).is_empty());

    // 3. Put a Level groupcast for 0x1003 in broadcast_queue.
    let mut lvl_aps = vec![0u8; 16];
    let n = ApsHeader::groupcast_ha(0x1003, 1, CLUSTER_LEVEL_CONTROL, 5).encode_into(&mut lvl_aps);
    lvl_aps.truncate(n);
    lvl_aps.extend_from_slice(&[0x01, 0x05, 0x00, 0x80, 0x00, 0x00]);
    assert!(shaper.enqueue_broadcast_at(
        BroadcastTx {
            dst_addr: NWK_BROADCAST_RX_ON_IDLE,
            radius: 30,
            is_nwk_command: false,
            payload: lvl_aps.clone(),
        },
        36_000,
    ));

    // 4. Coalesce an Off for 0x1003 while pending_groupcasts is full (1/1 with 0x1002).
    //    Must be throttled BEFORE cross-cancelling 0x1003's Level entry in broadcast_queue!
    shaper.enqueue_light_on_off(0x2005, false, 38_000);
    shaper.enqueue_light_on_off(0x2006, false, 38_000);
    let _ = shaper.tick(50_000);
    assert!(shaper.stats().broadcasts_throttled >= 1);

    // Drain remaining ticks and verify 0x1003's Level broadcast in broadcast_queue was NOT wiped!
    let mut saw_0x1003_level = false;
    for step in 1..=6u64 {
        for tx in shaper.tick(240_000 + step * 500_000) {
            if let ScheduledTx::Broadcast(b) = tx {
                if b.payload == lvl_aps {
                    saw_0x1003_level = true;
                }
            }
        }
    }
    assert!(
        saw_0x1003_level,
        "I4-2: rejected coalesced Off must not wipe 0x1003's existing broadcast_queue entry"
    );
}

#[test]
fn i4_3_group_safe_two_pointer_blocks_opposing_pending_zcl_level_with_on_off() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    shaper.register_group(0x1001, [0x2001, 0x2002]);
    shaper.confirm_light_state(0x2001, true, 10_000);
    shaper.confirm_light_state(0x2002, true, 10_000);

    let cmd = CoalescedZclCmd {
        cluster_id: CLUSTER_LEVEL_CONTROL,
        cmd_id: ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
        payload: [0x00, 0x00, 0x00, 0, 0, 0, 0, 0],
        payload_len: 3,
    };
    assert!(shaper.enqueue_light_zcl(0x2002, 1, cmd, 15_000));

    shaper.enqueue_light_on_off(0x2001, true, 16_000);

    let out = shaper.tick(100_000);
    assert!(
        !out.iter()
            .any(|item| matches!(item, ScheduledTx::GroupcastOnOff { .. })),
        "must not emit GroupcastOnOff while member 0x2002 has opposing MoveToLevelWithOnOff(0) in pending_zcl"
    );
}

#[test]
fn i4_4_btt_eligible_at_us_interactive_includes_drop_to_3() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    for i in 0..6u64 {
        let t = 1_000_000 + i * 250_000;
        let mut off_aps = vec![0u8; 16];
        let n = ApsHeader::groupcast_ha(0x1001 + i as u16, 1, CLUSTER_ON_OFF, i as u8 + 1)
            .encode_into(&mut off_aps);
        off_aps.truncate(n);
        off_aps.extend_from_slice(&[0x01, i as u8 + 1, 0x00]);
        assert!(shaper.enqueue_broadcast_at(
            BroadcastTx {
                dst_addr: NWK_BROADCAST_RX_ON_IDLE,
                radius: 30,
                is_nwk_command: false,
                payload: off_aps,
            },
            t,
        ));
        let out = shaper.tick(t);
        assert_eq!(out.len(), 1);
    }
    let mut lvl_aps = vec![0u8; 16];
    let n = ApsHeader::groupcast_ha(0x1099, 1, CLUSTER_LEVEL_CONTROL, 9).encode_into(&mut lvl_aps);
    lvl_aps.truncate(n);
    lvl_aps.extend_from_slice(&[0x01, 0x09, 0x00, 0x80, 0x00, 0x00]);
    assert!(shaper.enqueue_broadcast_at(
        BroadcastTx {
            dst_addr: NWK_BROADCAST_RX_ON_IDLE,
            radius: 30,
            is_nwk_command: false,
            payload: lvl_aps,
        },
        9_990_000,
    ));
    let out = shaper.tick(10_000_000);
    assert_eq!(out.len(), 1);
}

#[test]
fn i5_3_restore_snapshot_skips_orphan_end_device_without_short_or_key() {
    let mut host = ZigbeeHost::new(ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL));
    let mut snap = host.export_snapshot();
    snap.devices.push(DeviceSnapshotEntry {
        short_addr: 0xFFFF,
        ieee_addr: 0x0015_8D00_9999_0001,
        incoming_nwk_fc: 0,
        has_nwk_fc: false,
        incoming_aps_fc: 0,
        has_aps_fc: false,
        link_key: None,
        is_end_device: true,
        rx_on_when_idle: false,
        end_device_timeout_idx: None,
    });
    host.restore_snapshot(&snap);
    let exported = host.export_snapshot();
    assert!(
        exported
            .devices
            .iter()
            .all(|d| d.ieee_addr != 0x0015_8D00_9999_0001),
        "restore_snapshot must not create orphan DeviceRecord for short=0xFFFF with only is_end_device=true"
    );
}

#[test]
fn i6_1_zdo_reply_drops_coord_and_broadcast_src_addr() {
    let mut host = ZigbeeHost::new(ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL));
    let mut aps = [0u8; 32];
    let hdr_len =
        ApsHeader::zdo(ApsDeliveryMode::Unicast, ZDO_NODE_DESC_REQ, 1, false).encode_into(&mut aps);
    aps[hdr_len] = 1;
    aps[hdr_len + 1..hdr_len + 3].copy_from_slice(&COORD_SHORT.to_le_bytes());
    let rx = build_secured_nwk_rx(
        Addr::Short(0x2222),
        Addr::Short(COORD_SHORT),
        0xFFFD,
        COORD_SHORT,
        0x0015_8D00_2222_0001,
        None,
        NwkFrameType::Data,
        false,
        1,
        1,
        &aps[..hdr_len + 3],
    );
    let _ = host.handle_spinel_rx(&rx, 10_000);
    assert!(
        host.tick(10_000).is_empty(),
        "must not emit ZDO reply to broadcast src_addr 0xFFFD"
    );
}

#[test]
fn i7_1_tick_child_aging_rebases_restored_children() {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.max_end_device_children = 4;
    let mut host = ZigbeeHost::new(cfg);

    let child_short = 0x4001u16;
    let child_ieee = 0x0015_8D00_4001_0001u64;
    let mut snap = host.export_snapshot();
    snap.devices.push(DeviceSnapshotEntry {
        short_addr: child_short,
        ieee_addr: child_ieee,
        incoming_nwk_fc: 10,
        has_nwk_fc: true,
        incoming_aps_fc: 0,
        has_aps_fc: false,
        link_key: None,
        is_end_device: true,
        rx_on_when_idle: false,
        end_device_timeout_idx: None,
    });
    host.restore_snapshot(&snap);
    assert!(host.is_sleepy_direct_neighbor(child_short));

    let big_now_us = 20 * 3600 * 1_000_000u64;
    let _ = host.tick(big_now_us);
    assert!(
        host.is_sleepy_direct_neighbor(child_short),
        "tick_child_aging must rebase restored children before checking timeout"
    );
}

#[test]
fn i7_2_rreq_rejects_unknown_neighbor() {
    let mut host = ZigbeeHost::new(ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL));
    let rreq = build_route_request_cmd(&RouteRequestCmd {
        options: 0,
        route_req_id: 1,
        dst_addr: COORD_SHORT,
        path_cost: 1,
        dst_ieee: None,
    });
    let rx = build_secured_nwk_rx(
        Addr::Short(0x3456),
        Addr::Short(MAC_BROADCAST_ADDR),
        0x3456,
        NWK_BROADCAST_ROUTERS,
        0x0015_8D00_3456_0001,
        Some(0x0015_8D00_3456_0001),
        NwkFrameType::Command,
        false,
        1,
        1,
        &rreq,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx, 10_000).unwrap(),
        HostEvent::NwkCommand {
            src_addr: 0x3456,
            cmd_id: NWK_CMD_ROUTE_REQUEST,
        }
    );
    assert!(
        host.tick(10_000).is_empty(),
        "must not answer RREQ from unknown neighbor absent from neighbors/neighbor_link_costs"
    );
}

#[test]
fn i7_3_end_device_initiator_broadcast_mac_dst_does_not_trigger_orphan_leave() {
    let mut host = ZigbeeHost::new(ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL));
    let unknown_ed_short = 0x5555u16;
    let unknown_ed_ieee = 0x0015_8D00_5555_0001u64;
    let mut aps = [0u8; 32];
    let hdr_len = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode_into(&mut aps);
    aps[hdr_len..hdr_len + 3].copy_from_slice(&[0x18, 0x01, 0x0A]);
    let rx = build_secured_nwk_rx(
        Addr::Short(unknown_ed_short),
        Addr::Short(MAC_BROADCAST_ADDR),
        unknown_ed_short,
        NWK_BROADCAST_RX_ON_IDLE,
        unknown_ed_ieee,
        Some(unknown_ed_ieee),
        NwkFrameType::Data,
        true,
        1,
        1,
        &aps[..hdr_len + 3],
    );
    let _ = host.handle_spinel_rx(&rx, 10_000).unwrap();
    let tx = host.tick(10_000);
    for f in &tx {
        let sp = decode_spinel_frame(f).unwrap();
        if sp.prop == Some(SpinelProp::StreamRaw) {
            let mac = parse_frame(sp.payload).unwrap();
            assert_ne!(
                mac.prefix.dst_addr,
                Addr::Short(unknown_ed_short),
                "must not send unicast orphan NWK Leave for MAC broadcast frame"
            );
        }
    }
}

#[test]
fn i8_1_unsecured_join_collision_hoisted_above_tclk_guard() {
    let mut host = ZigbeeHost::new(ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL));
    let victim_short = 0x3001u16;
    let victim_ieee = 0x0015_8D00_3001_0001u64;
    let attacker_ieee = 0x0015_8D00_3002_0002u64;
    let parent_short = 0x2000u16;
    let parent_ieee = 0x0015_8D00_2000_0001u64;

    host.import_backup_device(victim_short, victim_ieee, Some([0x11; 16]));
    host.import_backup_device(0x3002, attacker_ieee, Some([0x22; 16]));
    host.import_backup_device(parent_short, parent_ieee, None);
    host.permit_join(60, 1_000);

    // Send APS-encrypted Update-Device from well-known-key parent router claiming attacker_ieee has victim_short.
    let upd = UpdateDeviceCommand {
        device_ieee: attacker_ieee,
        device_short: victim_short,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let aps = encrypt_aps_command(1, 1, parent_ieee, &ZIGBEE_ALLIANCE_09_KEY, &upd.encode());
    let rx = build_secured_nwk_rx(
        Addr::Short(parent_short),
        Addr::Short(COORD_SHORT),
        parent_short,
        COORD_SHORT,
        parent_ieee,
        Some(parent_ieee),
        NwkFrameType::Data,
        false,
        1,
        1,
        &aps,
    );
    let ev = host.handle_spinel_rx(&rx, 2_000).unwrap();
    assert_eq!(ev, HostEvent::IgnoredMacFrame(FrameType::Data));
    assert_eq!(host.short_to_ieee(victim_short), Some(victim_ieee));
}

#[test]
fn s11_1_s12_3_mac_assoc_preserves_verified_tclk_state_and_allows_post_close_re_pair() {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.tclk_rng_seed = Some([0x42; 32]);
    let mut host = ZigbeeHost::new(cfg);
    let dev_short = 0x4401u16;
    let dev_ieee = 0x0015_8D00_4401_0001u64;
    host.import_backup_device(dev_short, dev_ieee, Some([0x77; 16]));
    host.seed_source_route(dev_short, &[0x2001], 500);
    host.permit_join(10, 1_000); // closes at 10_001_000

    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(
        &FrameBuilder {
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
            seq_num: Some(1),
            dst_pan_id: Some(PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: Some(0xFFFF),
            src_addr: Addr::Extended(dev_ieee),
            aux_security: None,
            header_ies: &[],
            payload: &[0x01, 0x8E],
        },
        &mut psdu,
    )
    .unwrap();
    let ev = host
        .handle_spinel_rx(&wrap_psdu_spinel(&psdu[..len]), 2_000)
        .unwrap();
    assert_eq!(
        ev,
        HostEvent::AssociationResponded {
            device_ieee: dev_ieee,
            assigned_short: dev_short,
            status: MAC_ASSOC_STATUS_SUCCESS,
        }
    );
    assert_eq!(
        host.source_routes().get_relays(dev_short),
        Some(&[0x2001][..])
    );

    // S12-3: After permit_join closes (t = 12_000_000 > 10_001_000), a legitimate factory-reset
    // device with pending_join_timeouts can still complete Request-Key using ZigBeeAlliance09!
    let req_cmd = RequestKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        partner_ieee: None,
    };
    let req_aps = encrypt_aps_command(1, 1, dev_ieee, &ZIGBEE_ALLIANCE_09_KEY, &req_cmd.encode());
    let req_rx = build_secured_nwk_rx(
        Addr::Short(dev_short),
        Addr::Short(COORD_SHORT),
        dev_short,
        COORD_SHORT,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        false,
        2,
        1,
        &req_aps,
    );
    let res = host.handle_spinel_rx(&req_rx, 12_000_000).unwrap();
    assert!(
        matches!(res, HostEvent::TclkRequested { device_ieee, .. } if device_ieee == dev_ieee),
        "expected TclkRequested after permit_join closed via pending_join_timeouts, got {res:?}"
    );
}

#[test]
fn s11_2_multihop_device_annce_cannot_rebind_tclk_or_closed_join_ieee() {
    let mut host = ZigbeeHost::new(ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL));
    let victim_short = 0x3301u16;
    let victim_ieee = 0x0015_8D00_3301_0001u64;
    let relay_short = 0x2201u16;
    let relay_ieee = 0x0015_8D00_2201_0001u64;
    host.import_backup_device(victim_short, victim_ieee, Some([0x33; 16]));
    host.import_backup_device(relay_short, relay_ieee, None);
    host.permit_join(60, 1_000);

    let annce = DeviceAnnce {
        tsn: 1,
        nwk_addr: 0x3399,
        ieee_addr: victim_ieee,
        capability: 0x8E,
    };
    let mut aps = [0u8; 32];
    let hdr_len = ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false)
        .encode_into(&mut aps);
    let body = annce.encode();
    aps[hdr_len..hdr_len + body.len()].copy_from_slice(&body);
    let rx = build_secured_nwk_rx(
        Addr::Short(relay_short),
        Addr::Short(MAC_BROADCAST_ADDR),
        0x3399,
        NWK_BROADCAST_RX_ON_IDLE,
        relay_ieee,
        None,
        NwkFrameType::Data,
        false,
        1,
        1,
        &aps[..hdr_len + body.len()],
    );
    let ev = host.handle_spinel_rx(&rx, 2_000).unwrap();
    assert_eq!(ev, HostEvent::IgnoredMacFrame(FrameType::Data));
    assert_eq!(host.ieee_to_short(victim_ieee), Some(victim_short));
}

#[test]
fn s12_1_routed_unicast_from_direct_sed_roams_child_and_seeds_source_route() {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.max_end_device_children = 4;
    let mut host = ZigbeeHost::new(cfg);

    let sed_short = 0x5101u16;
    let sed_ieee = 0x0015_8D00_5101_0001u64;
    let router_short = 0x2101u16;
    let router_ieee = 0x0015_8D00_2101_0001u64;
    host.import_backup_device(sed_short, sed_ieee, Some([0x55; 16]));
    assert!(host.mark_backup_end_device(sed_short, false));
    host.import_backup_device(router_short, router_ieee, None);
    assert!(host.is_sleepy_direct_neighbor(sed_short));

    let mut aps = [0u8; 32];
    let hdr_len = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode_into(&mut aps);
    aps[hdr_len..hdr_len + 3].copy_from_slice(&[0x18, 0x01, 0x0A]);
    let rx = build_secured_nwk_rx(
        Addr::Short(router_short),
        Addr::Short(COORD_SHORT),
        sed_short,
        COORD_SHORT,
        router_ieee,
        Some(sed_ieee),
        NwkFrameType::Data,
        false,
        1,
        1,
        &aps[..hdr_len + 3],
    );
    let _ = host.handle_spinel_rx(&rx, 50_000).unwrap();

    assert!(
        !host.is_sleepy_direct_neighbor(sed_short),
        "S12-1: routed unicast from former direct SED must roam it out of sleepy direct children"
    );
    assert_eq!(
        host.source_routes().get_relays(sed_short),
        Some(&[router_short][..]),
        "S12-1: must seed [router_short] into source_routes"
    );
}
