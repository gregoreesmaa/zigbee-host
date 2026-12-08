//! Round 8 consolidated regression tests for `zigbee-host`.
//!
//! Covers:
//! - H4-1: `enqueue_unicast_with_options` prunes only semantically superseded coalescer entries
//! - H4-2: Non-coalesceable state-mutating groupcasts (`Toggle`/`OnWithTimedOff`/`MoveWithOnOff`/`StepWithOnOff`)
//!         oppose coalescing and invalidate `known_light_states` / `pending_verifications` on emission
//! - H4-3: Full `broadcast_queue` rejection does not mutate `pending_groupcasts`
//! - H5-1: `purge_device_state` with stale `short_addr` does not clobber another device's APS frag slot
//! - H5-2: `export_aps_link_key_table_slice` saturates `2 + cap * 5` without overflow
//! - H6-1: Unencrypted ZDO `Device_annce` bypasses pre-dispatch `bound_ieee != hdr_ieee` rejection
//! - H6-2: Malformed APS fragment block numbers rejected before `aps_dup_table` ACK
//! - H7-1: Forwarded unicast NWK frames update 1-hop neighbor activity/LQI
//! - H8-1 + S11-1: `UpdateDevice(StandardSecuredRejoin)` auth/TCLK/short-collision guards
//! - S11-3: `ensure_device_entry_mut` Tier-2 LRU evicts non-neighbor non-TCLK entries
//! - S12-1: Read-only `ZDO Node_Desc_req` passes during `pending_tc_rejoin_fc_reset` without re-anchoring NWK FC
//! - S12-2: Factory-reset TCLK device rejoining with a new short address completes `Request-Key`/`Verify-Key`
//! - S12-3: Sleepy direct child TCLK retries defer while unexpired in `indirect_tx_queue`

use ieee802154_core::aes_ccm::{ccm_star_encrypt_with_cipher, Aes128, SecurityLevel};
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, encode_stream_raw_rx, Iid, SpinelCmd, SpinelFrame,
    SpinelHeader, SpinelProp, StreamRawRxMeta,
};
use zigbee_host::aps_zcl::{
    build_node_desc_req, build_zcl_on_off, derive_key_load_key, derive_key_verify_hash,
    ApsDeliveryMode, ApsExtendedHeader, ApsHeader, ApsZclError, DeviceAnnce, OnOffCmd,
    RequestKeyCommand, UpdateDeviceCommand, UpdateDeviceStatus, VerifyKeyCommand,
    CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF, PROFILE_HA, REQUEST_KEY_TYPE_TC_LINK_KEY,
    ZDO_DEVICE_ANNCE, ZDO_NODE_DESC_REQ, ZIGBEE_ALLIANCE_09_KEY,
};
use zigbee_host::nwk::{
    build_link_status_cmd, build_zigbee_nonce, decrypt_nwk_frame_into, encrypt_nwk_frame_into,
    LinkStatusEntry, NwkAuxSecHeader, NwkError, NwkFrameControl, NwkFrameType, NwkHeader,
    ZigbeeKeyType, NWK_BROADCAST_ROUTERS, NWK_BROADCAST_RX_ON_IDLE,
};
use zigbee_host::storm_shaper::{
    BroadcastTx, CoalescedZclCmd, ScheduledTx, StormShaper, StormShaperConfig,
};
use zigbee_host::{HostError, HostEvent, ZigbeeHost, ZigbeeHostConfig};

const COORD_SHORT: u16 = 0x0000;
const PAN_ID: u16 = 0x1A62;
const COORD_IEEE: u64 = 0x0012_4B00_26B4_8888;
const NWK_KEY: [u8; 16] = [
    0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x08,
];
const CHANNEL: u8 = 15;

fn new_host() -> ZigbeeHost {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.tclk_rng_seed = Some([0x88u8; 32]);
    ZigbeeHost::new(cfg)
}

fn wrap_stream_raw_rx_with_lqi(psdu: &[u8], lqi: Option<u8>) -> Vec<u8> {
    let mut payload_buf = [0u8; MAX_PSDU_LEN + 64];
    let payload: &[u8] = if let Some(l) = lqi {
        let meta = StreamRawRxMeta {
            rssi: -50,
            noise_floor: -95,
            flags: 0,
            channel: CHANNEL,
            lqi: l,
            timestamp_us: 0,
            rx_error: 0,
            ack_key_id: 0,
            ack_frame_counter: 0,
        };
        let n = encode_stream_raw_rx(psdu, &meta, &mut payload_buf).expect("stream_raw_rx encode");
        &payload_buf[..n]
    } else {
        psdu
    };
    let mut out = [0u8; MAX_PSDU_LEN + 80];
    let n = encode_spinel_frame(
        &SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload,
        },
        &mut out,
    )
    .expect("spinel encode");
    out[..n].to_vec()
}

#[allow(clippy::too_many_arguments)]
fn build_nwk_rx_with_lqi(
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
    lqi: Option<u8>,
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
    wrap_stream_raw_rx_with_lqi(&psdu[..mac_len], lqi)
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
    build_nwk_rx_with_lqi(
        mac_src,
        nwk_src,
        nwk_dst,
        aux_ieee,
        nwk_src_ieee,
        frame_type,
        radius,
        nwk_fc,
        nwk_seq,
        payload,
        None,
    )
}

fn encrypt_aps_cmd(
    aps_counter: u8,
    aps_fc: u32,
    src_ieee: u64,
    ack_request: bool,
    key: &[u8; 16],
    cmd_payload: &[u8],
) -> Vec<u8> {
    let aps_hdr = ApsHeader::command(aps_counter, true, ack_request).encode();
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
    let mut ct = cmd_payload.to_vec();
    let nonce = build_zigbee_nonce(src_ieee, aps_fc, aux.sec_ctrl_crypto());
    let cipher = Aes128::new(key);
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
    let mut out = aps_hdr;
    out.extend_from_slice(&aux.encode_wire());
    out.extend_from_slice(&ct);
    out.extend_from_slice(&mic);
    out
}

fn build_groupcast_bcast(group_id: u16, cluster_id: u16, zcl: &[u8]) -> BroadcastTx {
    let mut payload = ApsHeader::groupcast_ha(group_id, 1, cluster_id, 1).encode();
    payload.extend_from_slice(zcl);
    BroadcastTx {
        dst_addr: NWK_BROADCAST_RX_ON_IDLE,
        is_nwk_command: false,
        radius: 30,
        payload,
    }
}

#[test]
fn h4_1_global_and_non_actuator_unicast_preserve_pending_coalescer() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    shaper.register_group(0x0001, [0x1001, 0x1002]);

    // Queue coalesced OnOff(On) and Level(128) for both lights in group 0x0001.
    shaper.enqueue_light_on_off(0x1001, true, 1_000);
    shaper.enqueue_light_on_off(0x1002, true, 1_000);
    let lvl = CoalescedZclCmd {
        cluster_id: CLUSTER_LEVEL_CONTROL,
        cmd_id: 0x04,
        payload: [128, 0, 0, 0, 0, 0, 0, 0],
        payload_len: 3,
    };
    shaper.enqueue_light_zcl(0x1001, 1, lvl, 1_000);
    shaper.enqueue_light_zcl(0x1002, 1, lvl, 1_000);

    // Enqueue ZCL Global ReadAttributes on OnOff cluster + unrelated cluster Identify (0x0003).
    assert!(shaper.enqueue_unicast(
        0x1001,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        vec![0x00, 1, 0x00, 0x00, 0x00],
    ));
    assert!(shaper.enqueue_unicast(0x1001, 1, 1, 0x0003, PROFILE_HA, vec![0x11, 2, 0x00, 5, 0]));

    // Flush coalescer window (100 ms later): both groupcasts MUST still be emitted!
    let mut emitted = Vec::new();
    for step in 0..8 {
        emitted.extend(shaper.tick(1_000 + 150_000 + step * 1_500_000));
    }
    assert!(
        emitted.iter().any(|tx| matches!(
            tx,
            ScheduledTx::GroupcastOnOff {
                group_id: 1,
                on: true
            }
        )),
        "Global ZCL / unrelated cluster unicast must not cancel pending_on_off"
    );
    assert!(
        emitted.iter().any(|tx| matches!(
            tx,
            ScheduledTx::GroupcastZcl {
                group_id: 1,
                cmd,
                ..
            } if cmd.cluster_id == CLUSTER_LEVEL_CONTROL
        )),
        "Global ZCL / unrelated cluster unicast must not cancel pending_zcl"
    );

    // Now verify semantic superseding: unicast OnOff::Off (0x00) cancels both pending_on_off and pending_zcl.
    let mut shaper2 = StormShaper::new(StormShaperConfig::default());
    shaper2.register_group(0x0001, [0x1001, 0x1002]);
    shaper2.enqueue_light_on_off(0x1001, true, 1_000);
    shaper2.enqueue_light_zcl(0x1001, 1, lvl, 1_000);
    assert!(shaper2.enqueue_unicast(
        0x1001,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        build_zcl_on_off(1, OnOffCmd::Off).to_vec(),
    ));
    let txs = shaper2.tick(200_000);
    // Only the unicast Off should be emitted; the pending On and Level were superseded.
    assert_eq!(txs.len(), 1);
    assert!(matches!(txs[0], ScheduledTx::Unicast(ref u) if u.payload[2] == 0x00));
}

#[test]
fn h4_2_non_coalesceable_groupcast_toggle_and_timed_on_oppose_and_invalidate() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    shaper.register_group(0x0001, [0x1001, 0x1002]);
    shaper.update_light_state(0x1001, true);
    shaper.update_light_state(0x1002, true);

    // Enqueue a non-coalesceable groupcast Toggle (0x02) on OnOff cluster.
    let toggle_bcast = build_groupcast_bcast(0x0001, CLUSTER_ON_OFF, &[0x11, 1, 0x02]);
    assert!(shaper.enqueue_broadcast_at(toggle_bcast, 1_000));

    // Enqueue OnOff(On) for 0x1001 alone while Toggle is queued for group 0x0001.
    // Because Toggle has unknown polarity (`None`), it opposes `target_on = true`,
    // so the coalescer MUST NOT collapse into GroupcastOnOff.
    shaper.enqueue_light_on_off(0x1001, true, 2_000);
    let txs = shaper.tick(150_000);
    assert!(
        txs.iter().any(|tx| matches!(tx, ScheduledTx::Broadcast(_))),
        "expected Toggle groupcast broadcast to be emitted"
    );
    assert!(
        txs.iter()
            .any(|tx| matches!(tx, ScheduledTx::Unicast(u) if u.dst_addr == 0x1001)),
        "queued Toggle must prevent unsafe groupcast collapse for 0x1001"
    );
    assert!(
        !txs.iter()
            .any(|tx| matches!(tx, ScheduledTx::GroupcastOnOff { .. })),
        "must not emit GroupcastOnOff while Toggle is queued"
    );

    // After Toggle emitted, known_light_states for 0x1001 and 0x1002 were invalidated.
    // A subsequent OnOff(On) for 0x1001 alone MUST NOT assume 0x1002 is still On.
    shaper.enqueue_light_on_off(0x1001, true, 3_000_000);
    let txs2 = shaper.tick(3_200_000);
    assert!(
        txs2.iter()
            .any(|tx| matches!(tx, ScheduledTx::Unicast(u) if u.dst_addr == 0x1001)),
        "invalidated known_light_states after Toggle must force unicast"
    );
    assert!(
        !txs2
            .iter()
            .any(|tx| matches!(tx, ScheduledTx::GroupcastOnOff { .. })),
        "must not collapse after Toggle invalidated known_light_states"
    );
}

#[test]
fn h4_3_full_broadcast_queue_does_not_prune_pending_groupcasts() {
    let cfg = StormShaperConfig {
        max_broadcast_queue: 2,
        ..Default::default()
    };
    let mut shaper = StormShaper::new(cfg);
    shaper.register_group(0x0001, [0x1001, 0x1002]);

    // Emit a broadcast at t=1_000 so the 250 ms spacing keeps the coalesced groupcast in `pending_groupcasts`.
    let b0 = build_groupcast_bcast(0x0099, CLUSTER_ON_OFF, &[0x11, 1, 0x02]);
    assert!(shaper.enqueue_broadcast_at(b0, 1_000));
    let first = shaper.tick(1_000);
    assert_eq!(first.len(), 1);

    // Queue coalesced OnOff(On) for group 0x0001 and flush at t=110_000 (within 250ms spacing of t=1_000).
    shaper.enqueue_light_on_off(0x1001, true, 10_000);
    shaper.enqueue_light_on_off(0x1002, true, 10_000);
    let _ = shaper.tick(120_000); // moves GroupcastOnOff(1, true) into pending_groupcasts (spaced until 251_000)

    // Fill broadcast_queue to max_broadcast_queue (2) with non-matching group 0x0099 Toggle broadcasts.
    let fill1 = build_groupcast_bcast(0x0099, CLUSTER_ON_OFF, &[0x11, 2, 0x02]);
    let fill2 = build_groupcast_bcast(0x0099, CLUSTER_ON_OFF, &[0x11, 3, 0x02]);
    assert!(shaper.enqueue_broadcast_at(fill1, 130_000));
    assert!(shaper.enqueue_broadcast_at(fill2, 130_000));

    // Attempt to enqueue Off for group 0x0001 when broadcast_queue is full with no 0x0001 entry.
    let off_g1 = build_groupcast_bcast(0x0001, CLUSTER_ON_OFF, &[0x11, 4, 0x00]);
    let throttled_before = shaper.stats().broadcasts_throttled;
    assert!(
        !shaper.enqueue_broadcast_at(off_g1, 140_000),
        "full broadcast_queue with no matching entry must reject"
    );
    assert_eq!(shaper.stats().broadcasts_throttled, throttled_before + 1);

    // Advance time so pending_groupcasts drains: GroupcastOnOff(1, true) MUST still be emitted!
    let mut emitted = Vec::new();
    for step in 0..5 {
        emitted.extend(shaper.tick(300_000 + step * 1_500_000));
    }
    assert!(
        emitted.iter().any(|tx| matches!(
            tx,
            ScheduledTx::GroupcastOnOff {
                group_id: 1,
                on: true
            }
        )),
        "rejected enqueue_broadcast must NOT have pruned pending_groupcasts"
    );
}

#[test]
fn h5_1_stale_short_device_left_does_not_clobber_other_devices_aps_frag_slot() {
    let mut host = new_host();
    let victim_short = 0x2001u16;
    let victim_ieee = 0x0015_8D00_0008_0001u64;
    let other_short = 0x2002u16;
    let other_ieee = 0x0015_8D00_0008_0002u64;
    let router_short = 0x2099u16;
    let router_ieee = 0x0015_8D00_0008_0099u64;
    let router_key = [0x5Au8; 16];

    host.import_backup_device(victim_short, victim_ieee, None);
    host.import_backup_device(other_short, other_ieee, None);
    host.import_backup_device(router_short, router_ieee, Some(router_key));

    // Victim starts a 2-block fragmented APS Data frame on counter 42.
    let mut blk0_hdr = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 42, true);
    blk0_hdr.extended_header = true;
    blk0_hdr.ext_hdr = Some(ApsExtendedHeader {
        fragmentation: 0x01,
        block_number: Some(2),
        ack_bitfield: None,
    });
    let mut blk0 = blk0_hdr.encode();
    blk0.extend_from_slice(&[0x11, 1, 0x01]);
    let rx0 = build_nwk_rx(
        victim_short,
        victim_short,
        COORD_SHORT,
        victim_ieee,
        None,
        NwkFrameType::Data,
        10,
        1,
        1,
        &blk0,
    );
    assert!(matches!(
        host.handle_spinel_rx(&rx0, 1_000).unwrap(),
        HostEvent::ApsFragmentReceived {
            src_addr: 0x2001,
            aps_counter: 42,
            block_number: 0,
            total_blocks: 2,
        }
    ));

    // Authenticated router reports DeviceLeft for `other_ieee` carrying stale short `victim_short` (0x2001).
    let upd = UpdateDeviceCommand {
        device_ieee: other_ieee,
        device_short: victim_short,
        status: UpdateDeviceStatus::DeviceLeft,
    };
    let upd_aps = encrypt_aps_cmd(1, 1, router_ieee, false, &router_key, &upd.encode());
    let upd_rx = build_nwk_rx(
        router_short,
        router_short,
        COORD_SHORT,
        router_ieee,
        None,
        NwkFrameType::Data,
        10,
        1,
        2,
        &upd_aps,
    );
    assert!(matches!(
        host.handle_spinel_rx(&upd_rx, 2_000).unwrap(),
        HostEvent::DeviceLeft {
            ieee: 0x0015_8D00_0008_0002,
            ..
        }
    ));

    // Victim sends block 1 of its fragmented APS frame -> reassembly MUST still succeed!
    let mut blk1_hdr = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 42, true);
    blk1_hdr.extended_header = true;
    blk1_hdr.ext_hdr = Some(ApsExtendedHeader {
        fragmentation: 0x02,
        block_number: Some(1),
        ack_bitfield: None,
    });
    let mut blk1 = blk1_hdr.encode();
    blk1.extend_from_slice(&[0xAA, 0xBB]);
    let rx1 = build_nwk_rx(
        victim_short,
        victim_short,
        COORD_SHORT,
        victim_ieee,
        None,
        NwkFrameType::Data,
        10,
        2,
        3,
        &blk1,
    );
    assert!(
        matches!(
            host.handle_spinel_rx(&rx1, 3_000).unwrap(),
            HostEvent::ZclFrame {
                src_addr: 0x2001,
                ..
            }
        ),
        "victim's APS frag slot must not be clobbered by another device's stale short_addr purge"
    );
}

#[test]
fn h5_2_export_aps_link_key_table_slice_saturates_cap_without_overflow() {
    let mut host = new_host();
    let mut out = [0u8; 16];
    let huge_cap = usize::MAX / 5;
    let written = host.export_aps_link_key_table_slice(0, huge_cap, &mut out);
    assert_eq!(written, Some(16));
}

#[test]
fn h6_1_unencrypted_zdo_device_annce_reclaims_stale_non_tclk_short() {
    let mut host = new_host();
    let shared_short = 0x3001u16;
    let stale_ieee = 0x0015_8D00_0008_3001u64;
    let new_ieee = 0x0015_8D00_0008_3002u64;

    host.import_backup_device(shared_short, stale_ieee, None);
    host.permit_join(120, 1_000);

    let annce = DeviceAnnce {
        tsn: 1,
        nwk_addr: shared_short,
        ieee_addr: new_ieee,
        capability: 0x8E,
    };
    let mut aps = ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false).encode();
    aps.extend_from_slice(&annce.encode());
    let rx = build_nwk_rx(
        shared_short,
        shared_short,
        NWK_BROADCAST_RX_ON_IDLE,
        new_ieee,
        Some(new_ieee),
        NwkFrameType::Data,
        10,
        1,
        1,
        &aps,
    );
    assert!(matches!(
        host.handle_spinel_rx(&rx, 2_000).unwrap(),
        HostEvent::DeviceAnnounced(a) if a.ieee_addr == new_ieee && a.nwk_addr == shared_short
    ));
    assert_eq!(host.short_to_ieee(shared_short), Some(new_ieee));
}

#[test]
fn h6_2_malformed_aps_fragment_rejected_before_dup_table_ack() {
    let mut host = new_host();
    let dev_short = 0x3101u16;
    let dev_ieee = 0x0015_8D00_0008_3101u64;
    host.import_backup_device(dev_short, dev_ieee, None);

    // Complete a 1-block fragmented APS frame on aps_counter = 7 so (dev_short, 7) enters aps_dup_table.
    let mut ok_hdr = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 7, true);
    ok_hdr.extended_header = true;
    ok_hdr.ext_hdr = Some(ApsExtendedHeader {
        fragmentation: 0x01,
        block_number: Some(1),
        ack_bitfield: None,
    });
    let mut ok_aps = ok_hdr.encode();
    ok_aps.extend_from_slice(&[0x11, 1, 0x01]);
    let rx_ok = build_nwk_rx(
        dev_short,
        dev_short,
        COORD_SHORT,
        dev_ieee,
        None,
        NwkFrameType::Data,
        10,
        1,
        1,
        &ok_aps,
    );
    assert!(matches!(
        host.handle_spinel_rx(&rx_ok, 1_000).unwrap(),
        HostEvent::ZclFrame { .. }
    ));
    let _ = host.tick(1_000); // drain valid ACK

    // Send malformed continuation fragment (fragmentation == 0x02, block_number == 0) with same counter 7.
    let mut bad1_hdr = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 7, true);
    bad1_hdr.extended_header = true;
    bad1_hdr.ext_hdr = Some(ApsExtendedHeader {
        fragmentation: 0x02,
        block_number: Some(0),
        ack_bitfield: None,
    });
    let mut bad1_aps = bad1_hdr.encode();
    bad1_aps.extend_from_slice(&[0x11, 2, 0x00]);
    let rx_bad1 = build_nwk_rx(
        dev_short,
        dev_short,
        COORD_SHORT,
        dev_ieee,
        None,
        NwkFrameType::Data,
        10,
        2,
        2,
        &bad1_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_bad1, 2_000),
        Err(HostError::ApsZcl(ApsZclError::UnsupportedExtendedHeader))
    );
    assert!(
        host.tick(2_000).is_empty(),
        "malformed fragment must not emit dup ACK"
    );

    // Send malformed first fragment (fragmentation == 0x01, total_blocks == 0) with same counter 7.
    let mut bad2_hdr = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 7, true);
    bad2_hdr.extended_header = true;
    bad2_hdr.ext_hdr = Some(ApsExtendedHeader {
        fragmentation: 0x01,
        block_number: Some(0),
        ack_bitfield: None,
    });
    let mut bad2_aps = bad2_hdr.encode();
    bad2_aps.extend_from_slice(&[0x11, 3, 0x00]);
    let rx_bad2 = build_nwk_rx(
        dev_short,
        dev_short,
        COORD_SHORT,
        dev_ieee,
        None,
        NwkFrameType::Data,
        10,
        3,
        3,
        &bad2_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_bad2, 3_000),
        Err(HostError::ApsZcl(ApsZclError::UnsupportedExtendedHeader))
    );
    assert!(
        host.tick(3_000).is_empty(),
        "malformed fragment must not emit dup ACK"
    );
}

#[test]
fn h7_1_forwarded_unicast_updates_1hop_neighbor_activity_and_lqi() {
    let mut host = new_host();
    let neighbor_short = 0x4001u16;
    let neighbor_ieee = 0x0015_8D00_0008_4001u64;
    let dst_short = 0x4002u16;
    let dst_ieee = 0x0015_8D00_0008_4002u64;

    host.import_backup_device(neighbor_short, neighbor_ieee, None);
    host.import_backup_device(dst_short, dst_ieee, None);
    // Register neighbor via 1-hop Link Status at t=1_000 with LQI=90.
    let ls = build_link_status_cmd(
        &[LinkStatusEntry {
            neighbor_addr: COORD_SHORT,
            incoming_cost: 3,
            outgoing_cost: 1,
        }],
        true,
        true,
    );
    let ls_rx = build_nwk_rx_with_lqi(
        neighbor_short,
        neighbor_short,
        NWK_BROADCAST_ROUTERS,
        neighbor_ieee,
        None,
        NwkFrameType::Command,
        1,
        1,
        1,
        &ls,
        Some(90),
    );
    let _ = host.handle_spinel_rx(&ls_rx, 1_000).unwrap();
    assert_eq!(host.neighbors().get(neighbor_short).unwrap().lqi, 90);

    let aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    let rx = build_nwk_rx_with_lqi(
        neighbor_short,
        neighbor_short,
        dst_short,
        neighbor_ieee,
        None,
        NwkFrameType::Data,
        10,
        2,
        2,
        &aps,
        Some(240),
    );
    let _ = host.handle_spinel_rx(&rx, 50_000).unwrap();

    let n = host
        .neighbors()
        .get(neighbor_short)
        .expect("neighbor exists");
    assert_eq!(
        n.last_seen_us, 50_000,
        "forwarded unicast must update 1-hop neighbor last_seen_us"
    );
    assert_eq!(
        n.lqi, 240,
        "forwarded unicast must update 1-hop neighbor LQI"
    );
}

#[test]
fn h8_1_s11_1_standard_secured_rejoin_and_short_collision_guards() {
    let mut host = new_host();
    let router_short = 0x5099u16;
    let router_ieee = 0x0015_8D00_0008_5099u64;
    let router_key = [0x51u8; 16];
    let wk_router_short = 0x5098u16;
    let wk_router_ieee = 0x0015_8D00_0008_5098u64;
    let victim_short = 0x5001u16;
    let victim_ieee = 0x0015_8D00_0008_5001u64;
    let victim_tclk = [0x52u8; 16];
    let unknown_ieee = 0x0015_8D00_0008_5002u64;

    host.import_backup_device(router_short, router_ieee, Some(router_key));
    host.import_backup_device(wk_router_short, wk_router_ieee, None);
    host.import_backup_device(victim_short, victim_ieee, Some(victim_tclk));

    // 1. Unknown device + permit join closed -> StandardSecuredRejoin rejected.
    let upd_unknown = UpdateDeviceCommand {
        device_ieee: unknown_ieee,
        device_short: 0x5002,
        status: UpdateDeviceStatus::StandardSecuredRejoin,
    };
    let aps1 = encrypt_aps_cmd(1, 1, router_ieee, false, &router_key, &upd_unknown.encode());
    let rx1 = build_nwk_rx(
        router_short,
        router_short,
        COORD_SHORT,
        router_ieee,
        None,
        NwkFrameType::Data,
        10,
        1,
        1,
        &aps1,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx1, 1_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
    assert_eq!(host.short_to_ieee(0x5002), None);

    // 2. Victim has verified TCLK + well-known-key parent router -> StandardSecuredRejoin rejected.
    let upd_tclk = UpdateDeviceCommand {
        device_ieee: victim_ieee,
        device_short: 0x5003,
        status: UpdateDeviceStatus::StandardSecuredRejoin,
    };
    let aps2 = encrypt_aps_cmd(
        1,
        1,
        wk_router_ieee,
        false,
        &ZIGBEE_ALLIANCE_09_KEY,
        &upd_tclk.encode(),
    );
    let rx2 = build_nwk_rx(
        wk_router_short,
        wk_router_short,
        COORD_SHORT,
        wk_router_ieee,
        None,
        NwkFrameType::Data,
        10,
        1,
        2,
        &aps2,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx2, 2_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
    assert_eq!(host.short_to_ieee(victim_short), Some(victim_ieee));
    assert_eq!(host.short_to_ieee(0x5003), None);

    // 3. Even with permit join open, claiming a short address bound to a verified-TCLK victim is rejected.
    host.permit_join(120, 3_000);
    let upd_collide = UpdateDeviceCommand {
        device_ieee: unknown_ieee,
        device_short: victim_short,
        status: UpdateDeviceStatus::StandardSecuredRejoin,
    };
    let aps3 = encrypt_aps_cmd(2, 2, router_ieee, false, &router_key, &upd_collide.encode());
    let rx3 = build_nwk_rx(
        router_short,
        router_short,
        COORD_SHORT,
        router_ieee,
        None,
        NwkFrameType::Data,
        10,
        2,
        3,
        &aps3,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx3, 4_000).unwrap(),
        HostEvent::IgnoredMacFrame(FrameType::Data)
    );
    assert_eq!(host.short_to_ieee(victim_short), Some(victim_ieee));
}

#[test]
fn s11_3_tier2_lru_evicts_non_neighbor_non_tclk_devices_when_full() {
    let mut host = new_host();
    // Fill 255 slots with protected verified-TCLK devices and 1 slot with a passive non-neighbor non-TCLK device.
    let evictable_short = 0x4000u16;
    let evictable_ieee = 0x0015_8D00_0009_0000u64;
    host.import_backup_device(evictable_short, evictable_ieee, None);
    for i in 1..256usize {
        let short = 0x4000 + i as u16;
        let ieee = 0x0015_8D00_0009_0000u64 + i as u64;
        host.import_backup_device(short, ieee, Some([0x77u8; 16]));
    }

    // Receive a NWK frame from a 257th device while permit-join is open: Tier-2 LRU must
    // evict `evictable_ieee` and accept the new device!
    host.permit_join(60, 0);
    let new_short = 0x4FFFu16;
    let new_ieee = 0x0015_8D00_0009_9999u64;
    let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    aps.extend_from_slice(&[0x11, 1, 0x01]);
    let rx = build_nwk_rx(
        new_short,
        new_short,
        COORD_SHORT,
        new_ieee,
        None,
        NwkFrameType::Data,
        10,
        1,
        1,
        &aps,
    );
    assert!(
        matches!(
            host.handle_spinel_rx(&rx, 1_000),
            Ok(HostEvent::ZclFrame { .. })
        ),
        "Tier-2 LRU must evict non-neighbor non-TCLK device instead of failing with ReplayDetected"
    );
    assert_eq!(
        host.short_to_ieee(evictable_short),
        None,
        "evicted Tier-2 device must be cleaned from short_to_ieee"
    );
    assert_eq!(host.short_to_ieee(new_short), Some(new_ieee));
}

#[test]
fn s12_1_node_desc_req_passes_during_pending_fc_reset_without_reanchoring() {
    let mut host = new_host();
    let dev_short = 0x6101u16;
    let dev_ieee = 0x0015_8D00_0008_6101u64;
    let dev_tclk = [0x61u8; 16];
    let wk_router_short = 0x6199u16;
    let wk_router_ieee = 0x0015_8D00_0008_6199u64;

    host.import_backup_device(dev_short, dev_ieee, Some(dev_tclk));
    host.import_backup_device(wk_router_short, wk_router_ieee, None);

    // Advance dev's incoming_nwk_fc to 100.
    let mut zcl_init = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    zcl_init.extend_from_slice(&[0x11, 1, 0x01]);
    let rx_init = build_nwk_rx(
        dev_short,
        dev_short,
        COORD_SHORT,
        dev_ieee,
        None,
        NwkFrameType::Data,
        10,
        100,
        1,
        &zcl_init,
    );
    assert!(host.handle_spinel_rx(&rx_init, 1_000).is_ok());

    // Open permit join and arm pending_tc_rejoin_fc_reset via well-known-key router Update-Device.
    host.permit_join(120, 2_000);
    let upd = UpdateDeviceCommand {
        device_ieee: dev_ieee,
        device_short: dev_short,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let upd_aps = encrypt_aps_cmd(
        1,
        1,
        wk_router_ieee,
        false,
        &ZIGBEE_ALLIANCE_09_KEY,
        &upd.encode(),
    );
    let rx_upd = build_nwk_rx(
        wk_router_short,
        wk_router_short,
        COORD_SHORT,
        wk_router_ieee,
        None,
        NwkFrameType::Data,
        10,
        1,
        2,
        &upd_aps,
    );
    assert!(matches!(
        host.handle_spinel_rx(&rx_upd, 3_000).unwrap(),
        HostEvent::UpdateDevice { .. }
    ));
    let _ = host.tick(3_000);

    // Device sends read-only ZDO Node_Desc_req (0x0002) with reset nwk_fc = 1 (<= 100).
    let mut nd_aps = ApsHeader::zdo(ApsDeliveryMode::Unicast, ZDO_NODE_DESC_REQ, 2, false).encode();
    nd_aps.extend_from_slice(&build_node_desc_req(1, COORD_SHORT));
    let rx_nd = build_nwk_rx(
        dev_short,
        dev_short,
        COORD_SHORT,
        dev_ieee,
        None,
        NwkFrameType::Data,
        10,
        1,
        3,
        &nd_aps,
    );
    assert!(
        host.handle_spinel_rx(&rx_nd, 4_000).is_ok(),
        "ZDO Node_Desc_req must pass during open permit-join pending_tc_rejoin_fc_reset"
    );
    assert!(
        !host.tick(4_000).is_empty(),
        "Node_Desc_rsp should be emitted"
    );

    // Arbitrary ZCL frame with nwk_fc = 2 MUST still be rejected (incoming_nwk_fc was NOT re-anchored!).
    let mut zcl_low = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 3, false).encode();
    zcl_low.extend_from_slice(&[0x11, 2, 0x00]);
    let rx_low = build_nwk_rx(
        dev_short,
        dev_short,
        COORD_SHORT,
        dev_ieee,
        None,
        NwkFrameType::Data,
        10,
        2,
        4,
        &zcl_low,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_low, 5_000),
        Err(HostError::Nwk(NwkError::ReplayDetected))
    );
}

#[test]
fn s12_2_factory_reset_tclk_device_rejoin_with_new_short_completes_tclk() {
    let mut host = new_host();
    let old_short = 0x6201u16;
    let new_short = 0x6202u16;
    let dev_ieee = 0x0015_8D00_0008_6201u64;
    let old_tclk = [0x62u8; 16];
    let wk_router_short = 0x6299u16;
    let wk_router_ieee = 0x0015_8D00_0008_6299u64;

    host.import_backup_device(old_short, dev_ieee, Some(old_tclk));
    host.import_backup_device(wk_router_short, wk_router_ieee, None);

    // Advance dev's incoming_nwk_fc to 500 at old_short.
    let mut zcl_init = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, 1, false).encode();
    zcl_init.extend_from_slice(&[0x11, 1, 0x01]);
    let rx_init = build_nwk_rx(
        old_short,
        old_short,
        COORD_SHORT,
        dev_ieee,
        None,
        NwkFrameType::Data,
        10,
        500,
        1,
        &zcl_init,
    );
    assert!(host.handle_spinel_rx(&rx_init, 1_000).is_ok());

    // Open permit join; well-known-key router reports dev_ieee rejoined at `new_short`.
    host.permit_join(120, 2_000);
    let upd = UpdateDeviceCommand {
        device_ieee: dev_ieee,
        device_short: new_short,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let upd_aps = encrypt_aps_cmd(
        1,
        1,
        wk_router_ieee,
        false,
        &ZIGBEE_ALLIANCE_09_KEY,
        &upd.encode(),
    );
    let rx_upd = build_nwk_rx(
        wk_router_short,
        wk_router_short,
        COORD_SHORT,
        wk_router_ieee,
        None,
        NwkFrameType::Data,
        10,
        1,
        2,
        &upd_aps,
    );
    assert!(matches!(
        host.handle_spinel_rx(&rx_upd, 3_000).unwrap(),
        HostEvent::UpdateDevice { .. }
    ));
    let _ = host.tick(3_000);
    // Binding is still at old_short until TCLK is verified!
    assert_eq!(host.short_to_ieee(old_short), Some(dev_ieee));
    assert_eq!(host.short_to_ieee(new_short), None);

    // Device sends Request-Key encrypted with ZigBeeAlliance09 from `new_short` via `wk_router_short`.
    let req_cmd = RequestKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        partner_ieee: None,
    };
    let req_aps = encrypt_aps_cmd(
        10,
        1,
        dev_ieee,
        false,
        &ZIGBEE_ALLIANCE_09_KEY,
        &req_cmd.encode(),
    );
    let rx_req = build_nwk_rx(
        wk_router_short,
        new_short,
        COORD_SHORT,
        wk_router_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        10,
        2,
        3,
        &req_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_req, 4_000).unwrap(),
        HostEvent::TclkRequested {
            src_addr: new_short,
            device_ieee: dev_ieee,
        }
    );

    // Extract the new TCLK from the emitted Transport-Key(TCLK) frame (encrypted under KLK(ZigBeeAlliance09)).
    let tk_frames = host.tick(4_000);
    assert_eq!(tk_frames.len(), 1);
    let mac = parse_frame(decode_spinel_frame(&tk_frames[0]).unwrap().payload).unwrap();
    // Verify Transport-Key was routed via parent router `wk_router_short`!
    assert_eq!(mac.prefix.dst_addr, Addr::Short(wk_router_short));
    let aes_nwk = Aes128::new(&NWK_KEY);
    let mut nwk_plain = [0u8; MAX_PSDU_LEN];
    let (nwk_hdr, _, nwk_len) =
        decrypt_nwk_frame_into(mac.payload, &aes_nwk, None, &mut nwk_plain).unwrap();
    assert_eq!(nwk_hdr.dst_addr, new_short);
    let (aps_hdr, aps_len) = ApsHeader::parse(&nwk_plain[..nwk_len]).unwrap();
    assert!(aps_hdr.security);
    let klk = derive_key_load_key(&ZIGBEE_ALLIANCE_09_KEY);
    let mut aps_dec = [0u8; 64];
    let (_, dec_len) = zigbee_host::aps_zcl::decrypt_aps_command_payload_with_cipher_into(
        &nwk_plain[..nwk_len],
        aps_len,
        &Aes128::new(&klk),
        ZigbeeKeyType::KeyLoadKey,
        Some(COORD_IEEE),
        &mut aps_dec,
    )
    .unwrap();
    assert_eq!(aps_dec[0], 0x05); // APS_CMD_TRANSPORT_KEY
    assert_eq!(aps_dec[1], 0x04); // TC Link Key
    let mut new_tclk = [0u8; 16];
    new_tclk.copy_from_slice(&aps_dec[2..18]);
    assert_eq!(dec_len, 34);

    // Device sends unencrypted Verify-Key from `new_short` with NO `nwk_header.src_ieee`
    // and `aux.source_ieee = Some(wk_router_ieee)` (multi-hop via router).
    let verify_cmd = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: dev_ieee,
        initiator_hash: derive_key_verify_hash(&new_tclk),
    };
    let mut verify_aps = ApsHeader::command(11, false, false).encode();
    verify_aps.extend_from_slice(&verify_cmd.encode());
    let rx_verify = build_nwk_rx(
        wk_router_short,
        new_short,
        COORD_SHORT,
        wk_router_ieee,
        None,
        NwkFrameType::Data,
        10,
        3,
        4,
        &verify_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_verify, 5_000).unwrap(),
        HostEvent::TclkVerified {
            device_ieee: dev_ieee,
        }
    );
    // Short address binding MUST now be committed to `new_short`!
    assert_eq!(host.short_to_ieee(new_short), Some(dev_ieee));
    assert_eq!(host.short_to_ieee(old_short), None);
    let ck_frames = host.tick(5_000);
    assert!(!ck_frames.is_empty(), "Confirm-Key must be emitted");
}

#[test]
fn s12_3_sleepy_tclk_retry_defers_while_unexpired_in_indirect_queue() {
    let mut host = new_host();
    let sed_short = 0x7001u16;
    let sed_ieee = 0x0015_8D00_0008_7001u64;

    host.import_backup_device(sed_short, sed_ieee, None);
    assert!(host.mark_backup_end_device(sed_short, false));
    host.permit_join(120, 1_000);

    // SED sends Request-Key (ack_request = false so only Transport-Key(TCLK) is queued in indirect_tx_queue).
    let req_cmd = RequestKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        partner_ieee: None,
    };
    let req_aps = encrypt_aps_cmd(
        1,
        1,
        sed_ieee,
        false,
        &ZIGBEE_ALLIANCE_09_KEY,
        &req_cmd.encode(),
    );
    let rx_req = build_nwk_rx(
        sed_short,
        sed_short,
        COORD_SHORT,
        sed_ieee,
        None,
        NwkFrameType::Data,
        10,
        1,
        1,
        &req_aps,
    );
    assert_eq!(
        host.handle_spinel_rx(&rx_req, 1_000).unwrap(),
        HostEvent::TclkRequested {
            src_addr: sed_short,
            device_ieee: sed_ieee,
        }
    );
    let _ = host.tick(1_000);
    assert_eq!(host.indirect_tx_len(sed_ieee), 1);

    // Advance 3x TCLK_CMD_RETRY_INTERVAL_US (800ms -> 2.4s, well under 7.5s MAC persistence)
    // without the SED polling: retry MUST defer without pushing duplicate frames into indirect_tx_queue!
    for step in 1..=3 {
        let _ = host.tick(1_000 + step * 900_000);
        assert_eq!(
            host.indirect_tx_len(sed_ieee),
            1,
            "unpolled sleepy TCLK frame must not be duplicated in indirect_tx_queue at step {step}"
        );
    }
}
