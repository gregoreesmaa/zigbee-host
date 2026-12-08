//! Targeted regression tests for Round 17 consolidated audit fixes
//! (`Q4-1`, `S12-3`).

#![forbid(unsafe_code)]

use zigbee_host::aps_zcl::{
    build_zcl_on_off, build_zcl_read_attributes, OnOffCmd, CLUSTER_ON_OFF, PROFILE_HA,
    ZCL_ATTR_ON_OFF, ZCL_CMD_READ_ATTRIBUTES,
};
use zigbee_host::storm_shaper::{ScheduledTx, StormShaper, StormShaperConfig};
use zigbee_host::{ZigbeeHost, ZigbeeHostConfig};

const PAN_ID: u16 = 0x1A62;
const CHANNEL: u8 = 15;
const COORD_IEEE: u64 = 0x0012_4B00_1122_3344;
const NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];

fn make_host() -> ZigbeeHost {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.max_end_device_children = 16;
    cfg.tclk_rng_seed = Some([0x55u8; 32]);
    ZigbeeHost::new(cfg)
}

#[test]
fn r17_q4_1_queued_on_before_read_barrier_not_deduped_by_cached_off() {
    let mut cfg = StormShaperConfig::default();
    cfg.coalesce_window_us = 100_000;
    cfg.unicast_pacing_us = 10_000;
    cfg.state_ttl_us = 60_000_000;
    let mut shaper = StormShaper::new(cfg);

    let short = 0x1001;
    // Cached state is Off (fresh).
    shaper.confirm_light_state(short, false, 1_000);

    // Queue [On(DDR=1), ReadAttributes(OnOff)] so ReadAttributes forms a CLUSTER_ON_OFF barrier
    // protecting the earlier queued On(DDR=1) from cancellation.
    assert!(shaper.enqueue_unicast(
        short,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        build_zcl_on_off(1, OnOffCmd::On),
    ));
    assert!(shaper.enqueue_unicast(
        short,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        build_zcl_read_attributes(2, &[ZCL_ATTR_ON_OFF]),
    ));

    // Requesting Off MUST NOT be deduplicated against cached Off because the earlier queued
    // On(DDR=1) sits behind the ReadAttributes barrier and will still be transmitted.
    assert!(shaper.enqueue_light_on_off(short, false, 2_000));
    assert_eq!(
        shaper.stats().deduped_commands,
        0,
        "Q4-1: Off must not deduplicate when a barrier-protected On is queued"
    );

    // Drain past the coalesce window, pacing each unicast out and confirming APS ACKs.
    let mut emitted_cmds: Vec<(u8, u8)> = Vec::new();
    let mut now = 200_000u64;
    for _ in 0..8 {
        let out = shaper.tick(now);
        for tx in out {
            if let ScheduledTx::Unicast(u) = tx {
                assert_eq!(u.dst_addr, short);
                assert_eq!(u.cluster_id, CLUSTER_ON_OFF);
                // Record (zcl_fcf & 0x03, zcl_cmd_id)
                emitted_cmds.push((u.payload[0] & 0x03, u.payload[2]));
                shaper.on_aps_ack(u.dst_addr, u.aps_counter);
            }
        }
        now += 20_000;
    }

    assert_eq!(
        emitted_cmds,
        vec![
            (0x01, 0x01),                    // On (cluster-specific)
            (0x00, ZCL_CMD_READ_ATTRIBUTES), // ReadAttributes barrier (global)
            (0x01, 0x00),                    // Off enqueued after the barrier
        ],
        "Q4-1: expected [On, ReadAttributes, Off] in strict barrier order"
    );
}

#[test]
fn r17_q4_1_in_flight_on_with_queued_read_barrier_not_deduped_by_cached_off() {
    let mut cfg = StormShaperConfig::default();
    cfg.coalesce_window_us = 100_000;
    cfg.unicast_pacing_us = 10_000;
    cfg.state_ttl_us = 60_000_000;
    let mut shaper = StormShaper::new(cfg);

    let short = 0x1002;
    shaper.confirm_light_state(short, false, 1_000);

    // Put On(DDR=1) into in_flight.
    assert!(shaper.enqueue_unicast(
        short,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        build_zcl_on_off(1, OnOffCmd::On),
    ));
    let t0 = shaper.tick(10_000);
    assert_eq!(t0.len(), 1);
    let in_flight_aps = match &t0[0] {
        ScheduledTx::Unicast(u) => {
            assert_eq!(u.payload[2], 0x01); // On
            u.aps_counter
        }
        other => panic!("expected unicast On, got {other:?}"),
    };
    assert_eq!(shaper.in_flight_count(), 1);

    // Queue ReadAttributes(OnOff) barrier while On is in-flight.
    assert!(shaper.enqueue_unicast(
        short,
        1,
        1,
        CLUSTER_ON_OFF,
        PROFILE_HA,
        build_zcl_read_attributes(2, &[ZCL_ATTR_ON_OFF]),
    ));

    // Requesting Off MUST NOT be deduplicated against cached Off while On is in-flight.
    assert!(shaper.enqueue_light_on_off(short, false, 15_000));
    assert_eq!(
        shaper.stats().deduped_commands,
        0,
        "Q4-1: Off must not deduplicate when On is in-flight with a queued ReadAttributes barrier"
    );

    // ACK the in-flight On, then drain ReadAttributes and Off.
    shaper.on_aps_ack(short, in_flight_aps);
    let mut emitted_cmds: Vec<(u8, u8)> = Vec::new();
    let mut now = 200_000u64;
    for _ in 0..8 {
        let out = shaper.tick(now);
        for tx in out {
            if let ScheduledTx::Unicast(u) = tx {
                assert_eq!(u.dst_addr, short);
                assert_eq!(u.cluster_id, CLUSTER_ON_OFF);
                emitted_cmds.push((u.payload[0] & 0x03, u.payload[2]));
                shaper.on_aps_ack(u.dst_addr, u.aps_counter);
            }
        }
        now += 20_000;
    }

    assert_eq!(
        emitted_cmds,
        vec![
            (0x00, ZCL_CMD_READ_ATTRIBUTES), // ReadAttributes barrier
            (0x01, 0x00),                    // Off after barrier
        ],
        "Q4-1: expected [ReadAttributes, Off] after in-flight On completes"
    );
}

#[test]
fn r17_s12_3_cached_export_direct_end_device_entry_tracks_add_remove_and_short_update() {
    let mut host = make_host();

    let ieee_a = 0x0015_8D00_0000_0100u64;
    let ieee_b = 0x0015_8D00_0000_0200u64;
    let ieee_c = 0x0015_8D00_0000_0300u64;

    host.import_backup_device(0x1111, ieee_a, None);
    host.import_backup_device(0x2222, ieee_b, None);
    host.import_backup_device(0x3333, ieee_c, None);

    // Initially no direct end-device children.
    assert_eq!(host.export_direct_end_device_entry(0), None);

    // Mark A (sleepy) and C (rx_on_when_idle) as direct end devices; B remains non-child.
    assert!(host.mark_backup_end_device(0x1111, false));
    assert!(host.mark_backup_end_device(0x3333, true));
    assert_eq!(
        host.export_direct_end_device_entry(0),
        Some((0x1111, 0, false))
    );
    assert_eq!(
        host.export_direct_end_device_entry(1),
        Some((0x3333, 2, true))
    );
    assert_eq!(host.export_direct_end_device_entry(2), None);

    // Addition: mark B (sleepy) as a direct end device -> cache invalidates and inserts B at index 1.
    assert!(host.mark_backup_end_device(0x2222, false));
    assert_eq!(
        host.export_direct_end_device_entry(0),
        Some((0x1111, 0, false))
    );
    assert_eq!(
        host.export_direct_end_device_entry(1),
        Some((0x2222, 1, false))
    );
    assert_eq!(
        host.export_direct_end_device_entry(2),
        Some((0x3333, 2, true))
    );
    assert_eq!(host.export_direct_end_device_entry(3), None);

    // Short-address update for A (`0x1111` -> `0x4444`) -> cache invalidates and reflects new short.
    host.import_backup_device(0x4444, ieee_a, None);
    assert!(host.mark_backup_end_device(0x4444, false));
    assert_eq!(
        host.export_direct_end_device_entry(0),
        Some((0x4444, 0, false))
    );
    assert_eq!(
        host.export_direct_end_device_entry(1),
        Some((0x2222, 1, false))
    );
    assert_eq!(
        host.export_direct_end_device_entry(2),
        Some((0x3333, 2, true))
    );

    // Removal: rebase restored children at t=1s, then advance past default 15,360s timeout
    // so child aging calls `remove_end_device_child` -> cache invalidates and returns None.
    let _ = host.tick_with(1_000_000, |_| {});
    let _ = host.tick_with(20_000_000_000, |_| {});
    assert_eq!(host.export_direct_end_device_entry(0), None);
}
