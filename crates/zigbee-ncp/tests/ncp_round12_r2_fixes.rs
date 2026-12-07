//! Round 2 blind-audit regression tests for `zigbee-ncp` / `zigbee-host` / `zigbee-znp`:
//! - B9 #1 + S12 #1: `PendingAfConfirm` 15 s timeout, 64-entry overflow eviction (`BufferFull`),
//!   duplicate `(dst_addr, aps_counter)` resolution, and `StormShaper` supersede/purge confirm
//!   tracking (`Success` / `Failure`).
//! - S12 #5: `on_host_disconnect()` clears `pending_af_confirms`.
//! - S12 #2: `handle_form_network` sets `state_ttl_us(0)` and `AF_OPT_ACK_REQUEST` unicasts
//!   bypass the groupcast coalescing shortcut so real APS ACK / `ApsNoAck` is preserved.
//! - S12 #4: `mt_af.rs` pre-validates unicast payload size (`InvalidParam`) accounting for
//!   source-route relays, and `ZigbeeHost::tick` aborts unbuildable `BufferTooSmall` in-flight
//!   entries immediately instead of retrying for 4.5 s.
//! - B9 #2: `AF_DATA_REQUEST_EXT` rejects invalid `dst_addr_mode` with `UnsupportedMode`.
//! - B9 #3: `ZDO_EXT_ROUTE_DISC` checks `fc_persist_blocked` and flushes `MTORR` immediately.
//! - S12 #3: `ZDO_MGMT_NWK_UPDATE_REQ` (0xFE / 0xFF) persists `NV_NIB[109]` and marks snapshot dirty.
//! - B10 #3: `FfiNvStore::get_into` with empty slice short-circuits to `len()` without calling `get`.

use std::cell::Cell;
use std::rc::Rc;

use ieee802154_core::frame::parse_frame;
use ieee802154_core::spinel::{decode_spinel_frame, SpinelProp};
use zigbee_host::{
    decrypt_nwk_frame, ApsDeliveryMode, ApsHeader, NwkFrameType, ZigbeeHost, ZigbeeHostConfig,
    CLUSTER_COLOR_CONTROL, CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF, NWK_CMD_ROUTE_REQUEST,
    PROFILE_HA,
};
use zigbee_ncp::ncp::NV_ITEM_HOST_FC;
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::nv::{NV_NIB, NV_OSAL_SUB_ID, NV_PRECFGKEY, NV_SYS_ID_OSAL};
use zigbee_znp::{
    af_cmd, bdb_mode, zdo_cmd, AfDataRequest, AfDataRequestExt, AfDataRequestSrcRtg, AfRegisterReq,
    AppCnfBdbStartCommissioningReq, CodecError, InMemoryNvStore, MtFrame, MtFrameDecoder, MtSubsys,
    NvStore, UtilGetDeviceInfoRsp, ZdoSrcRtgInd, ZnpStatus,
};

const COORD_IEEE: u64 = 0x0012_4B00_26B4_2222;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
];
const TEST_TCLK_SEED: [u8; 32] = [0x5Au8; 32];
const PAN_ID: u16 = 0x1A62;

fn decode_znp(frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in frames {
        out.extend(dec.feed(raw));
    }
    out
}

fn form_ncp<N: NvStore>(ncp: &mut ZigbeeNcp<N>, now_us: u64) {
    let ep1 = AfRegisterReq {
        endpoint: 1,
        app_prof_id: PROFILE_HA,
        app_device_id: 0x0005,
        app_dev_ver: 0,
        latency_req: 0,
        in_clusters: vec![CLUSTER_ON_OFF, CLUSTER_LEVEL_CONTROL, CLUSTER_COLOR_CONTROL],
        out_clusters: vec![CLUSTER_ON_OFF, CLUSTER_LEVEL_CONTROL, CLUSTER_COLOR_CONTROL],
    };
    ncp.feed_znp_bytes(&ep1.to_frame().encode(), now_us);
    let form = AppCnfBdbStartCommissioningReq {
        mode: bdb_mode::NETWORK_FORMATION,
    };
    ncp.feed_znp_bytes(&form.to_frame().encode(), now_us + 1_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
}

fn new_formed_ncp() -> ZigbeeNcp<InMemoryNvStore> {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    ncp.set_ot_stream_raw_meta(false);
    form_ncp(&mut ncp, 1_000);
    // Drain initial Link Status broadcast so subsequent assertions see only test-driven TX.
    ncp.tick(50_000);
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();
    ncp
}

fn collect_af_confirms(frames: &[MtFrame]) -> Vec<(u8, u8, u8)> {
    frames
        .iter()
        .filter(|f| {
            f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM && f.payload.len() >= 3
        })
        .map(|f| (f.payload[0], f.payload[1], f.payload[2]))
        .collect()
}

#[test]
fn r2_b9_1_s12_1_superseded_in_flight_and_queued_resolve_pending_af_confirms() {
    let mut ncp = new_formed_ncp();

    // 1. Send an AF_OPT_ACK_REQUEST OnOff::On (fcf=0x11, disable_default_response=1) to 0x2001.
    //    It transmits immediately and enters `in_flight` + `pending_af_confirms` (trans_id = 1).
    let req1 = AfDataRequest {
        dst_addr: 0x2001,
        dst_endpoint: 1,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 1,
        options: 0x30, // AF_OPT_ACK_REQUEST | DISCV_ROUTE
        radius: 30,
        data: vec![0x11, 0x01, 0x01],
    };
    ncp.feed_znp_bytes(&req1.to_frame().encode(), 100_000);
    let confirms1 = collect_af_confirms(&decode_znp(&ncp.drain_znp_tx()));
    assert!(
        confirms1.is_empty(),
        "AF_OPT_ACK_REQUEST must defer AF_DATA_CONFIRM until ACK/supersede/timeout"
    );
    assert_eq!(ncp.drain_spinel_tx().len(), 1);

    // 2. Immediately supersede the in-flight OnOff command with OnOff::Off (trans_id = 2)
    //    within the 20 ms pacing window so trans_id=2 stays queued while trans_id=1 is superseded.
    let req2 = AfDataRequest {
        dst_addr: 0x2001,
        dst_endpoint: 1,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 2,
        options: 0x30,
        radius: 30,
        data: vec![0x11, 0x02, 0x00],
    };
    ncp.feed_znp_bytes(&req2.to_frame().encode(), 105_000);
    let confirms2 = collect_af_confirms(&decode_znp(&ncp.drain_znp_tx()));
    assert_eq!(
        confirms2,
        vec![(ZnpStatus::Success.as_u8(), 1, 1)],
        "superseded in-flight trans_id=1 must resolve immediately with Success"
    );

    // 3. Supersede queued trans_id=2 with trans_id=3 before pacing window opens.
    let req3 = AfDataRequest {
        dst_addr: 0x2001,
        dst_endpoint: 1,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 3,
        options: 0x30,
        radius: 30,
        data: vec![0x11, 0x03, 0x01],
    };
    ncp.feed_znp_bytes(&req3.to_frame().encode(), 110_000);
    let confirms3 = collect_af_confirms(&decode_znp(&ncp.drain_znp_tx()));
    assert_eq!(
        confirms3,
        vec![(ZnpStatus::Success.as_u8(), 1, 2)],
        "superseded queued trans_id=2 must resolve immediately with Success"
    );
}

#[test]
fn r2_b9_1_s12_1_pending_af_confirm_overflow_emits_buffer_full_and_timeout_emits_aps_no_ack() {
    let mut ncp = new_formed_ncp();

    // Fill 64 distinct pending_af_confirms (using non-coalesceable ReadAttributes global cmd 0x00
    // so none supersede each other) to different destinations within a single 1 ms burst so
    // only 1 transmits and 63 stay queued (total 64 pending_af_confirms).
    let mut now_us = 100_000u64;
    for i in 0u8..64 {
        let req = AfDataRequest {
            dst_addr: 0x3000 + u16::from(i),
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: i + 1,
            options: 0x30,
            radius: 30,
            data: vec![0x00, i, 0x00, 0x00, 0x00],
        };
        ncp.feed_znp_bytes(&req.to_frame().encode(), now_us);
        let confirms = collect_af_confirms(&decode_znp(&ncp.drain_znp_tx()));
        assert!(confirms.is_empty(), "entry {i} should remain pending");
        let _ = ncp.drain_spinel_tx();
        now_us += 100;
    }

    // 65th entry must evict oldest (trans_id = 1) with AF_DATA_CONFIRM(BufferFull).
    let req65 = AfDataRequest {
        dst_addr: 0x3099,
        dst_endpoint: 1,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 65,
        options: 0x30,
        radius: 30,
        data: vec![0x00, 65, 0x00, 0x00, 0x00],
    };
    ncp.feed_znp_bytes(&req65.to_frame().encode(), now_us);
    let confirms65 = collect_af_confirms(&decode_znp(&ncp.drain_znp_tx()));
    assert_eq!(
        confirms65,
        vec![(ZnpStatus::BufferFull.as_u8(), 1, 1)],
        "65th pending_af_confirm must evict oldest entry with BufferFull"
    );

    // Advance past 15 s timeout: remaining entries must expire with ApsNoAck.
    ncp.tick(now_us + 15_000_001);
    let expired = collect_af_confirms(&decode_znp(&ncp.drain_znp_tx()));
    assert!(
        expired
            .iter()
            .any(|&(st, _, tid)| st == ZnpStatus::ApsNoAck.as_u8() && tid == 65),
        "pending_af_confirm older than 15 s must expire with ApsNoAck"
    );
}

#[test]
fn r2_s12_5_on_host_disconnect_clears_pending_af_confirms() {
    let mut ncp = new_formed_ncp();

    let req = AfDataRequest {
        dst_addr: 0x2005,
        dst_endpoint: 1,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 42,
        options: 0x30,
        radius: 30,
        data: vec![0x00, 0x01, 0x00, 0x00, 0x00],
    };
    ncp.feed_znp_bytes(&req.to_frame().encode(), 100_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // Host disconnects -> pending_af_confirms must be cleared.
    ncp.on_host_disconnect();

    // Advancing past 15 s must NOT emit any stale AF_DATA_CONFIRM for trans_id=42.
    ncp.tick(20_000_000);
    let confirms = collect_af_confirms(&decode_znp(&ncp.drain_znp_tx()));
    assert!(
        confirms.is_empty(),
        "stale pending_af_confirms must not fire after on_host_disconnect: {confirms:?}"
    );
}

#[test]
fn r2_s12_2_state_ttl_zero_and_ack_request_bypasses_group_coalescing() {
    let mut ncp = new_formed_ncp();

    // 1. Verify handle_form_network disabled cached state dedup (state_ttl_us == 0):
    //    even after caching bulb 0x4101 as Off, an explicit OnOff::Off is NOT suppressed.
    ncp.host_mut().unwrap().update_light_state(0x4101, false);
    assert!(
        ncp.host_mut()
            .unwrap()
            .command_light_on_off(0x4101, false, 100_000),
        "explicit OnOff::Off must not be suppressed by cached state when state_ttl_us == 0"
    );
    ncp.tick(125_000);
    assert_eq!(
        ncp.drain_spinel_tx().len(),
        1,
        "non-deduped OnOff::Off must transmit over RF"
    );

    // Register a 2-bulb group.
    let bulbs = [0x4101u16, 0x4102];
    ncp.register_group(0x1234, bulbs);

    // 2. Send AF_OPT_ACK_REQUEST OnOff::Off to both grouped bulbs: MUST NOT be hijacked into
    //    the groupcast coalescer (must transmit unicast and defer AF_DATA_CONFIRM).
    for (i, &bulb) in bulbs.iter().enumerate() {
        let req = AfDataRequest {
            dst_addr: bulb,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 20 + i as u8,
            options: 0x30, // AF_OPT_ACK_REQUEST set
            radius: 30,
            data: vec![0x11, 0x10 + i as u8, 0x00],
        };
        ncp.feed_znp_bytes(&req.to_frame().encode(), 200_000 + (i as u64) * 25_000);
        let confirms = collect_af_confirms(&decode_znp(&ncp.drain_znp_tx()));
        assert!(
            confirms.is_empty(),
            "AF_OPT_ACK_REQUEST to grouped bulb {bulb:#06x} must not fabricate immediate Success"
        );
    }
    let tx = ncp.drain_spinel_tx();
    assert_eq!(
        tx.len(),
        2,
        "AF_OPT_ACK_REQUEST unicasts must transmit as individual unicasts, not wait in group coalescer"
    );
    for raw in &tx {
        let sp = decode_spinel_frame(raw).unwrap();
        let mac = parse_frame(sp.payload).unwrap();
        let nwk = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).unwrap();
        let (aps, _) = ApsHeader::parse(&nwk.payload).unwrap();
        assert_eq!(aps.delivery_mode, ApsDeliveryMode::Unicast);
        assert!(aps.ack_request);
    }
}

#[test]
fn r2_s12_4_oversized_unicast_rejected_in_mt_af_and_aborted_in_host() {
    let mut ncp = new_formed_ncp();

    // 1. Direct unicast: max_unicast_payload_len is 82 B (127 - 11 MAC - 8 NWK - 14 AuxSec - 4 MIC - 8 APS).
    //    With 4 source-route relays, overhead increases by 2 + 4*2 = 10 B -> max = 72 B.
    let req_too_big = AfDataRequestSrcRtg {
        dst_addr: 0x5001,
        dst_endpoint: 1,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 7,
        options: 0x30,
        radius: 30,
        relay_list: vec![0x1111, 0x1112, 0x1113, 0x1114],
        data: vec![0xAA; 73],
    };
    ncp.feed_znp_bytes(&req_too_big.to_frame().encode(), 100_000);
    let confirms = collect_af_confirms(&decode_znp(&ncp.drain_znp_tx()));
    assert_eq!(
        confirms,
        vec![(ZnpStatus::InvalidParam.as_u8(), 1, 7)],
        "oversized source-routed unicast must return InvalidParam immediately"
    );
    assert!(ncp.drain_spinel_tx().is_empty());

    // 2. Host-level defense-in-depth: if an in-flight unicast becomes oversized after a longer
    //    source route is later seeded, `ZigbeeHost::tick` aborts it immediately and reports
    //    `(dst_addr, aps_counter)` in `drain_aps_tx_failures()` without 4.5 s retry.
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, TEST_NWK_KEY, 15);
    cfg.compact_unicast_nonce = false;
    let mut host = ZigbeeHost::new(cfg);
    // 80 B fits direct (<= 82 B) but overflows with 4 relays (> 72 B).
    let cnt = host
        .enqueue_unicast_with_options(
            0x5002,
            1,
            1,
            CLUSTER_ON_OFF,
            PROFILE_HA,
            true,
            30,
            vec![0xBB; 80],
        )
        .unwrap();
    host.seed_source_route(0x5002, &[0x1111, 0x1112, 0x1113, 0x1114], 10_000);
    let frames = host.tick(20_000);
    assert!(frames.is_empty(), "oversized frame must not emit Spinel TX");
    assert_eq!(
        host.in_flight_count(),
        0,
        "oversized in-flight entry must be aborted immediately"
    );
    assert_eq!(host.drain_aps_tx_failures(), vec![(0x5002, cnt)]);
}

#[test]
fn r2_b9_2_af_data_request_ext_rejects_unsupported_dst_addr_mode() {
    let mut ncp = new_formed_ncp();

    for (i, &bad_mode) in [0x00u8, 0x04, 0x0E, 0x10, 0xFF].iter().enumerate() {
        let req = AfDataRequestExt {
            dst_addr_mode: bad_mode,
            dst_addr: [0x01, 0x20, 0, 0, 0, 0, 0, 0],
            dst_endpoint: 1,
            dst_pan_id: 0,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 50 + i as u8,
            options: 0x00,
            radius: 30,
            data: vec![0x11, 0x01, 0x01],
        };
        ncp.feed_znp_bytes(&req.to_frame().encode(), 100_000 + (i as u64) * 1_000);
        let confirms = collect_af_confirms(&decode_znp(&ncp.drain_znp_tx()));
        assert_eq!(
            confirms,
            vec![(ZnpStatus::UnsupportedMode.as_u8(), 1, 50 + i as u8)],
            "dst_addr_mode={bad_mode:#04x} must return UnsupportedMode"
        );
        assert!(ncp.drain_spinel_tx().is_empty());
    }
}

#[test]
fn r2_b9_3_zdo_ext_route_disc_flushes_mtorr_and_respects_fc_persist_blocked() {
    // 1. Normal operation: ZDO_EXT_ROUTE_DISC flushes MTORR into spinel_tx immediately.
    let mut ncp = new_formed_ncp();
    let req = MtFrame::sreq(
        MtSubsys::Zdo,
        zdo_cmd::EXT_ROUTE_DISC,
        vec![0x01, 0x20, 0x00, 30],
    );
    ncp.feed_znp_bytes(&req.encode(), 100_000);
    let znp_rsps = decode_znp(&ncp.drain_znp_tx());
    assert_eq!(znp_rsps.len(), 1);
    assert_eq!(znp_rsps[0].payload, vec![ZnpStatus::Success.as_u8()]);
    let spinel = ncp.drain_spinel_tx();
    assert_eq!(
        spinel.len(),
        1,
        "ZDO_EXT_ROUTE_DISC must flush MTORR immediately"
    );
    let sp = decode_spinel_frame(&spinel[0]).unwrap();
    assert_eq!(sp.prop, Some(SpinelProp::StreamRaw));
    let mac = parse_frame(sp.payload).unwrap();
    let nwk = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).unwrap();
    assert_eq!(nwk.header.frame_ctrl.frame_type, NwkFrameType::Command);
    assert_eq!(nwk.payload[0], NWK_CMD_ROUTE_REQUEST);

    // 2. When fc_persist_blocked is true, ZDO_EXT_ROUTE_DISC returns Failure and emits no MTORR.
    #[derive(Clone)]
    struct FailFcNv {
        inner: InMemoryNvStore,
        fail_fc: Rc<Cell<bool>>,
    }
    impl NvStore for FailFcNv {
        fn get(&self, s: u8, i: u16, sub: u16) -> Option<Vec<u8>> {
            self.inner.get(s, i, sub)
        }
        fn set(&mut self, s: u8, i: u16, sub: u16, v: &[u8]) {
            let _ = self.try_set(s, i, sub, v);
        }
        fn try_set(&mut self, s: u8, i: u16, sub: u16, v: &[u8]) -> bool {
            if self.fail_fc.get() && s == 0xFE && i == NV_ITEM_HOST_FC {
                return false;
            }
            self.inner.try_set(s, i, sub, v)
        }
        fn delete(&mut self, s: u8, i: u16, sub: u16) -> bool {
            self.inner.delete(s, i, sub)
        }
        fn len(&self, s: u8, i: u16, sub: u16) -> Option<usize> {
            self.inner.len(s, i, sub)
        }
    }

    let fail_fc = Rc::new(Cell::new(true));
    let mut inner = InMemoryNvStore::new();
    inner.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let nv = FailFcNv {
        inner,
        fail_fc: Rc::clone(&fail_fc),
    };
    let mut blocked_ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    blocked_ncp.set_ot_stream_raw_meta(false);
    form_ncp(&mut blocked_ncp, 1_000);

    blocked_ncp.feed_znp_bytes(&req.encode(), 200_000);
    let rsps = decode_znp(&blocked_ncp.drain_znp_tx());
    assert_eq!(rsps[0].payload, vec![ZnpStatus::Failure.as_u8()]);
    assert!(blocked_ncp.drain_spinel_tx().is_empty());
}

#[test]
fn r2_s12_3_zdo_mgmt_nwk_update_req_persists_nib_update_id_and_marks_snapshot_dirty() {
    let mut ncp = new_formed_ncp();
    let initial_nib = ncp
        .server()
        .nv()
        .get_osal(NV_NIB)
        .expect("NV_NIB must exist");
    assert_eq!(initial_nib.len(), 110);
    assert_eq!(initial_nib[109], 0);

    // Send ZDO_MGMT_NWK_UPDATE_REQ (MT 0x25 0x37) with scan_duration = 0xFE (channel change).
    let mut payload = Vec::new();
    payload.extend_from_slice(&0xFFFDu16.to_le_bytes()); // DstAddr
    payload.push(0x0F); // DstAddrMode = broadcast
    payload.extend_from_slice(&(1u32 << 20).to_le_bytes()); // ChannelMask (ch 20)
    payload.push(0xFE); // ScanDuration = 0xFE -> bumps nwkUpdateId
    payload.push(0x00); // ScanCount
    payload.extend_from_slice(&0x0000u16.to_le_bytes()); // NwkManagerAddr
    let req = MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_NWK_UPDATE_REQ, payload);
    ncp.feed_znp_bytes(&req.encode(), 100_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // NV_NIB[109] must be immediately updated to 1.
    let updated_nib = ncp
        .server()
        .nv()
        .get_osal(NV_NIB)
        .expect("NV_NIB must exist");
    assert_eq!(
        updated_nib[109], 1,
        "NV_NIB[109] must persist bumped nwkUpdateId"
    );

    // Advance 61 s so periodic dirty-snapshot flush persists the updated snapshot,
    // then verify a fresh boot from the same NV restores nwk_update_id == 1.
    ncp.tick(62_000_000);
    let _ = ncp.drain_spinel_tx();
    let persisted_nv = ncp.server().nv().clone();

    let mut rebooted = ZigbeeNcp::new(persisted_nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    rebooted.set_ot_stream_raw_meta(false);
    form_ncp(&mut rebooted, 1_000);
    assert_eq!(rebooted.host().unwrap().config().nwk_update_id, 1);
}

#[test]
fn r2_b9_4_znp_decoders_reject_truncated_u16_lists_without_overallocation() {
    // AfRegisterReq: in_count = 255 with 0 bytes remaining
    assert_eq!(
        AfRegisterReq::decode(&[1, 0x04, 0x01, 0x05, 0x00, 0, 0, 255]),
        Err(CodecError::Truncated)
    );
    // AfRegisterReq: in_count = 0, out_count = 255 with 0 bytes remaining
    assert_eq!(
        AfRegisterReq::decode(&[1, 0x04, 0x01, 0x05, 0x00, 0, 0, 0, 255]),
        Err(CodecError::Truncated)
    );
    // AfDataRequestSrcRtg: relay_count = 255 with 0 bytes remaining
    assert_eq!(
        AfDataRequestSrcRtg::decode(&[0x01, 0x20, 1, 1, 0x06, 0x00, 1, 0, 30, 255]),
        Err(CodecError::Truncated)
    );
    // ZdoSrcRtgInd: count = 255 with 0 bytes remaining
    assert_eq!(
        ZdoSrcRtgInd::decode(&[0x01, 0x20, 255]),
        Err(CodecError::Truncated)
    );
    // UtilGetDeviceInfoRsp: num_assoc = 255 with 0 bytes remaining
    assert_eq!(
        UtilGetDeviceInfoRsp::decode(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 7, 9, 255]),
        Err(CodecError::Truncated)
    );
}

#[cfg(feature = "ffi")]
#[test]
fn r2_b10_3_ffi_nv_get_into_empty_slice_short_circuits_to_len() {
    use core::ffi::c_void;
    use zigbee_ncp::ffi::{FfiNvStore, ZigbeeNcpNvVtable};

    struct Ctx {
        get_calls: Cell<usize>,
        len_calls: Cell<usize>,
    }

    unsafe extern "C" fn mock_get(
        ctx: *mut c_void,
        _sys: u8,
        _item: u16,
        _sub: u16,
        _out: *mut u8,
        _cap: usize,
    ) -> i32 {
        let c = &*(ctx as *const Ctx);
        c.get_calls.set(c.get_calls.get() + 1);
        -1
    }

    unsafe extern "C" fn mock_len(ctx: *mut c_void, _sys: u8, _item: u16, _sub: u16) -> i32 {
        let c = &*(ctx as *const Ctx);
        c.len_calls.set(c.len_calls.get() + 1);
        42
    }

    let ctx = Ctx {
        get_calls: Cell::new(0),
        len_calls: Cell::new(0),
    };
    let vtable = ZigbeeNcpNvVtable {
        ctx: (&ctx as *const Ctx) as *mut c_void,
        get: Some(mock_get),
        set: None,
        del: None,
        len: Some(mock_len),
    };
    let store = unsafe { FfiNvStore::new(vtable) };
    let res = store.get_into(NV_SYS_ID_OSAL, NV_NIB, NV_OSAL_SUB_ID, &mut []);
    assert_eq!(res, Some(42));
    assert_eq!(ctx.len_calls.get(), 1);
    assert_eq!(
        ctx.get_calls.get(),
        0,
        "get_into(&mut []) must short-circuit to len() without calling vtable.get"
    );
}
