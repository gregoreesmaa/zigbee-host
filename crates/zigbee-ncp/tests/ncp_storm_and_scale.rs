//! Storm & scale integration tests for `zigbee-ncp` (`ZnpServer` <-> `ZigbeeHost`).
//!
//! Fast, deterministic tests exercising:
//! 1. 20-bulb `AF_DATA_REQUEST_EXT` burst with monotonic NWK frame counters.
//! 2. Permit-join lifecycle (auto-expiry via `tick()` + explicit close with `duration = 0`).
//! 3. 50-router Link Status scale check (Top-20 bounded, strictly ascending).
//! 4. Sustained 200-iteration mixed Spinel RX + ZNP TX + `tick()` churn.

use std::collections::BTreeSet;

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{build_zcl_on_off, parse_zcl_on_off, ZDO_DEVICE_ANNCE};
use zigbee_host::{
    build_link_status_cmd, decrypt_nwk_frame, encrypt_nwk_frame, parse_link_status_cmd,
    ApsDeliveryMode, ApsHeader, DeviceAnnce, LinkStatusEntry, NwkAuxSecHeader, NwkFrameControl,
    NwkFrameType, NwkHeader, OnOffCmd, CLUSTER_ON_OFF, LINK_STATUS_JITTER_US,
    LINK_STATUS_MAX_ENTRIES, LINK_STATUS_PERIOD_US, NWK_CMD_LINK_STATUS, NWK_CMD_ROUTE_RECORD,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    af_cmd, bdb_mode, sys_cmd, zdo_cmd, AfDataConfirm, AfDataRequestExt, AfIncomingMsg,
    AfRegisterReq, AppCnfBdbSetChannelReq, AppCnfBdbStartCommissioningReq, InMemoryNvStore,
    MtCmdType, MtFrame, MtFrameDecoder, MtSubsys, SysOsalNvWriteReq, SysSetTxPowerReq,
    ZdoMgmtPermitJoinReq, ZdoPermitJoinInd, ZdoSrcRtgInd, ZnpStatus, NV_PRECFGKEY,
};

const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
];
const TEST_TCLK_SEED: [u8; 32] = [0x5A; 32];
const MAC_CMD_BEACON_REQUEST: u8 = 0x07;
const NWK_BROADCAST_ROUTERS: u16 = 0xFFFC;

fn decode_znp_frames(raw_frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in raw_frames {
        out.extend(dec.feed(raw));
    }
    out
}

fn wrap_spinel_rx_psdu(psdu: &[u8]) -> Vec<u8> {
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: psdu,
    };
    let mut raw = vec![0u8; psdu.len() + 16];
    let len = encode_spinel_frame(&sp, &mut raw).unwrap();
    raw.truncate(len);
    raw
}

fn build_beacon_request_spinel(seq: u8) -> Vec<u8> {
    let builder = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::MacCommand,
            security_enabled: false,
            frame_pending: false,
            ack_request: false,
            pan_id_compression: false,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2003,
            src_addr_mode: AddrMode::None,
        },
        seq_num: Some(seq),
        dst_pan_id: Some(0xFFFF),
        dst_addr: Addr::Short(0xFFFF),
        src_pan_id: None,
        src_addr: Addr::None,
        aux_security: None,
        header_ies: &[],
        payload: &[MAC_CMD_BEACON_REQUEST],
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&builder, &mut psdu).unwrap();
    wrap_spinel_rx_psdu(&psdu[..len])
}

#[allow(clippy::too_many_arguments)]
fn build_encrypted_device_spinel(
    pan_id: u16,
    src_short: u16,
    src_ieee: u64,
    dst_short: u16,
    mac_seq: u8,
    nwk_seq: u8,
    frame_counter: u32,
    nwk_frame_type: NwkFrameType,
    payload: &[u8],
) -> Vec<u8> {
    let nwk_fcf = if nwk_frame_type == NwkFrameType::Command {
        NwkFrameControl::command_secured()
    } else {
        NwkFrameControl::data_secured()
    };
    let nwk_hdr = NwkHeader {
        frame_ctrl: nwk_fcf,
        dst_addr: dst_short,
        src_addr: src_short,
        radius: 10,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(frame_counter, src_ieee, 0);
    let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, payload, &TEST_NWK_KEY).unwrap();

    let mac_dst = if dst_short >= 0xFFF8 {
        0xFFFF
    } else {
        dst_short
    };
    let mac_builder = FrameBuilder {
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
        seq_num: Some(mac_seq),
        dst_pan_id: Some(pan_id),
        dst_addr: Addr::Short(mac_dst),
        src_pan_id: None,
        src_addr: Addr::Short(src_short),
        aux_security: None,
        header_ies: &[],
        payload: &enc_nwk,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&mac_builder, &mut psdu).unwrap();
    wrap_spinel_rx_psdu(&psdu[..len])
}

/// Boot an NCP, register EP 1, configure channel 15 + `TEST_NWK_KEY`, and form the network.
fn boot_and_form_network(ncp: &mut ZigbeeNcp<InMemoryNvStore>) {
    ncp.feed_znp_bytes(
        &SysOsalNvWriteReq {
            id: NV_PRECFGKEY,
            offset: 0,
            value: TEST_NWK_KEY.to_vec(),
        }
        .to_frame()
        .encode(),
        1_000,
    );
    ncp.feed_znp_bytes(
        &AfRegisterReq {
            endpoint: 1,
            app_prof_id: 0x0104,
            app_device_id: 0x0005,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![0x0000, 0x0006],
            out_clusters: vec![0x0019],
        }
        .to_frame()
        .encode(),
        2_000,
    );
    ncp.feed_znp_bytes(
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << 15,
        }
        .to_frame()
        .encode(),
        3_000,
    );
    ncp.feed_znp_bytes(
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame()
        .encode(),
        4_000,
    );

    assert!(ncp.host().is_some(), "network must be formed");
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
}

#[test]
fn twenty_bulb_af_burst_yields_confirms_and_monotonic_nwk_frame_counters() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    boot_and_form_network(&mut ncp);

    // Send 20 back-to-back ZCL On/Off commands over ZNP AF_DATA_REQUEST_EXT.
    const BULB_COUNT: usize = 20;
    let mut now_us: u64 = 100_000;
    let mut all_spinel_raw: Vec<Vec<u8>> = Vec::new();

    for i in 0..BULB_COUNT {
        let short_addr = 0x2001u16 + (i as u16);
        let trans_id = (i as u8) + 1;
        let cmd = if i.is_multiple_of(2) {
            OnOffCmd::On
        } else {
            OnOffCmd::Off
        };
        let zcl = build_zcl_on_off(trans_id, cmd);
        let mut dst_addr = [0u8; 8];
        dst_addr[0..2].copy_from_slice(&short_addr.to_le_bytes());

        let req = AfDataRequestExt {
            dst_addr_mode: 0x02,
            dst_addr,
            dst_endpoint: 1,
            dst_pan_id: 0x0000,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id,
            options: 0x20, // discover route (no AF_ACK_REQUEST -> immediate confirm)
            radius: 30,
            data: zcl,
        };

        // Feed back-to-back with 1 ms spacing (inside StormShaper 20 ms unicast pacing window).
        now_us += 1_000;
        ncp.feed_znp_bytes(&req.to_frame().encode(), now_us);

        let znp_out = decode_znp_frames(&ncp.drain_znp_tx());
        let cnf_frame = znp_out
            .iter()
            .find(|f| {
                f.cmd_type == MtCmdType::Areq
                    && f.subsys == MtSubsys::Af
                    && f.cmd1 == af_cmd::DATA_CONFIRM
            })
            .expect("missing AF_DATA_CONFIRM for bulb command");
        let cnf = AfDataConfirm::decode(&cnf_frame.payload).unwrap();
        assert_eq!(cnf.status, ZnpStatus::Success.as_u8());
        assert_eq!(cnf.endpoint, 1);
        assert_eq!(cnf.trans_id, trans_id);

        all_spinel_raw.extend(ncp.drain_spinel_tx());
    }

    // Advance tick() in 25 ms steps so StormShaper drains all 20 paced unicasts
    // (before the 1,500 ms APS retry timeout fires on earlier frames).
    for _ in 0..BULB_COUNT {
        now_us += 25_000;
        ncp.tick(now_us);
        all_spinel_raw.extend(ncp.drain_spinel_tx());
    }

    let mut seen_bulbs = BTreeSet::new();
    let mut last_fc: Option<u32> = None;

    for raw in &all_spinel_raw {
        let sp = decode_spinel_frame(raw).expect("valid Spinel frame");
        assert_eq!(sp.header.iid, Iid::Zigbee);
        assert_eq!(sp.cmd, SpinelCmd::PropValueSet);
        assert_eq!(sp.prop, Some(SpinelProp::StreamRaw));

        let mac = parse_frame(sp.payload).expect("valid IEEE 802.15.4 PSDU");
        let nwk = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None)
            .expect("valid AES-CCM* encrypted NWK frame");
        let fc = nwk
            .aux_sec
            .expect("NWK auxiliary security header present")
            .frame_counter;
        if let Some(prev) = last_fc {
            assert!(
                fc > prev,
                "NWK frame counter must be strictly monotonic: prev={prev}, curr={fc}"
            );
        }
        last_fc = Some(fc);

        if nwk.header.frame_ctrl.frame_type == NwkFrameType::Data
            && (0x2001..=0x2014).contains(&nwk.header.dst_addr)
        {
            let idx = (nwk.header.dst_addr - 0x2001) as usize;
            let expected_cmd = if idx.is_multiple_of(2) {
                OnOffCmd::On
            } else {
                OnOffCmd::Off
            };
            let (aps, aps_len) = ApsHeader::parse(&nwk.payload).expect("valid APS header");
            assert_eq!(aps.cluster_id, Some(CLUSTER_ON_OFF));
            assert_eq!(aps.dst_endpoint, Some(1));
            let (_, parsed_cmd) =
                parse_zcl_on_off(&nwk.payload[aps_len..]).expect("valid ZCL On/Off");
            assert_eq!(parsed_cmd, expected_cmd);
            seen_bulbs.insert(nwk.header.dst_addr);
        }
    }

    assert_eq!(
        seen_bulbs.len(),
        BULB_COUNT,
        "all 20 bulbs must receive an encrypted Spinel IID 1 On/Off frame"
    );
}

#[test]
fn permit_join_lifecycle_auto_expiry_and_explicit_close() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    boot_and_form_network(&mut ncp);

    // --- Phase 1: Open for 60 s and verify auto-close after 60 s ---
    let open_ts: u64 = 100_000;
    ncp.feed_znp_bytes(
        &ZdoMgmtPermitJoinReq {
            addr_mode: 0x0F,
            dst_addr: NWK_BROADCAST_ROUTERS,
            duration: 60,
            tc_significance: 0x01,
        }
        .to_frame()
        .encode(),
        open_ts,
    );

    let open_znp = decode_znp_frames(&ncp.drain_znp_tx());
    let pj_open = open_znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::PERMIT_JOIN_IND)
        .expect("missing ZDO_PERMIT_JOIN_IND(60)");
    assert_eq!(
        ZdoPermitJoinInd::decode(&pj_open.payload).unwrap().duration,
        60
    );
    assert!(
        !ncp.drain_spinel_tx().is_empty(),
        "expected Mgmt_Permit_Joining_req broadcast on Spinel IID 1"
    );
    assert!(ncp.host().unwrap().is_permit_join_open(open_ts));

    // Tick midway (30 s) and just before expiry (59 s): still open, no close IND.
    for delta_us in [30_000_000u64, 59_000_000u64] {
        let t = open_ts + delta_us;
        ncp.tick(t);
        assert!(ncp.host().unwrap().is_permit_join_open(t));
        let znp = decode_znp_frames(&ncp.drain_znp_tx());
        assert!(
            !znp.iter()
                .any(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::PERMIT_JOIN_IND),
            "permit join must not close prematurely at +{delta_us} us"
        );
        let _ = ncp.drain_spinel_tx();
    }

    // Advance past 60 s -> auto-closes and emits ZDO_PERMIT_JOIN_IND(0).
    let expired_ts = open_ts + 61_000_000;
    ncp.tick(expired_ts);
    assert!(!ncp.host().unwrap().is_permit_join_open(expired_ts));
    let exp_znp = decode_znp_frames(&ncp.drain_znp_tx());
    let pj_closed = exp_znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::PERMIT_JOIN_IND)
        .expect("missing ZDO_PERMIT_JOIN_IND(0) on auto-expiry");
    assert_eq!(
        ZdoPermitJoinInd::decode(&pj_closed.payload)
            .unwrap()
            .duration,
        0
    );
    let _ = ncp.drain_spinel_tx();

    // Subsequent tick must NOT emit a duplicate ZDO_PERMIT_JOIN_IND(0).
    ncp.tick(expired_ts + 1_000_000);
    let dup_znp = decode_znp_frames(&ncp.drain_znp_tx());
    assert!(
        !dup_znp
            .iter()
            .any(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::PERMIT_JOIN_IND),
        "must not emit duplicate ZDO_PERMIT_JOIN_IND(0)"
    );
    let _ = ncp.drain_spinel_tx();

    // --- Phase 2: Explicit close with duration = 0 ---
    let reopen_ts = expired_ts + 5_000_000;
    ncp.feed_znp_bytes(
        &ZdoMgmtPermitJoinReq {
            addr_mode: 0x0F,
            dst_addr: NWK_BROADCAST_ROUTERS,
            duration: 60,
            tc_significance: 0x01,
        }
        .to_frame()
        .encode(),
        reopen_ts,
    );
    let reopen_znp = decode_znp_frames(&ncp.drain_znp_tx());
    let pj_reopen = reopen_znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::PERMIT_JOIN_IND)
        .expect("missing ZDO_PERMIT_JOIN_IND(60) on reopen");
    assert_eq!(
        ZdoPermitJoinInd::decode(&pj_reopen.payload)
            .unwrap()
            .duration,
        60
    );
    assert!(ncp.host().unwrap().is_permit_join_open(reopen_ts));
    let _ = ncp.drain_spinel_tx();

    let close_ts = reopen_ts + 5_000_000;
    ncp.feed_znp_bytes(
        &ZdoMgmtPermitJoinReq {
            addr_mode: 0x0F,
            dst_addr: NWK_BROADCAST_ROUTERS,
            duration: 0,
            tc_significance: 0x01,
        }
        .to_frame()
        .encode(),
        close_ts,
    );
    let close_znp = decode_znp_frames(&ncp.drain_znp_tx());
    let pj_explicit = close_znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::PERMIT_JOIN_IND)
        .expect("missing ZDO_PERMIT_JOIN_IND(0) on explicit close");
    assert_eq!(
        ZdoPermitJoinInd::decode(&pj_explicit.payload)
            .unwrap()
            .duration,
        0
    );
    assert!(!ncp.host().unwrap().is_permit_join_open(close_ts));
    let _ = ncp.drain_spinel_tx();

    // Ticking past the original 60 s window must NOT emit another ZDO_PERMIT_JOIN_IND(0).
    ncp.tick(reopen_ts + 65_000_000);
    let after_close_znp = decode_znp_frames(&ncp.drain_znp_tx());
    assert!(
        !after_close_znp
            .iter()
            .any(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::PERMIT_JOIN_IND),
        "explicitly closed permit join must not emit a second ZDO_PERMIT_JOIN_IND(0)"
    );
}

#[test]
fn fifty_router_link_status_scale_is_valid_bounded_and_sorted() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    boot_and_form_network(&mut ncp);
    let pan_id = ncp.server().pan_id();

    // Prime the initial Link Status timestamp at t = 100 ms.
    let base_ts: u64 = 100_000;
    ncp.tick(base_ts);
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();

    // Populate 50 FFD routers in scrambled short-address order via Device_annce +
    // incoming NWK Link Status frames.
    const ROUTER_COUNT: usize = 50;
    let mut router_addrs: Vec<u16> = Vec::with_capacity(ROUTER_COUNT);
    let mut now_us = base_ts + 10_000;

    for i in 0..ROUTER_COUNT {
        // Scramble addresses deterministically across 0x1001..=0x1032.
        let scrambled = ((i * 17 + 13) % ROUTER_COUNT) as u16;
        let short_addr = 0x1001 + scrambled;
        let ieee_addr = 0x0015_8D00_0001_0000 + u64::from(short_addr);
        router_addrs.push(short_addr);
        ncp.host_mut()
            .expect("host active")
            .import_backup_device(short_addr, ieee_addr, None);

        // 1. Encrypted ZDO Device_annce (FFD router capability 0x8E) registers the router.
        let annce = DeviceAnnce {
            tsn: (i as u8).wrapping_add(1),
            nwk_addr: short_addr,
            ieee_addr,
            capability: 0x8E,
        };
        let mut annce_aps = ApsHeader::zdo(
            ApsDeliveryMode::Broadcast,
            ZDO_DEVICE_ANNCE,
            (i as u8).wrapping_add(1),
            false,
        )
        .encode();
        annce_aps.extend_from_slice(&annce.encode());
        let annce_rx = build_encrypted_device_spinel(
            pan_id,
            short_addr,
            ieee_addr,
            0xFFFD,
            (i as u8).wrapping_add(1),
            (i as u8).wrapping_add(1),
            1,
            NwkFrameType::Data,
            &annce_aps,
        );
        ncp.feed_spinel_frame(&annce_rx, now_us).unwrap();

        // 2. Incoming NWK Link Status from this router reporting its link to coordinator.
        let ls_payload = build_link_status_cmd(
            &[LinkStatusEntry {
                neighbor_addr: 0x0000,
                incoming_cost: ((i % 5) + 1) as u8,
                outgoing_cost: 1,
            }],
            true,
            true,
        );
        let ls_rx = build_encrypted_device_spinel(
            pan_id,
            short_addr,
            ieee_addr,
            NWK_BROADCAST_ROUTERS,
            (i as u8).wrapping_add(100),
            (i as u8).wrapping_add(100),
            2,
            NwkFrameType::Command,
            &ls_payload,
        );
        now_us += 1_000;
        ncp.feed_spinel_frame(&ls_rx, now_us).unwrap();
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();
    }

    assert_eq!(
        ncp.host().unwrap().neighbors().len(),
        ROUTER_COUNT,
        "neighbor table must contain all 50 simulated FFD routers"
    );

    // Flush the one-shot post-boot MTORR (+2 s) so it doesn't share the 15 s Link Status tick.
    ncp.tick(base_ts + 2_500_000);
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();

    // Advance tick() past the 15 s ± 1 s jittered periodic Link Status interval.
    let ls_tick_ts = base_ts + LINK_STATUS_PERIOD_US + LINK_STATUS_JITTER_US + 1_000;
    ncp.tick(ls_tick_ts);
    let spinel_out = ncp.drain_spinel_tx();
    assert!(
        !spinel_out.is_empty(),
        "expected periodic Link Status frame after 15 s"
    );

    let router_set: BTreeSet<u16> = router_addrs.into_iter().collect();
    let mut found_link_status = false;

    for raw in &spinel_out {
        let sp = decode_spinel_frame(raw).unwrap();
        assert_eq!(sp.header.iid, Iid::Zigbee);
        assert_eq!(sp.prop, Some(SpinelProp::StreamRaw));
        let mac = parse_frame(sp.payload).unwrap();
        let nwk = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None).unwrap();
        if nwk.header.frame_ctrl.frame_type == NwkFrameType::Command
            && nwk.payload.first() == Some(&NWK_CMD_LINK_STATUS)
        {
            found_link_status = true;
            assert_eq!(nwk.header.dst_addr, NWK_BROADCAST_ROUTERS);
            assert_eq!(nwk.header.radius, 1, "Link Status must use NWK radius = 1");

            let (first, last, entries) =
                parse_link_status_cmd(&nwk.payload).expect("valid Link Status payload");
            assert!(
                first && last,
                "single-frame Link Status must set first+last"
            );
            assert!(
                entries.len() <= LINK_STATUS_MAX_ENTRIES,
                "Link Status must be bounded to <= {LINK_STATUS_MAX_ENTRIES} entries, got {}",
                entries.len()
            );
            assert_eq!(
                entries.len(),
                LINK_STATUS_MAX_ENTRIES,
                "with 50 routers present, Link Status should report top {LINK_STATUS_MAX_ENTRIES}"
            );
            for w in entries.windows(2) {
                assert!(
                    w[0].neighbor_addr < w[1].neighbor_addr,
                    "Link Status entries must be strictly sorted ascending: {:#06x} >= {:#06x}",
                    w[0].neighbor_addr,
                    w[1].neighbor_addr
                );
            }
            for e in &entries {
                assert!(
                    router_set.contains(&e.neighbor_addr),
                    "unexpected neighbor {:#06x} in Link Status",
                    e.neighbor_addr
                );
            }
        }
    }

    assert!(
        found_link_status,
        "periodic Link Status NWK command was not emitted on 15 s tick"
    );
}

#[test]
fn sustained_mixed_spinel_rx_and_znp_tx_churn_200_iterations() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    boot_and_form_network(&mut ncp);
    let pan_id = ncp.server().pan_id();

    let mut now_us: u64 = 100_000;
    let mut znp_frames_total: usize = 0;
    let mut spinel_frames_total: usize = 0;
    let mut af_confirms_total: usize = 0;
    let mut af_incoming_total: usize = 0;
    let mut src_rtg_total: usize = 0;

    // Track per-device NWK frame counters for 8 simulated peers so replay protection passes.
    let mut peer_fc = [0u32; 8];
    let mut relay_fc = 0u32;
    let relay_short = 0x1000u16;
    let relay_ieee = 0x0015_8D00_0001_1000u64;
    if let Some(h) = ncp.host_mut() {
        h.import_backup_device(relay_short, relay_ieee, None);
        for peer_idx in 0..8usize {
            let peer_short = 0x4001u16 + (peer_idx as u16);
            let peer_ieee = 0x0015_8D00_0002_0000 + u64::from(peer_short);
            h.import_backup_device(peer_short, peer_ieee, None);
        }
    }

    for iter in 0..200usize {
        now_us += 25_000; // 25 ms per iteration (5 seconds total simulated time)

        // 1. Outbound ZNP command (alternating AF unicast, SYS_PING, TX power, permit join).
        match iter % 4 {
            0 | 1 => {
                let target_short = 0x3001u16 + ((iter % 10) as u16);
                let trans_id = (iter as u8).wrapping_add(1);
                let mut dst_addr = [0u8; 8];
                dst_addr[0..2].copy_from_slice(&target_short.to_le_bytes());
                let req = AfDataRequestExt {
                    dst_addr_mode: 0x02,
                    dst_addr,
                    dst_endpoint: 1,
                    dst_pan_id: 0x0000,
                    src_endpoint: 1,
                    cluster_id: CLUSTER_ON_OFF,
                    trans_id,
                    options: 0x20, // discover route (no AF_ACK_REQUEST -> immediate confirm)
                    radius: 30,
                    data: build_zcl_on_off(trans_id, OnOffCmd::Toggle),
                };
                ncp.feed_znp_bytes(&req.to_frame().encode(), now_us);
            }
            2 => {
                ncp.feed_znp_bytes(
                    &MtFrame::sreq(MtSubsys::Sys, sys_cmd::PING, vec![]).encode(),
                    now_us,
                );
            }
            _ => {
                let dbm = ((iter % 15) as i8) + 1;
                ncp.feed_znp_bytes(
                    &SysSetTxPowerReq { tx_power: dbm }.to_frame().encode(),
                    now_us,
                );
            }
        }

        // 2. Inbound Spinel RX frame (alternating ZCL data, Route Record, Link Status, Beacon Req).
        let peer_idx = iter % 8;
        let peer_short = 0x4001u16 + (peer_idx as u16);
        let peer_ieee = 0x0015_8D00_0002_0000 + u64::from(peer_short);
        peer_fc[peer_idx] += 1;
        let fc = peer_fc[peer_idx];
        let seq = (iter as u8).wrapping_add(1);

        let rx_spinel = match iter % 4 {
            0 => {
                let mut aps = ApsHeader::unicast_ha(1, 1, CLUSTER_ON_OFF, seq, false).encode();
                aps.extend_from_slice(&[0x18, seq, 0x0B, 0x02, 0x00]); // ZCL DefaultResponse
                build_encrypted_device_spinel(
                    pan_id,
                    peer_short,
                    peer_ieee,
                    0x0000,
                    seq,
                    seq,
                    fc,
                    NwkFrameType::Data,
                    &aps,
                )
            }
            1 => {
                // 1-hop Route Record for bound peer forwarded by bound relay 0x1000.
                relay_fc += 1;
                let rr = [NWK_CMD_ROUTE_RECORD, 1, 0x00, 0x10];
                let nwk_hdr = NwkHeader {
                    frame_ctrl: NwkFrameControl::command_secured(),
                    dst_addr: 0x0000,
                    src_addr: peer_short,
                    radius: 5,
                    seq_num: seq,
                    dst_ieee: None,
                    src_ieee: None,
                    multicast_ctrl: None,
                    source_route: None,
                };
                let aux = NwkAuxSecHeader::network_key(relay_fc, relay_ieee, 0);
                let nwk_enc = encrypt_nwk_frame(&nwk_hdr, &aux, &rr, &TEST_NWK_KEY).unwrap();
                let mut psdu = [0u8; MAX_PSDU_LEN];
                let psdu_len = build_frame(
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
                        seq_num: Some(seq),
                        dst_pan_id: Some(pan_id),
                        dst_addr: Addr::Short(0x0000),
                        src_pan_id: None,
                        src_addr: Addr::Short(relay_short),
                        aux_security: None,
                        header_ies: &[],
                        payload: &nwk_enc,
                    },
                    &mut psdu,
                )
                .unwrap();
                let sp = SpinelFrame {
                    header: SpinelHeader::new(Iid::Zigbee, 0),
                    cmd: SpinelCmd::PropValueIs,
                    prop: Some(SpinelProp::StreamRaw),
                    payload: &psdu[..psdu_len],
                };
                let mut out = vec![0u8; psdu_len + 16];
                let n = encode_spinel_frame(&sp, &mut out).unwrap();
                out.truncate(n);
                out
            }
            2 => {
                let ls = build_link_status_cmd(
                    &[LinkStatusEntry {
                        neighbor_addr: 0x0000,
                        incoming_cost: 1,
                        outgoing_cost: 1,
                    }],
                    true,
                    true,
                );
                build_encrypted_device_spinel(
                    pan_id,
                    peer_short,
                    peer_ieee,
                    NWK_BROADCAST_ROUTERS,
                    seq,
                    seq,
                    fc,
                    NwkFrameType::Command,
                    &ls,
                )
            }
            _ => build_beacon_request_spinel(seq),
        };
        ncp.feed_spinel_frame(&rx_spinel, now_us + 5_000).unwrap();

        // 3. Periodic tick + drain both outbound queues and verify wire validity & boundedness.
        ncp.tick(now_us + 10_000);

        let znp_batch = ncp.drain_znp_tx();
        assert!(
            znp_batch.len() <= 16,
            "ZNP TX queue must stay bounded per iteration, got {}",
            znp_batch.len()
        );
        for frame in decode_znp_frames(&znp_batch) {
            znp_frames_total += 1;
            if frame.cmd_type == MtCmdType::Areq
                && frame.subsys == MtSubsys::Af
                && frame.cmd1 == af_cmd::DATA_CONFIRM
            {
                let cnf = AfDataConfirm::decode(&frame.payload).unwrap();
                assert_eq!(cnf.status, ZnpStatus::Success.as_u8());
                af_confirms_total += 1;
            } else if frame.cmd_type == MtCmdType::Areq
                && frame.subsys == MtSubsys::Af
                && frame.cmd1 == af_cmd::INCOMING_MSG
            {
                let msg = AfIncomingMsg::decode(&frame.payload).unwrap();
                assert_eq!(msg.cluster_id, CLUSTER_ON_OFF);
                af_incoming_total += 1;
            } else if frame.cmd_type == MtCmdType::Areq
                && frame.subsys == MtSubsys::Zdo
                && frame.cmd1 == zdo_cmd::SRC_RTG_IND
            {
                let rtg = ZdoSrcRtgInd::decode(&frame.payload).unwrap();
                assert_eq!(rtg.relay_list, vec![0x1000]);
                src_rtg_total += 1;
            }
        }

        let spinel_batch = ncp.drain_spinel_tx();
        assert!(
            spinel_batch.len() <= 16,
            "Spinel TX queue must stay bounded per iteration, got {}",
            spinel_batch.len()
        );
        for raw in &spinel_batch {
            let sp = decode_spinel_frame(raw).expect("valid outbound Spinel frame");
            assert_eq!(sp.header.iid, Iid::Zigbee);
            spinel_frames_total += 1;
        }
    }

    assert_eq!(af_confirms_total, 100, "100 AF unicasts must confirm");
    assert_eq!(af_incoming_total, 50, "50 incoming ZCL frames must surface");
    assert_eq!(src_rtg_total, 50, "50 Route Records must surface");
    assert!(znp_frames_total >= 250);
    assert!(spinel_frames_total >= 100);

    // Let all in-flight APS retries expire cleanly (paced by StormShaper) and confirm queues drain.
    // Relative `OnOffCmd::Toggle` commands are preserved (not superseded), so allow enough ticks
    // for all queued/in-flight Toggle transactions to exhaust their 3 retries cleanly.
    for _ in 0..256 {
        now_us += 1_500_000;
        ncp.tick(now_us);
        let _ = ncp.drain_spinel_tx();
        let _ = ncp.drain_znp_tx();
    }
    assert!(ncp.host().is_some(), "NCP host must remain healthy");
    assert_eq!(
        ncp.host().unwrap().in_flight_count(),
        0,
        "all in-flight APS unicasts must drain cleanly after retry expiry"
    );
    assert!(ncp.drain_znp_tx().is_empty());
    assert!(ncp.drain_spinel_tx().is_empty());
}
