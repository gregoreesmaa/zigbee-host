//! Release-hardening integration tests for Track C fixes in `zigbee-ncp`:
//! 1. OpenThread `StreamRaw` RX/TX metadata parity with `multipan-rcp`.
//! 2. MG24 unsolicited `STATUS_RESET_*` (`112..=120`) automatic radio recovery.
//! 3. Synchronized NWK & APS frame counters (zero CCM* nonce reuse across all TX paths).
//! 4. `ZigbeeHost` snapshot persistence in `NvStore` + cold-reboot restore with `+1024` FC jump.
//! 5. Onboard `StormShaper` ZCL On/Off group coalescing (auto-registered via ZCL `AddGroup`),
//!    IEEE unicast (`dst_addr_mode == 0x03`), and actual `dst_endpoint` + LQI on `AF_INCOMING_MSG`.
//! 6. Heap-boxed `ZigbeeHost` keeping `ZigbeeNcp` compact on the ESP32-S3 stack.

use std::collections::BTreeSet;

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, decode_stream_raw_tx, encode_spinel_frame, encode_stream_raw_rx,
    encode_uint21, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp, StreamRawRxMeta,
    STREAM_RAW_RX_META_OVERHEAD,
};
use zigbee_host::aps_zcl::{build_zcl_add_group, build_zcl_on_off, parse_zcl_on_off};
use zigbee_host::{
    decrypt_nwk_frame, encrypt_nwk_frame, ApsDeliveryMode, ApsHeader, NwkAuxSecHeader,
    NwkFrameControl, NwkHeader, OnOffCmd, CLUSTER_GROUPS, CLUSTER_ON_OFF,
    MAC_CMD_ASSOCIATION_REQUEST,
};
use zigbee_ncp::ncp::NV_ITEM_HOST_FC;
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    af_cmd, bdb_mode, zdo_cmd, AfDataConfirm, AfDataRequestExt, AfDataRequestSrcRtg, AfIncomingMsg,
    AfRegisterReq, AppCnfBdbSetChannelReq, AppCnfBdbStartCommissioningReq, InMemoryNvStore,
    MtCmdType, MtFrame, MtFrameDecoder, MtSubsys, NvStore, SysOsalNvWriteReq, SysSetTxPowerReq,
    ZdoMgmtPermitJoinReq, ZdoTcDevInd, ZnpStatus, NV_PRECFGKEY,
};

const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const DEVICE_IEEE: u64 = 0x0015_8D00_0234_5678;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
];
const TEST_TCLK_SEED: [u8; 32] = [0x5A; 32];

fn decode_znp_frames(raw_frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in raw_frames {
        out.extend(dec.feed(raw));
    }
    out
}

fn boot_and_form(ncp: &mut ZigbeeNcp<InMemoryNvStore>) {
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
            in_clusters: vec![0x0000, 0x0004, 0x0006],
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
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
}

#[allow(clippy::too_many_arguments)]
fn build_encrypted_zcl_psdu(
    pan_id: u16,
    src_short: u16,
    src_ieee: u64,
    dst_ep: u8,
    src_ep: u8,
    cluster_id: u16,
    fc: u32,
    zcl_payload: &[u8],
) -> Vec<u8> {
    let mut aps = ApsHeader::unicast_ha(dst_ep, src_ep, cluster_id, 7, false).encode();
    aps.extend_from_slice(zcl_payload);

    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: 0x0000,
        src_addr: src_short,
        radius: 10,
        seq_num: 12,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(fc, src_ieee, 0);
    let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, &aps, &TEST_NWK_KEY).unwrap();

    let mac_builder = FrameBuilder {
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
        seq_num: Some(5),
        dst_pan_id: Some(pan_id),
        dst_addr: Addr::Short(0x0000),
        src_pan_id: None,
        src_addr: Addr::Short(src_short),
        aux_security: None,
        header_ies: &[],
        payload: &enc_nwk,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&mac_builder, &mut psdu).unwrap();
    psdu[..len].to_vec()
}

#[test]
fn ot_stream_raw_rx_metadata_extracts_lqi_and_actual_dst_endpoint() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    boot_and_form(&mut ncp);
    let pan_id = ncp.server().pan_id();

    // Device sends ZCL frame to coordinator endpoint 11 (not 1!) wrapped in OT StreamRaw RX meta.
    let psdu = build_encrypted_zcl_psdu(
        pan_id,
        0x2222,
        DEVICE_IEEE,
        11,
        2,
        CLUSTER_ON_OFF,
        1,
        &[0x18, 0x05, 0x0B, 0x01, 0x00],
    );
    let rx_meta = StreamRawRxMeta {
        rssi: -52,
        noise_floor: -95,
        flags: 0,
        channel: 15,
        lqi: 188,
        timestamp_us: 123_456,
        rx_error: 0,
        ack_key_id: 0,
        ack_frame_counter: 0,
    };
    let mut ot_payload = vec![0u8; psdu.len() + STREAM_RAW_RX_META_OVERHEAD];
    let ot_len = encode_stream_raw_rx(&psdu, &rx_meta, &mut ot_payload).unwrap();
    ot_payload.truncate(ot_len);

    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: &ot_payload,
    };
    let mut raw_sp = vec![0u8; ot_payload.len() + 16];
    let raw_len = encode_spinel_frame(&sp, &mut raw_sp).unwrap();
    raw_sp.truncate(raw_len);

    ncp.feed_spinel_frame(&raw_sp, 50_000).unwrap();
    let znp = decode_znp_frames(&ncp.drain_znp_tx());
    let af_in = znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
        .expect("missing AF_INCOMING_MSG");
    let decoded = AfIncomingMsg::decode(&af_in.payload).unwrap();
    assert_eq!(decoded.src_addr, 0x2222);
    assert_eq!(decoded.src_endpoint, 2);
    assert_eq!(decoded.dst_endpoint, 11);
    assert_eq!(decoded.link_quality, 188);
    assert_eq!(decoded.cluster_id, CLUSTER_ON_OFF);
}

#[test]
fn ot_stream_raw_tx_metadata_wraps_outbound_stream_raw_frames() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    ncp.set_ot_stream_raw_meta(true);
    assert!(ncp.ot_stream_raw_meta());
    boot_and_form(&mut ncp);

    let mut dst_addr = [0u8; 8];
    dst_addr[0..2].copy_from_slice(&0x1234u16.to_le_bytes());
    let req = AfDataRequestExt {
        dst_addr_mode: 0x02,
        dst_addr,
        dst_endpoint: 1,
        dst_pan_id: 0x0000,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 9,
        options: 0x30,
        radius: 30,
        data: build_zcl_on_off(9, OnOffCmd::On),
    };
    ncp.feed_znp_bytes(&req.to_frame().encode(), 50_000);

    let spinel_out = ncp.drain_spinel_tx();
    assert!(!spinel_out.is_empty());
    let mut found_unicast = false;
    for raw in &spinel_out {
        let sp = decode_spinel_frame(raw).unwrap();
        if sp.prop == Some(SpinelProp::StreamRaw) {
            assert_eq!(
                sp.header.tid, 0,
                "OT StreamRaw TX must use fire-and-forget TID=0"
            );
            let (psdu, meta) = decode_stream_raw_tx(sp.payload).expect("valid OT StreamRaw TX");
            assert_eq!(
                meta.channel, 0,
                "trimmed TX meta omits channel (defaults to 0)"
            );
            assert_eq!(meta.max_csma_backoffs, 4);
            assert!(meta.csma_ca_enabled);
            let mac = parse_frame(psdu).expect("valid IEEE 802.15.4 PSDU inside OT StreamRaw TX");
            if mac.prefix.dst_addr == Addr::Short(0x1234) {
                assert_eq!(meta.max_frame_retries, 3);
                assert_eq!(
                    sp.payload.len(),
                    2 + psdu.len(),
                    "ack_req=true must omit all 15 trailing StreamRawTxMeta bytes"
                );
                found_unicast = true;
            }
        }
    }
    assert!(found_unicast, "expected OT-wrapped StreamRaw TX to 0x1234");
}

#[test]
fn mg24_unsolicited_status_reset_triggers_automatic_radio_recovery() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    boot_and_form(&mut ncp);

    // Set TX power to +8 dBm so recovery must restore it too.
    ncp.feed_znp_bytes(
        &SysSetTxPowerReq { tx_power: 8 }.to_frame().encode(),
        10_000,
    );
    let _ = ncp.drain_spinel_tx();

    // Simulate MG24 reboot sending unsolicited LastStatus = 120 (SPINEL_STATUS_RESET_WATCHDOG).
    let mut status_payload = [0u8; 3];
    let status_len = encode_uint21(120, &mut status_payload).unwrap();
    let rst_sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::LastStatus),
        payload: &status_payload[..status_len],
    };
    let mut raw = [0u8; 16];
    let raw_len = encode_spinel_frame(&rst_sp, &mut raw).unwrap();

    ncp.feed_spinel_frame(&raw[..raw_len], 20_000).unwrap();

    let recovery = ncp.drain_spinel_tx();
    let props: Vec<Option<SpinelProp>> = recovery
        .iter()
        .map(|f| decode_spinel_frame(f).unwrap().prop)
        .collect();
    assert_eq!(
        props,
        vec![
            Some(SpinelProp::PhyChan),
            Some(SpinelProp::Mac154PanId),
            Some(SpinelProp::Mac154Saddr),
            Some(SpinelProp::Mac154Laddr),
            Some(SpinelProp::MaxChildren),
            Some(SpinelProp::MacSrcMatchEnabled),
            Some(SpinelProp::PhyTxPower),
            Some(SpinelProp::PhyEnabled),
            Some(SpinelProp::MacRawStreamEnabled),
        ]
    );
    assert_eq!(decode_spinel_frame(&recovery[6]).unwrap().payload, &[8]);
}

#[test]
fn nwk_and_aps_frame_counters_never_collide_across_mixed_tx_paths() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    boot_and_form(&mut ncp);

    let mut dst = [0u8; 8];
    dst[0..2].copy_from_slice(&0x1001u16.to_le_bytes());

    // 1. Groupcast (uses ZigbeeNcp's build_encrypted_nwk_spinel)
    ncp.feed_znp_bytes(
        &AfDataRequestExt {
            dst_addr_mode: 0x01,
            dst_addr: dst,
            dst_endpoint: 0xFF,
            dst_pan_id: 0,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 1,
            options: 0,
            radius: 30,
            data: build_zcl_on_off(1, OnOffCmd::On),
        }
        .to_frame()
        .encode(),
        10_000,
    );

    // 2. Normal unicast (uses ZigbeeHost::command_unicast_zcl)
    dst[0..2].copy_from_slice(&0x2001u16.to_le_bytes());
    ncp.feed_znp_bytes(
        &AfDataRequestExt {
            dst_addr_mode: 0x02,
            dst_addr: dst,
            dst_endpoint: 1,
            dst_pan_id: 0,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 2,
            options: 0x30,
            radius: 30,
            data: build_zcl_on_off(2, OnOffCmd::Off),
        }
        .to_frame()
        .encode(),
        40_000,
    );

    // 3. Source-routed unicast (uses ZigbeeNcp's build_encrypted_nwk_spinel)
    ncp.feed_znp_bytes(
        &AfDataRequestSrcRtg {
            dst_addr: 0x2002,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 3,
            options: 0x30,
            radius: 30,
            relay_list: vec![0x1111],
            data: build_zcl_on_off(3, OnOffCmd::On),
        }
        .to_frame()
        .encode(),
        70_000,
    );

    // 4. Broadcast (uses ZigbeeNcp's build_encrypted_nwk_spinel)
    dst[0..2].copy_from_slice(&0xFFFDu16.to_le_bytes());
    ncp.feed_znp_bytes(
        &AfDataRequestExt {
            dst_addr_mode: 0x0F,
            dst_addr: dst,
            dst_endpoint: 0xFF,
            dst_pan_id: 0,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 4,
            options: 0,
            radius: 30,
            data: build_zcl_on_off(4, OnOffCmd::Off),
        }
        .to_frame()
        .encode(),
        100_000,
    );

    // 5. Another normal unicast (uses ZigbeeHost)
    dst[0..2].copy_from_slice(&0x2003u16.to_le_bytes());
    ncp.feed_znp_bytes(
        &AfDataRequestExt {
            dst_addr_mode: 0x02,
            dst_addr: dst,
            dst_endpoint: 1,
            dst_pan_id: 0,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 5,
            options: 0x30,
            radius: 30,
            data: build_zcl_on_off(5, OnOffCmd::On),
        }
        .to_frame()
        .encode(),
        130_000,
    );

    // Flush StormShaper's broadcast token bucket (2 s refill) so both groupcast and broadcast emit.
    // Note: passive-ACK retries (Zigbee PRO §3.6.6) intentionally re-transmit the exact same
    // encrypted broadcast bytes (same NWK seq + FC), so deduplicate identical raw frames.
    ncp.tick(2_200_000);
    let frames = ncp.drain_spinel_tx();
    let mut seen_raw = BTreeSet::new();
    let mut seen_fcs = BTreeSet::new();
    let mut fc_list = Vec::new();
    for raw in &frames {
        if !seen_raw.insert(raw.as_slice()) {
            continue;
        }
        let sp = decode_spinel_frame(raw).unwrap();
        if sp.prop == Some(SpinelProp::StreamRaw) {
            let mac = parse_frame(sp.payload).unwrap();
            if let Ok(nwk) = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None) {
                if let Some(aux) = nwk.aux_sec {
                    assert!(
                        seen_fcs.insert(aux.frame_counter),
                        "NWK CCM* nonce reuse detected at frame counter {}! sequence={fc_list:?}",
                        aux.frame_counter
                    );
                    fc_list.push(aux.frame_counter);
                }
            }
        }
    }
    assert!(
        fc_list.len() >= 5,
        "expected at least 5 encrypted NWK frames, got {}",
        fc_list.len()
    );
}

#[test]
fn snapshot_persists_to_nv_and_restores_across_cold_reboot_with_fc_jump() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    boot_and_form(&mut ncp);
    let pan_id = ncp.server().pan_id();

    // Open permit-join and associate a router device.
    ncp.feed_znp_bytes(
        &ZdoMgmtPermitJoinReq {
            addr_mode: 0x0F,
            dst_addr: 0xFFFC,
            duration: 60,
            tc_significance: 1,
        }
        .to_frame()
        .encode(),
        10_000,
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    let assoc_builder = FrameBuilder {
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
        seq_num: Some(2),
        dst_pan_id: Some(pan_id),
        dst_addr: Addr::Short(0x0000),
        src_pan_id: Some(0xFFFF),
        src_addr: Addr::Extended(DEVICE_IEEE),
        aux_security: None,
        header_ies: &[],
        payload: &[MAC_CMD_ASSOCIATION_REQUEST, 0x8E],
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(&assoc_builder, &mut psdu).unwrap();
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: &psdu[..psdu_len],
    };
    let mut sp_raw = vec![0u8; psdu_len + 16];
    let sp_len = encode_spinel_frame(&sp, &mut sp_raw).unwrap();
    sp_raw.truncate(sp_len);

    ncp.feed_spinel_frame(&sp_raw, 20_000).unwrap();
    let znp = decode_znp_frames(&ncp.drain_znp_tx());
    let tc_ind = znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::TC_DEV_IND)
        .expect("missing ZDO_TC_DEV_IND");
    let assigned_short = ZdoTcDevInd::decode(&tc_ind.payload).unwrap().src_nwk_addr;

    // Verify APS frame counter advanced strictly past 1 (Transport-Key allocated from host).
    let prev_nwk_fc = ncp.host().unwrap().nwk_frame_counter();
    let prev_aps_fc = ncp.host().unwrap().aps_frame_counter();
    assert!(prev_aps_fc >= 2, "APS FC must advance on Transport-Key");

    // Verify internal snapshot key (0xFE, 0x0001, 0x0000) is persisted in NvStore.
    ncp.flush_persistence(20_000);
    assert!(ncp.server().nv().get(0xFE, 0x0001, 0x0000).is_some());

    // Simulate cold reboot with the persisted NV store.
    let persisted_nv = ncp.server().nv().clone();
    let mut rebooted = ZigbeeNcp::new(persisted_nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    boot_and_form(&mut rebooted);

    let host = rebooted.host().unwrap();
    assert!(
        host.nwk_frame_counter() >= prev_nwk_fc + 1024,
        "expected +1024 NWK FC safety jump on restore: prev={prev_nwk_fc}, restored={}",
        host.nwk_frame_counter()
    );
    assert!(
        host.aps_frame_counter() >= prev_aps_fc + 1024,
        "expected +1024 APS FC safety jump on restore: prev={prev_aps_fc}, restored={}",
        host.aps_frame_counter()
    );
    assert_eq!(rebooted.short_for_ieee(DEVICE_IEEE), Some(assigned_short));

    // Also verify IEEE unicast (dst_addr_mode == 0x03) resolves to restored short address!
    let ieee_req = AfDataRequestExt {
        dst_addr_mode: 0x03,
        dst_addr: DEVICE_IEEE.to_le_bytes(),
        dst_endpoint: 1,
        dst_pan_id: 0,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 77,
        options: 0x30,
        radius: 30,
        data: build_zcl_on_off(77, OnOffCmd::On),
    };
    rebooted.feed_znp_bytes(&ieee_req.to_frame().encode(), 50_000);
    let tx = rebooted.drain_spinel_tx();
    assert!(
        tx.iter().any(|raw| {
            let sp = decode_spinel_frame(raw).unwrap();
            sp.prop == Some(SpinelProp::StreamRaw)
                && parse_frame(sp.payload)
                    .map(|m| m.prefix.dst_addr == Addr::Short(assigned_short))
                    .unwrap_or(false)
        }),
        "expected IEEE unicast 0x03 to resolve to 0x{assigned_short:04X}"
    );

    // Unknown IEEE unicast returns AF_DATA_CONFIRM(Failure).
    let _ = rebooted.drain_znp_tx();
    let unknown_req = AfDataRequestExt {
        dst_addr_mode: 0x03,
        dst_addr: 0xDEAD_BEEF_CAFE_BABEu64.to_le_bytes(),
        dst_endpoint: 1,
        dst_pan_id: 0,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 78,
        options: 0x30,
        radius: 30,
        data: build_zcl_on_off(78, OnOffCmd::Off),
    };
    rebooted.feed_znp_bytes(&unknown_req.to_frame().encode(), 60_000);
    let znp_fail = decode_znp_frames(&rebooted.drain_znp_tx());
    let cnf = znp_fail
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::DATA_CONFIRM
        })
        .expect("missing AF_DATA_CONFIRM for unknown IEEE");
    assert_eq!(
        AfDataConfirm::decode(&cnf.payload).unwrap().status,
        ZnpStatus::Failure.as_u8()
    );
}

#[test]
fn storm_shaper_coalesces_group_registered_zcl_on_off_via_add_group() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    boot_and_form(&mut ncp);

    // Register 3 bulbs in group 0x1001 by sending ZCL Groups::AddGroup over ZNP!
    let bulbs = [0x2001u16, 0x2002, 0x2003];
    for (i, &bulb) in bulbs.iter().enumerate() {
        ncp.host_mut()
            .unwrap()
            .import_backup_device(bulb, 0x0015_8D00_2000_0001 + i as u64, None);
    }
    for (i, &bulb) in bulbs.iter().enumerate() {
        let mut dst = [0u8; 8];
        dst[0..2].copy_from_slice(&bulb.to_le_bytes());
        let req = AfDataRequestExt {
            dst_addr_mode: 0x02,
            dst_addr: dst,
            dst_endpoint: 1,
            dst_pan_id: 0,
            src_endpoint: 1,
            cluster_id: CLUSTER_GROUPS,
            trans_id: (i as u8) + 1,
            options: 0x30,
            radius: 30,
            data: build_zcl_add_group((i as u8) + 1, 0x1001, "Living"),
        };
        ncp.feed_znp_bytes(&req.to_frame().encode(), 10_000 + (i as u64) * 30_000);
    }
    // Drain AddGroup frames + initial Link Status.
    ncp.tick(200_000);
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();

    // Now fire 3 ZCL OnOff::Off unicasts within 6 ms (inside 100 ms coalescing window).
    for (i, &bulb) in bulbs.iter().enumerate() {
        let mut dst = [0u8; 8];
        dst[0..2].copy_from_slice(&bulb.to_le_bytes());
        let req = AfDataRequestExt {
            dst_addr_mode: 0x02,
            dst_addr: dst,
            dst_endpoint: 1,
            dst_pan_id: 0,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 10 + (i as u8),
            options: 0x20,
            radius: 30,
            data: build_zcl_on_off(10 + (i as u8), OnOffCmd::Off),
        };
        ncp.feed_znp_bytes(&req.to_frame().encode(), 300_000 + (i as u64) * 2_000);
    }
    assert!(
        ncp.drain_spinel_tx().is_empty(),
        "commands must wait inside 100 ms StormShaper coalescing window"
    );

    // Advance past 100 ms coalescing window -> ONE single APS Groupcast emitted!
    ncp.tick(420_000);
    let coalesced = ncp.drain_spinel_tx();
    assert_eq!(
        coalesced.len(),
        1,
        "expected 3 group-registered On/Off unicasts to coalesce into 1 APS Groupcast"
    );
    let sp = decode_spinel_frame(&coalesced[0]).unwrap();
    let mac = parse_frame(sp.payload).unwrap();
    let nwk = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None).unwrap();
    let (aps, aps_len) = ApsHeader::parse(&nwk.payload).unwrap();
    assert_eq!(aps.delivery_mode, ApsDeliveryMode::Group);
    assert_eq!(aps.group_id, Some(0x1001));
    let (_, cmd) = parse_zcl_on_off(&nwk.payload[aps_len..]).unwrap();
    assert_eq!(cmd, OnOffCmd::Off);
    assert_eq!(ncp.host().unwrap().shaper_stats().coalesced_groupcasts, 1);
}

#[test]
fn zigbee_ncp_is_compact_on_stack_with_boxed_host() {
    assert!(
        core::mem::size_of::<ZigbeeNcp<InMemoryNvStore>>() < 1024,
        "ZigbeeNcp should stay small on ESP32-S3 stack (got {} bytes)",
        core::mem::size_of::<ZigbeeNcp<InMemoryNvStore>>()
    );
}

#[derive(Clone, Default)]
struct CountingNvStore {
    inner: InMemoryNvStore,
    snapshot_writes: usize,
    fc_writes: usize,
}

impl NvStore for CountingNvStore {
    fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
        self.inner.get(sys_id, item_id, sub_id)
    }

    fn get_into(&self, sys_id: u8, item_id: u16, sub_id: u16, out: &mut [u8]) -> Option<usize> {
        self.inner.get_into(sys_id, item_id, sub_id, out)
    }

    fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
        if sys_id == 0xFE && item_id == 0x0001 && sub_id == 0x0000 {
            self.snapshot_writes += 1;
        } else if sys_id == 0xFE && item_id == NV_ITEM_HOST_FC && sub_id == 0x0000 {
            self.fc_writes += 1;
        }
        self.inner.set(sys_id, item_id, sub_id, value);
    }

    fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        self.inner.delete(sys_id, item_id, sub_id)
    }

    fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
        self.inner.len(sys_id, item_id, sub_id)
    }
}

fn boot_and_form_generic<N: NvStore>(ncp: &mut ZigbeeNcp<N>) {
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
            in_clusters: vec![0x0000, 0x0004, 0x0006],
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
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
}

#[test]
fn stepped_host_fc_persists_at_512_without_rewriting_snapshot_and_restores_max_plus_1024() {
    let mut ncp = ZigbeeNcp::new(CountingNvStore::default(), COORD_IEEE, Some(TEST_TCLK_SEED));
    boot_and_form_generic(&mut ncp);

    let snap_writes_after_form = ncp.server().nv().snapshot_writes;
    let fc_writes_after_form = ncp.server().nv().fc_writes;
    assert_eq!(
        snap_writes_after_form, 1,
        "fresh form saves initial snapshot"
    );
    assert_eq!(fc_writes_after_form, 1, "fresh form commits initial FC");

    // Disable periodic Link Status so the 510 vs 514 frame step count is exact while
    // advancing 2.1 s per groupcast to respect StormShaper's broadcast token bucket.
    ncp.host_mut().unwrap().set_periodic_link_status(false);

    // Send 510 groupcast frames (< 512 step): neither snapshot nor FC should rewrite.
    let mut dst = [0u8; 8];
    dst[0..2].copy_from_slice(&0x1001u16.to_le_bytes());
    let mut now_us = 10_000u64;
    for i in 0..510u32 {
        let req = AfDataRequestExt {
            dst_addr_mode: 0x01,
            dst_addr: dst,
            dst_endpoint: 0xFF,
            dst_pan_id: 0,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: (i & 0xFF) as u8,
            options: 0,
            radius: 30,
            data: build_zcl_on_off((i & 0xFF) as u8, OnOffCmd::On),
        };
        ncp.feed_znp_bytes(&req.to_frame().encode(), now_us);
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();
        now_us += 2_100_000;
    }
    assert_eq!(
        ncp.server().nv().snapshot_writes,
        snap_writes_after_form,
        "TX traffic must NOT rewrite cold CoordinatorSnapshot"
    );
    assert_eq!(
        ncp.server().nv().fc_writes,
        fc_writes_after_form,
        "FC must not persist before crossing 512-frame step"
    );

    // Send 4 more frames to cross the 512-frame step threshold.
    for i in 510..514u32 {
        let req = AfDataRequestExt {
            dst_addr_mode: 0x01,
            dst_addr: dst,
            dst_endpoint: 0xFF,
            dst_pan_id: 0,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: (i & 0xFF) as u8,
            options: 0,
            radius: 30,
            data: build_zcl_on_off((i & 0xFF) as u8, OnOffCmd::Off),
        };
        ncp.feed_znp_bytes(&req.to_frame().encode(), now_us);
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();
        now_us += 2_100_000;
    }
    // Even after advancing tick() past 60s, cold snapshot must remain untouched.
    ncp.tick(now_us + 70_000_000);
    let _ = ncp.drain_spinel_tx();

    assert_eq!(
        ncp.server().nv().snapshot_writes,
        snap_writes_after_form,
        "cold CoordinatorSnapshot must never rewrite on TX/tick alone"
    );
    assert!(
        ncp.server().nv().fc_writes > fc_writes_after_form,
        "NV_ITEM_HOST_FC must persist once FC advances >= 512"
    );

    let fc_bytes = ncp
        .server()
        .nv()
        .get(0xFE, NV_ITEM_HOST_FC, 0x0000)
        .expect("NV_ITEM_HOST_FC must exist");
    assert_eq!(fc_bytes.len(), 8);
    let persisted_nwk_fc = u32::from_le_bytes([fc_bytes[0], fc_bytes[1], fc_bytes[2], fc_bytes[3]]);
    assert!(
        persisted_nwk_fc >= 513,
        "expected persisted NWK FC >= 513, got {persisted_nwk_fc}"
    );

    // Cold reboot: restore must take max(snapshot_fc, host_fc) + 1024!
    let persisted_nv = ncp.server().nv().clone();
    let mut rebooted = ZigbeeNcp::new(persisted_nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    boot_and_form_generic(&mut rebooted);

    let restored_nwk_fc = rebooted.host().unwrap().nwk_frame_counter();
    assert!(
        restored_nwk_fc >= persisted_nwk_fc + 1024,
        "expected restored NWK FC >= persisted_nwk_fc ({persisted_nwk_fc}) + 1024, got {restored_nwk_fc}"
    );
}

#[test]
fn af_data_request_src_rtg_seeds_source_route_and_routes_through_storm_shaper() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    boot_and_form(&mut ncp);

    // 1. Non-group multi-hop device: AF_DATA_REQUEST_SRC_RTG seeds source route into
    //    ZigbeeHost and sends via StormShaper with the seeded relay list in the NWK header.
    let single_req = AfDataRequestSrcRtg {
        dst_addr: 0x3001,
        dst_endpoint: 1,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 1,
        options: 0x30,
        radius: 30,
        relay_list: vec![0x1111, 0x1112],
        data: build_zcl_on_off(1, OnOffCmd::On),
    };
    ncp.feed_znp_bytes(&single_req.to_frame().encode(), 10_000);
    let seeded = ncp
        .host()
        .unwrap()
        .source_routes()
        .build_subframe(0x3001)
        .expect("AF_DATA_REQUEST_SRC_RTG must seed ZigbeeHost source route cache");
    assert_eq!(seeded.relays, vec![0x1111, 0x1112]);

    let tx_frames = ncp.drain_spinel_tx();
    let mut saw_src_routed = false;
    for raw in &tx_frames {
        let sp = decode_spinel_frame(raw).unwrap();
        if sp.prop == Some(SpinelProp::StreamRaw) {
            let mac = parse_frame(sp.payload).unwrap();
            if let Ok(nwk) = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None) {
                if nwk.header.dst_addr == 0x3001 {
                    let sr = nwk
                        .header
                        .source_route
                        .expect("expected NWK source route subframe");
                    assert_eq!(sr.relays, vec![0x1111, 0x1112]);
                    assert_eq!(mac.prefix.dst_addr, Addr::Short(0x1112));
                    saw_src_routed = true;
                }
            }
        }
    }
    assert!(saw_src_routed, "expected source-routed unicast to 0x3001");
    let _ = ncp.drain_znp_tx();

    // 2. Group-registered multi-hop bulbs: AF_DATA_REQUEST_SRC_RTG must coalesce through
    //    StormShaper into a single APS Groupcast instead of bypassing StormShaper!
    let bulbs = [0x3101u16, 0x3102, 0x3103];
    for (i, &bulb) in bulbs.iter().enumerate() {
        ncp.host_mut()
            .unwrap()
            .import_backup_device(bulb, 0x0015_8D00_3100_0001 + i as u64, None);
    }
    ncp.register_group(0x2002, bulbs);

    for (i, &bulb) in bulbs.iter().enumerate() {
        let req = AfDataRequestSrcRtg {
            dst_addr: bulb,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: 10 + (i as u8),
            options: 0x20,
            radius: 30,
            relay_list: vec![0x1111],
            data: build_zcl_on_off(10 + (i as u8), OnOffCmd::Off),
        };
        ncp.feed_znp_bytes(&req.to_frame().encode(), 200_000 + (i as u64) * 2_000);
    }

    assert!(
        ncp.drain_spinel_tx().is_empty(),
        "source-routed group commands must wait in 100 ms StormShaper coalescing window"
    );

    ncp.tick(320_000);
    let coalesced = ncp.drain_spinel_tx();
    assert_eq!(
        coalesced.len(),
        1,
        "3 source-routed group On/Off commands must coalesce into 1 APS Groupcast"
    );
    let sp = decode_spinel_frame(&coalesced[0]).unwrap();
    let mac = parse_frame(sp.payload).unwrap();
    let nwk = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, None).unwrap();
    let (aps, _) = ApsHeader::parse(&nwk.payload).unwrap();
    assert_eq!(aps.delivery_mode, ApsDeliveryMode::Group);
    assert_eq!(aps.group_id, Some(0x2002));
}
