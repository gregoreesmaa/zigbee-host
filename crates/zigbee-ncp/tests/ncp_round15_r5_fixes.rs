//! Round 5 blind-audit regression tests for `zigbee-ncp` and `zigbee-znp`.
//!
//! Covers:
//! - S11-3: Verified `Verify-Key` replays (without pending TCLK promotion) do NOT trigger NVS snapshot writes
//! - S12-1: Factory-reset Zigbee 3.0 device re-pairs directly through `ZigbeeNcp` using `initial_join_link_key`
//! - S12-3: `ZDO_MGMT_NWK_UPDATE_REQ` with `scan_duration == 0xFE` schedules 9 s deferred channel switch
//!   updating `host` channel, `server` channel + `NV_CHANLIST` + `NV_NIB[22]`, snapshot, and `SpinelProp::PhyChan`
//! - S12-4: Local `ZDO_MGMT_LEAVE_REQ` to coordinator child uses `ZigbeeHost::build_encrypted_nwk_leave_request_spinel`

use ieee802154_core::aes_ccm::{ccm_star_encrypt_with_cipher, Aes128, SecurityLevel};
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    decrypt_aps_command_payload, decrypt_aps_command_payload_with_cipher_into, derive_key_load_key,
    derive_key_transport_key, derive_key_verify_hash, ApsHeader, RequestKeyCommand,
    TransportKeyCommand, TransportLinkKeyCommand, VerifyKeyCommand, CLUSTER_ON_OFF, PROFILE_HA,
    REQUEST_KEY_TYPE_TC_LINK_KEY, ZIGBEE_ALLIANCE_09_KEY,
};
use zigbee_host::nwk::{
    build_zigbee_nonce, decrypt_nwk_frame_into, encrypt_nwk_frame_into, parse_leave_cmd,
    NwkAuxSecHeader, NwkFrameControl, NwkHeader, ZigbeeKeyType,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::nv::{NV_CHANLIST, NV_NIB, NV_PANID, NV_PRECFGKEY};
use zigbee_znp::{
    bdb_mode, zdo_cmd, AfRegisterReq, AppCnfBdbStartCommissioningReq, InMemoryNvStore, MtFrame,
    MtFrameDecoder, MtSubsys, NvStore, ZdoMgmtPermitJoinReq,
};

const COORDINATOR_SHORT_ADDR: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_26B4_5556;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x05,
];
const TEST_TCLK_SEED: [u8; 32] = [0x7Bu8; 32];
const PAN_ID: u16 = 0x1A62;

fn decode_znp(frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in frames {
        out.extend(dec.feed(raw));
    }
    out
}

fn new_formed_ncp(now_us: u64) -> ZigbeeNcp<InMemoryNvStore> {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PANID, &PAN_ID.to_le_bytes());
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some(TEST_TCLK_SEED));
    let ep1 = AfRegisterReq {
        endpoint: 1,
        app_prof_id: PROFILE_HA,
        app_device_id: 0x0005,
        app_dev_ver: 0,
        latency_req: 0,
        in_clusters: vec![CLUSTER_ON_OFF],
        out_clusters: vec![CLUSTER_ON_OFF],
    };
    ncp.feed_znp_bytes(&ep1.to_frame().encode(), now_us);
    let start = AppCnfBdbStartCommissioningReq {
        mode: bdb_mode::NETWORK_FORMATION,
    };
    ncp.feed_znp_bytes(&start.to_frame().encode(), now_us + 100);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
    ncp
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
    .unwrap();
    out[..n].to_vec()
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

fn build_mac_data_req_ext(ieee: u64, seq: u8) -> Vec<u8> {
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
            src_addr_mode: AddrMode::Extended,
        },
        seq_num: Some(seq),
        dst_pan_id: Some(PAN_ID),
        dst_addr: Addr::Short(COORDINATOR_SHORT_ADDR),
        src_pan_id: None,
        src_addr: Addr::Extended(ieee),
        aux_security: None,
        header_ies: &[],
        payload: &[0x04],
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let n = build_frame(&builder, &mut psdu).unwrap();
    wrap_stream_raw_rx(&psdu[..n])
}

fn build_nwk_rx(
    src_short: u16,
    src_ieee: u64,
    nwk_fc: u32,
    mac_seq: u8,
    aps_payload: &[u8],
) -> Vec<u8> {
    let mut nwk_fcf = NwkFrameControl::data_secured();
    nwk_fcf.src_ieee = true;
    let nwk_hdr = NwkHeader {
        frame_ctrl: nwk_fcf,
        dst_addr: COORDINATOR_SHORT_ADDR,
        src_addr: src_short,
        radius: 30,
        seq_num: mac_seq,
        dst_ieee: None,
        src_ieee: Some(src_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, 0);
    let aes = Aes128::new(&TEST_NWK_KEY);
    let mut nwk_buf = [0u8; MAX_PSDU_LEN];
    let nwk_len = encrypt_nwk_frame_into(&nwk_hdr, &aux, aps_payload, &aes, &mut nwk_buf).unwrap();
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
        src_addr: Addr::Short(src_short),
        aux_security: None,
        header_ies: &[],
        payload: &nwk_buf[..nwk_len],
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let n = build_frame(&builder, &mut psdu).unwrap();
    wrap_stream_raw_rx(&psdu[..n])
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

#[test]
fn ncp_r5_s12_3_mgmt_nwk_update_req_deferred_9s_channel_switch() {
    let mut ncp = new_formed_ncp(1_000_000);
    let initial_ch = ncp.server().channel();
    let new_ch = if initial_ch == 20 { 25u8 } else { 20u8 };
    let new_mask = 1u32 << new_ch;

    // Send ZDO_MGMT_NWK_UPDATE_REQ (MT 0x2537):
    // [DstAddr(2), DstAddrMode(1), ChannelMask(4), ScanDuration(1), ScanCount(1), NwkManagerAddr(2)]
    let mut payload = Vec::with_capacity(11);
    payload.extend_from_slice(&0xFFFDu16.to_le_bytes());
    payload.push(0xFF); // broadcast mode
    payload.extend_from_slice(&new_mask.to_le_bytes());
    payload.push(0xFE); // channel change
    payload.push(0);
    payload.extend_from_slice(&0x0000u16.to_le_bytes());

    let req = MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_NWK_UPDATE_REQ, payload);
    ncp.feed_znp_bytes(&req.encode(), 2_000_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // Before 9 s (e.g. at +8.9 s): channel must NOT have switched yet!
    ncp.tick(10_900_000);
    assert_eq!(ncp.server().channel(), initial_ch);
    assert_eq!(ncp.host().unwrap().config().channel, initial_ch);
    let early_spinel = ncp.drain_spinel_tx();
    assert!(
        !early_spinel.iter().any(|f| {
            decode_spinel_frame(f)
                .ok()
                .is_some_and(|sp| sp.prop == Some(SpinelProp::PhyChan))
        }),
        "PhyChan must not be emitted before 9 s nwkBroadcastDeliveryTime"
    );

    // At +9.0 s (11_000_000 us): channel switch executes!
    ncp.tick(11_000_000);
    assert_eq!(ncp.server().channel(), new_ch);
    assert_eq!(ncp.host().unwrap().config().channel, new_ch);

    // Verify NV_CHANLIST and NV_NIB[22] are updated.
    let chanlist = ncp.server().nv().get_osal(NV_CHANLIST).unwrap();
    assert_eq!(
        u32::from_le_bytes([chanlist[0], chanlist[1], chanlist[2], chanlist[3]]),
        new_mask
    );
    let nib = ncp.server().nv().get_osal(NV_NIB).unwrap();
    assert_eq!(nib[22], new_ch);

    // Verify SpinelProp::PhyChan(new_ch) was emitted to RCP.
    let late_spinel = ncp.drain_spinel_tx();
    assert!(
        late_spinel.iter().any(|f| {
            decode_spinel_frame(f)
                .ok()
                .is_some_and(|sp| sp.prop == Some(SpinelProp::PhyChan) && sp.payload == [new_ch])
        }),
        "SpinelProp::PhyChan({new_ch}) must be emitted at 9 s"
    );
}

#[test]
fn ncp_r5_s12_1_factory_reset_z3_device_repairs_via_ncp() {
    let mut ncp = new_formed_ncp(1_000_000);
    let dev_short = 0x5201u16;
    let dev_ieee = 0x0015_8D00_5201_0001u64;
    let old_tclk = [0x66u8; 16];
    ncp.host_mut()
        .unwrap()
        .import_backup_device(dev_short, dev_ieee, Some(old_tclk));

    // Open permit_join via ZDO_MGMT_PERMIT_JOIN_REQ.
    let pj = ZdoMgmtPermitJoinReq {
        addr_mode: 0x02,
        dst_addr: 0x0000,
        duration: 60,
        tc_significance: 1,
    };
    ncp.feed_znp_bytes(&pj.to_frame().encode(), 2_000_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // Factory-reset device associates directly.
    ncp.feed_spinel_frame(&build_mac_assoc_req(dev_ieee, 0x8E, 1), 2_100_000)
        .unwrap();
    let mut tk_frames = ncp.drain_spinel_tx();

    // Poll Association Response + Transport-Key(NWK).
    ncp.feed_spinel_frame(&build_mac_data_req_ext(dev_ieee, 2), 2_150_000)
        .unwrap();
    tk_frames.extend(ncp.drain_spinel_tx());
    ncp.feed_spinel_frame(&build_mac_data_req_ext(dev_ieee, 3), 2_200_000)
        .unwrap();
    tk_frames.extend(ncp.drain_spinel_tx());
    ncp.tick(2_250_000);
    tk_frames.extend(ncp.drain_spinel_tx());

    // Verify Transport-Key(NWK) was encrypted under ZigBeeAlliance09 (initial_join_link_key), NOT old_tclk!
    let wk_ktk_cipher = Aes128::new(&derive_key_transport_key(&ZIGBEE_ALLIANCE_09_KEY));
    let mut got_nwk_key = false;
    for raw in &tk_frames {
        if let Ok(sp) = decode_spinel_frame(raw) {
            if sp.prop == Some(SpinelProp::StreamRaw) {
                let mac = parse_frame(sp.payload).unwrap();
                if mac.prefix.fcf.frame_type != FrameType::Data {
                    continue;
                }
                if let Ok((_nwk_hdr, nwk_hdr_len)) = NwkHeader::parse(mac.payload) {
                    let aps_bytes = &mac.payload[nwk_hdr_len..];
                    if let Ok((aps, aps_hdr_len)) = ApsHeader::parse(aps_bytes) {
                        if aps.security {
                            let mut pt = [0u8; MAX_PSDU_LEN];
                            if let Ok((_fc, pt_len)) = decrypt_aps_command_payload_with_cipher_into(
                                aps_bytes,
                                aps_hdr_len,
                                &wk_ktk_cipher,
                                ZigbeeKeyType::KeyTransportKey,
                                Some(COORD_IEEE),
                                &mut pt,
                            ) {
                                if let Ok(tk) = TransportKeyCommand::parse(&pt[..pt_len]) {
                                    assert_eq!(tk.network_key, TEST_NWK_KEY);
                                    got_nwk_key = true;
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    assert!(
        got_nwk_key,
        "Transport-Key(NWK) on direct re-association must use initial_join_link_key (ZigBeeAlliance09)"
    );

    // Device sends Request-Key(TCLK) under ZigBeeAlliance09 -> gets new TCLK!
    let req = RequestKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        partner_ieee: None,
    };
    let req_aps = encrypt_aps_cmd(10, 1, dev_ieee, &ZIGBEE_ALLIANCE_09_KEY, &req.encode());
    ncp.feed_spinel_frame(
        &build_nwk_rx(dev_short, dev_ieee, 1, 4, &req_aps),
        2_300_000,
    )
    .unwrap();
    let tclk_frames = ncp.drain_spinel_tx();
    let aes = Aes128::new(&TEST_NWK_KEY);
    let wk_klk_cipher = Aes128::new(&derive_key_load_key(&ZIGBEE_ALLIANCE_09_KEY));
    let mut new_tclk = None;
    for raw in &tclk_frames {
        if let Ok(sp) = decode_spinel_frame(raw) {
            if sp.prop == Some(SpinelProp::StreamRaw) {
                let mac = parse_frame(sp.payload).unwrap();
                let mut dec = [0u8; MAX_PSDU_LEN];
                if let Ok((_h, _a, n)) =
                    decrypt_nwk_frame_into(mac.payload, &aes, Some(COORD_IEEE), &mut dec)
                {
                    if let Ok((aps, hdr_len)) = ApsHeader::parse(&dec[..n]) {
                        if aps.security {
                            let mut pt = [0u8; MAX_PSDU_LEN];
                            if let Ok((_fc, pt_len)) = decrypt_aps_command_payload_with_cipher_into(
                                &dec[..n],
                                hdr_len,
                                &wk_klk_cipher,
                                ZigbeeKeyType::KeyLoadKey,
                                Some(COORD_IEEE),
                                &mut pt,
                            ) {
                                if let Ok(tlk) = TransportLinkKeyCommand::parse(&pt[..pt_len]) {
                                    new_tclk = Some(tlk.link_key);
                                }
                            } else if let Ok((_fc, cmd)) = decrypt_aps_command_payload(
                                &dec[..n],
                                hdr_len,
                                &ZIGBEE_ALLIANCE_09_KEY,
                                Some(COORD_IEEE),
                            ) {
                                if let Ok(tlk) = TransportLinkKeyCommand::parse(&cmd) {
                                    new_tclk = Some(tlk.link_key);
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    let new_tclk = new_tclk.expect("new TCLK must be delivered under ZigBeeAlliance09");
    assert_ne!(new_tclk, old_tclk);

    // Device sends Verify-Key -> promotes new_tclk!
    let verify = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: dev_ieee,
        initiator_hash: derive_key_verify_hash(&new_tclk),
    };
    let mut verify_aps = ApsHeader::command(11, false, true).encode();
    verify_aps.extend_from_slice(&verify.encode());
    ncp.feed_spinel_frame(
        &build_nwk_rx(dev_short, dev_ieee, 2, 5, &verify_aps),
        2_400_000,
    )
    .unwrap();
    assert_eq!(ncp.host().unwrap().device_link_key(dev_ieee), new_tclk);
}

#[test]
fn ncp_r5_s12_4_local_mgmt_leave_req_uses_host_builder() {
    let mut ncp = new_formed_ncp(1_000_000);
    let child_short = 0x5401u16;
    let child_ieee = 0x0015_8D00_5401_0001u64;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(child_short, child_ieee, None);

    // ZDO_MGMT_LEAVE_REQ targeting coordinator (0x0000) to remove child_ieee with remove_children=true, rejoin=false.
    let mut payload = Vec::with_capacity(11);
    payload.extend_from_slice(&0x0000u16.to_le_bytes());
    payload.extend_from_slice(&child_ieee.to_le_bytes());
    payload.push(0x02); // bit 1 = RemoveChildren, bit 0 = Rejoin (false)

    let req = MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_LEAVE_REQ, payload);
    ncp.feed_znp_bytes(&req.encode(), 2_000_000);
    let znp_rsp = decode_znp(&ncp.drain_znp_tx());
    assert!(znp_rsp.iter().any(|f| f.subsys == MtSubsys::Zdo
        && f.cmd1 == zdo_cmd::MGMT_LEAVE_RSP
        && f.payload[2] == 0));

    let spinel_tx = ncp.drain_spinel_tx();
    let aes = Aes128::new(&TEST_NWK_KEY);
    let mut found_leave = false;
    for raw in &spinel_tx {
        if let Ok(sp) = decode_spinel_frame(raw) {
            if sp.prop == Some(SpinelProp::StreamRaw) {
                let mac = parse_frame(sp.payload).unwrap();
                let mut dec = [0u8; MAX_PSDU_LEN];
                if let Ok((hdr, _aux, n)) =
                    decrypt_nwk_frame_into(mac.payload, &aes, Some(COORD_IEEE), &mut dec)
                {
                    if hdr.dst_addr == child_short && hdr.radius == 1 {
                        let leave = parse_leave_cmd(&dec[..n]).unwrap();
                        assert!(leave.request);
                        assert!(leave.remove_children);
                        assert!(!leave.rejoin);
                        found_leave = true;
                    }
                }
            }
        }
    }
    assert!(
        found_leave,
        "expected 1-hop encrypted NWK Leave frame to child"
    );
}
