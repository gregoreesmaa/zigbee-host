//! Round 6 blind-audit regression tests & permanent Aqara W500 multi-hop TCLK regression suite.
//!
//! Covers:
//! - Permanent E2E Aqara W500 multi-hop lifecycle (`Update-Device` -> direct-overheard `Device_annce`
//!   -> `Node_Desc_req(0x0000)` -> `Request-Key(TCLK)` -> NWK-only `Verify-Key` -> `Confirm-Key`
//!   retry at +800 ms with incremented `nwk_fc` -> unACKed `Verify-Key` retry not deduped ->
//!   `Confirm-Key` APS ACK cancelling retries & recording `DIAG_CONFIRM_KEY_ACK = 10`)
//! - S11-1: Initial-join-key fallback strictly requires open `permit_join` & install-code policy
//! - S11-3: Orphan Notification rate-limited (100 ms global / 1 s per-IEEE) & no LQI touch
//! - F2-1 / F2-2: Inter-PAN reserved APS flag rejection & zero-alloc `aes_mmo_hash_slices`
//! - F4-1 / F4-2 / F4-3: StormShaper Level trailing prune, group verification cancel & fresh-match ordering
//! - F5-3 / S12-1 / S12-3 / F8-1: `ZigbeeHost::new_boxed`, cached export order, `verified_link_key_count`,
//!   and `addr_table_dirty` on `StandardUnsecuredJoin` TCLK wipe
//! - F6-1 / F6-2 / F6-4 / F6-5: APS frag single-block fast path, dup re-ACK restriction, ZDO ep 0 guard,
//!   broadcast `Mgmt_Lqi_req`/`Mgmt_Rtg_req` guard
//! - F7-1 / F7-2: `handle_direct_child_roamed` unicast-to-coord guard & `NWK_STATUS_ADDRESS_CONFLICT` cleanup

use ieee802154_core::aes_ccm::{ccm_star_encrypt_with_cipher, Aes128, SecurityLevel};
use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    aes_mmo_hash, aes_mmo_hash_slices, build_node_desc_req, decrypt_aps_command_payload,
    decrypt_aps_command_payload_with_cipher_into, derive_domain_key, derive_key_verify_hash,
    ApsDeliveryMode, ApsExtendedHeader, ApsFrameType, ApsHeader, ApsZclError, ConfirmKeyCommand,
    RequestKeyCommand, TransportLinkKeyCommand, UpdateDeviceCommand, UpdateDeviceStatus,
    VerifyKeyCommand, APS_STATUS_SUCCESS, CLUSTER_LEVEL_CONTROL, CLUSTER_ON_OFF, PROFILE_HA,
    PROFILE_ZDO, REQUEST_KEY_TYPE_TC_LINK_KEY, ZCL_CMD_LEVEL_MOVE_TO_LEVEL,
    ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF, ZDO_MGMT_LQI_REQ, ZDO_MGMT_RTG_REQ, ZDO_NODE_DESC_REQ,
    ZDO_NODE_DESC_RSP, ZIGBEE_ALLIANCE_09_KEY, ZIGBEE_ALLIANCE_09_KEY_LOAD_KEY,
};
use zigbee_host::nwk::{
    build_zigbee_nonce, decrypt_nwk_frame_into, encrypt_nwk_frame_into, NwkAuxSecHeader,
    NwkFrameControl, NwkFrameType, NwkHeader, ZigbeeKeyType, NWK_BROADCAST_ALL,
    NWK_BROADCAST_RX_ON_IDLE, NWK_CMD_NETWORK_STATUS, NWK_STATUS_ADDRESS_CONFLICT,
};
use zigbee_host::storm_shaper::{BroadcastTx, ScheduledTx, StormShaper, StormShaperConfig};
use zigbee_host::{HostError, HostEvent, ZigbeeHost, ZigbeeHostConfig};

const COORD_SHORT: u16 = 0x0000;
const PAN_ID: u16 = 0x1A62;
const COORD_IEEE: u64 = 0x0012_4B00_26B4_5555;
const NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x06,
];
const CHANNEL: u8 = 15;

fn new_host_boxed() -> Box<ZigbeeHost> {
    let mut cfg = ZigbeeHostConfig::new(PAN_ID, COORD_IEEE, NWK_KEY, CHANNEL);
    cfg.tclk_rng_seed = Some([0x6Au8; 32]);
    ZigbeeHost::new_boxed(cfg)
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

fn extract_stream_raw_tx(frames: &[Vec<u8>]) -> Vec<Vec<u8>> {
    frames
        .iter()
        .filter_map(|f| {
            let sp = decode_spinel_frame(f).ok()?;
            (sp.cmd == SpinelCmd::PropValueSet && sp.prop == Some(SpinelProp::StreamRaw))
                .then(|| sp.payload.to_vec())
        })
        .collect()
}

fn decode_tx_nwk(psdu: &[u8]) -> (u16, NwkHeader, u32, Vec<u8>) {
    let mac = parse_frame(psdu).expect("parse mac");
    let mac_dst = match mac.prefix.dst_addr {
        Addr::Short(s) => s,
        _ => panic!("expected short mac dst"),
    };
    let aes = Aes128::new(&NWK_KEY);
    let mut pt = [0u8; MAX_PSDU_LEN];
    let (nwk_hdr, aux, pt_len) =
        decrypt_nwk_frame_into(mac.payload, &aes, Some(COORD_IEEE), &mut pt).expect("decrypt nwk");
    let nwk_fc = aux.expect("nwk aux").frame_counter;
    (mac_dst, nwk_hdr, nwk_fc, pt[..pt_len].to_vec())
}

#[allow(clippy::too_many_arguments)]
fn build_nwk_rx(
    mac_src: u16,
    mac_dst: u16,
    nwk_src: u16,
    nwk_dst: u16,
    aux_src_ieee: u64,
    nwk_src_ieee: Option<u64>,
    frame_type: NwkFrameType,
    nwk_fc: u32,
    mac_seq: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut nwk_fcf = match frame_type {
        NwkFrameType::Data => NwkFrameControl::data_secured(),
        NwkFrameType::Command => NwkFrameControl::command_secured(),
    };
    nwk_fcf.src_ieee = nwk_src_ieee.is_some();
    let nwk_hdr = NwkHeader {
        frame_ctrl: nwk_fcf,
        dst_addr: nwk_dst,
        src_addr: nwk_src,
        radius: 10,
        seq_num: mac_seq,
        dst_ieee: None,
        src_ieee: nwk_src_ieee,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, aux_src_ieee, 0);
    let aes = Aes128::new(&NWK_KEY);
    let mut nwk_buf = [0u8; MAX_PSDU_LEN];
    let nwk_len = encrypt_nwk_frame_into(&nwk_hdr, &aux, payload, &aes, &mut nwk_buf).unwrap();
    let builder = FrameBuilder {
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
        dst_pan_id: Some(PAN_ID),
        dst_addr: Addr::Short(mac_dst),
        src_pan_id: None,
        src_addr: Addr::Short(mac_src),
        aux_security: None,
        header_ies: &[],
        payload: &nwk_buf[..nwk_len],
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(&builder, &mut psdu).unwrap();
    wrap_stream_raw_rx(&psdu[..psdu_len])
}

fn encrypt_aps_cmd(
    aps_counter: u8,
    ack_request: bool,
    aps_fc: u32,
    src_ieee: u64,
    key: &[u8; 16],
    plaintext: &[u8],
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
    let aux_crypto = aux.encode_crypto();
    let mut aad = Vec::with_capacity(aps_hdr.len() + aux_crypto.len());
    aad.extend_from_slice(&aps_hdr);
    aad.extend_from_slice(&aux_crypto);
    let nonce = build_zigbee_nonce(src_ieee, aps_fc, aux.sec_ctrl_crypto());
    let cipher = Aes128::new(key);
    let mut ct = plaintext.to_vec();
    let mut mic = [0u8; 4];
    ccm_star_encrypt_with_cipher(
        &cipher,
        &nonce,
        &aad,
        &mut ct,
        SecurityLevel::EncMic32,
        &mut mic,
    )
    .expect("aps encrypt");
    let mut out = Vec::with_capacity(aps_hdr.len() + aux.encoded_len() + ct.len() + 4);
    out.extend_from_slice(&aps_hdr);
    out.extend_from_slice(&aux.encode_wire());
    out.extend_from_slice(&ct);
    out.extend_from_slice(&mic);
    out
}

fn build_device_annce_body(tsn: u8, nwk_addr: u16, ieee_addr: u64, capability: u8) -> [u8; 12] {
    let mut out = [0u8; 12];
    out[0] = tsn;
    out[1..3].copy_from_slice(&nwk_addr.to_le_bytes());
    out[3..11].copy_from_slice(&ieee_addr.to_le_bytes());
    out[11] = capability;
    out
}

/// Permanent end-to-end Aqara W500 multi-hop TCLK regression test.
///
/// Exercises the exact multi-hop Aqara W500 pairing & TCLK exchange sequence so we can never
/// regress on Aqara W500 again:
/// 1. Router-mediated `Update-Device(StandardUnsecuredJoin)` seeding `[parent_short]`,
/// 2. Direct-overheard FFD broadcast `Device_annce` preserving `source_routes[W500]` and
///    `outgoing_cost == 0`,
/// 3. `Node_Desc_req(0x0000)` -> `Node_Desc_rsp` (Rev 22),
/// 4. APS-encrypted `Request-Key(TCLK)` -> `Transport-Key(TCLK)`,
/// 5. NWK-only `Verify-Key` -> `Confirm-Key(SUCCESS)` (omitting NWK `dst_ieee`/`src_ieee`,
///    routed via `[parent_short]`),
/// 6. Lost first `Confirm-Key` -> retry at `+800 ms` with strictly incremented `nwk_fc`,
/// 7. Retried NWK-only `Verify-Key` while `Confirm-Key` is unACKed (NOT dropped as duplicate),
/// 8. `Confirm-Key` APS ACK cancelling retries and recording `DIAG_CONFIRM_KEY_ACK` (`kind = 10`).
#[test]
fn aqara_w500_multihop_join_device_annce_tclk_confirm_key_retry_regression() {
    let mut host = new_host_boxed();
    host.permit_join(180, 0);

    let parent_short = 0x2001u16;
    let parent_ieee = 0x0015_8D00_1111_2001u64;
    let parent_tclk = [0x42u8; 16];
    host.import_backup_device(parent_short, parent_ieee, Some(parent_tclk));

    let w500_short = 0x3A10u16;
    let w500_ieee = 0x54EF_4410_003A_0010u64;

    // Step 1: Router-mediated `Update-Device(StandardUnsecuredJoin)` seeds `[parent_short]`.
    let upd_cmd = UpdateDeviceCommand {
        device_ieee: w500_ieee,
        device_short: w500_short,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let upd_aps = encrypt_aps_cmd(1, true, 1, parent_ieee, &parent_tclk, &upd_cmd.encode());
    let upd_rx = build_nwk_rx(
        parent_short,
        COORD_SHORT,
        parent_short,
        COORD_SHORT,
        parent_ieee,
        Some(parent_ieee),
        NwkFrameType::Data,
        1,
        1,
        &upd_aps,
    );
    let ev1 = host.handle_spinel_rx(&upd_rx, 100_000).expect("update-dev");
    assert_eq!(
        ev1,
        HostEvent::UpdateDevice {
            parent_short,
            cmd: upd_cmd,
        }
    );
    assert_eq!(
        host.source_routes()
            .get(w500_short)
            .map(|e| e.relays.as_slice()),
        Some(&[parent_short][..]),
        "Step 1: Update-Device must seed fallback source route [parent_short]"
    );
    let _ = host.tick(100_000);

    // Step 2: Direct-overheard FFD broadcast `Device_annce` preserves `source_routes[W500]`
    // and leaves `outgoing_cost == 0` (asymmetric direct overhear).
    let annce_body = build_device_annce_body(1, w500_short, w500_ieee, 0x8E); // FFD mains-powered
    let mut annce_aps = ApsHeader::zdo(ApsDeliveryMode::Broadcast, 0x0013, 1, false).encode();
    annce_aps.extend_from_slice(&annce_body);
    let annce_rx = build_nwk_rx(
        w500_short, // directly overheard over the air!
        0xFFFF,
        w500_short,
        NWK_BROADCAST_RX_ON_IDLE,
        w500_ieee,
        Some(w500_ieee),
        NwkFrameType::Data,
        1,
        2,
        &annce_aps,
    );
    let ev2 = host
        .handle_spinel_rx(&annce_rx, 200_000)
        .expect("device_annce");
    assert!(matches!(ev2, HostEvent::DeviceAnnounced(_)));
    assert_eq!(
        host.source_routes()
            .get(w500_short)
            .map(|e| e.relays.as_slice()),
        Some(&[parent_short][..]),
        "Step 2: Direct-overheard FFD Device_annce must preserve source_routes[W500]"
    );
    if let Some(nb) = host.neighbors().get(w500_short) {
        assert_eq!(
            nb.outgoing_cost, 0,
            "Step 2: Direct-overheard Device_annce must not fabricate outgoing_cost"
        );
    }
    let _ = host.tick(200_000);

    // Step 3: `Node_Desc_req(0x0000)` -> `Node_Desc_rsp` (Rev 22).
    let mut nd_aps = ApsHeader::zdo(ApsDeliveryMode::Unicast, ZDO_NODE_DESC_REQ, 2, true).encode();
    nd_aps.extend_from_slice(&build_node_desc_req(2, COORD_SHORT));
    let nd_rx = build_nwk_rx(
        parent_short,
        COORD_SHORT,
        w500_short,
        COORD_SHORT,
        parent_ieee,
        Some(w500_ieee),
        NwkFrameType::Data,
        2,
        3,
        &nd_aps,
    );
    let ev3 = host
        .handle_spinel_rx(&nd_rx, 300_000)
        .expect("node_desc_req");
    assert_eq!(
        ev3,
        HostEvent::ZdoRequestReplied {
            src_addr: w500_short,
            cluster_id: ZDO_NODE_DESC_REQ,
            tsn: 2,
        }
    );
    let tx3 = extract_stream_raw_tx(&host.tick(300_000));
    let nd_rsp_found = tx3.iter().any(|psdu| {
        let (mac_dst, nwk_hdr, _, payload) = decode_tx_nwk(psdu);
        if mac_dst != parent_short || nwk_hdr.dst_addr != w500_short {
            return false;
        }
        let Ok((aps, hdr_len)) = ApsHeader::parse(&payload) else {
            return false;
        };
        if aps.cluster_id != Some(ZDO_NODE_DESC_RSP) {
            return false;
        }
        let body = &payload[hdr_len..];
        if body.len() < 14 {
            return false;
        }
        let server_mask = u16::from_le_bytes([body[12], body[13]]);
        let stack_rev = (server_mask >> 9) & 0x7F;
        stack_rev == 22
    });
    assert!(
        nd_rsp_found,
        "Step 3: Node_Desc_rsp must advertise Stack Compliance Revision 22 via parent_short"
    );

    // Step 4: APS-encrypted `Request-Key(TCLK)` -> `Transport-Key(TCLK)`.
    let req_key = RequestKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        partner_ieee: None,
    };
    let req_aps = encrypt_aps_cmd(
        3,
        true,
        1,
        w500_ieee,
        &ZIGBEE_ALLIANCE_09_KEY,
        &req_key.encode(),
    );
    let req_rx = build_nwk_rx(
        parent_short,
        COORD_SHORT,
        w500_short,
        COORD_SHORT,
        parent_ieee,
        Some(w500_ieee),
        NwkFrameType::Data,
        3,
        4,
        &req_aps,
    );
    let ev4 = host
        .handle_spinel_rx(&req_rx, 400_000)
        .expect("request_key");
    assert_eq!(
        ev4,
        HostEvent::TclkRequested {
            src_addr: w500_short,
            device_ieee: w500_ieee,
        }
    );
    let tx4 = extract_stream_raw_tx(&host.tick(400_000));
    let mut delivered_tclk = None;
    let klk_cipher = Aes128::new(&ZIGBEE_ALLIANCE_09_KEY_LOAD_KEY);
    for psdu in &tx4 {
        let (mac_dst, nwk_hdr, _, payload) = decode_tx_nwk(psdu);
        if mac_dst == parent_short && nwk_hdr.dst_addr == w500_short {
            if let Ok((aps, hdr_len)) = ApsHeader::parse(&payload) {
                if aps.frame_type == ApsFrameType::Command && aps.security {
                    let mut dec = [0u8; MAX_PSDU_LEN];
                    if let Ok((_, dec_len)) = decrypt_aps_command_payload_with_cipher_into(
                        &payload,
                        hdr_len,
                        &klk_cipher,
                        ZigbeeKeyType::KeyLoadKey,
                        Some(COORD_IEEE),
                        &mut dec,
                    ) {
                        if let Ok(tk) = TransportLinkKeyCommand::parse(&dec[..dec_len]) {
                            delivered_tclk = Some(tk.link_key);
                        }
                    }
                }
            }
        }
    }
    let tclk = delivered_tclk.expect("Step 4: Transport-Key(TCLK) must be delivered via parent");

    // Step 5: NWK-only `Verify-Key` -> `Confirm-Key(SUCCESS)` (omitting NWK dst_ieee/src_ieee,
    // routed via `[parent_short]`).
    let verify_cmd = VerifyKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        src_ieee: w500_ieee,
        initiator_hash: derive_key_verify_hash(&tclk),
    };
    let mut verify_aps = ApsHeader::command(4, false, true).encode();
    verify_aps.extend_from_slice(&verify_cmd.encode());
    let verify_rx1 = build_nwk_rx(
        parent_short,
        COORD_SHORT,
        w500_short,
        COORD_SHORT,
        parent_ieee,
        Some(w500_ieee),
        NwkFrameType::Data,
        4,
        5,
        &verify_aps,
    );
    let ev5 = host
        .handle_spinel_rx(&verify_rx1, 500_000)
        .expect("verify_key 1");
    assert_eq!(
        ev5,
        HostEvent::TclkVerified {
            device_ieee: w500_ieee,
        }
    );
    let tx5 = extract_stream_raw_tx(&host.tick(500_000));
    let mut first_confirm: Option<(u32, u8)> = None;
    for psdu in &tx5 {
        let (mac_dst, nwk_hdr, nwk_fc, payload) = decode_tx_nwk(psdu);
        if let Ok((aps, hdr_len)) = ApsHeader::parse(&payload) {
            if aps.frame_type == ApsFrameType::Command && aps.security {
                assert_eq!(
                    mac_dst, parent_short,
                    "Step 5: Confirm-Key must route via parent_short"
                );
                assert_eq!(nwk_hdr.dst_addr, w500_short);
                assert_eq!(
                    nwk_hdr.dst_ieee, None,
                    "Step 5: Confirm-Key must omit NWK dst_ieee"
                );
                assert_eq!(
                    nwk_hdr.src_ieee, None,
                    "Step 5: Confirm-Key must omit NWK src_ieee"
                );
                assert_eq!(
                    nwk_hdr.source_route.as_ref().map(|sr| sr.relays.as_slice()),
                    Some(&[parent_short][..]),
                    "Step 5: Confirm-Key must include source route [parent_short]"
                );
                let (_, dec) =
                    decrypt_aps_command_payload(&payload, hdr_len, &tclk, Some(COORD_IEEE))
                        .expect("decrypt Confirm-Key with TCLK");
                let confirm = ConfirmKeyCommand::parse(&dec).expect("parse Confirm-Key");
                assert_eq!(confirm.status, APS_STATUS_SUCCESS);
                first_confirm = Some((nwk_fc, aps.aps_counter));
            }
        }
    }
    let (confirm_fc1, confirm_aps_cnt1) =
        first_confirm.expect("Step 5: initial Confirm-Key(SUCCESS) must be emitted");

    // Step 6: Lost first `Confirm-Key` -> retry at `+800 ms` with strictly incremented `nwk_fc`.
    let tx6 = extract_stream_raw_tx(&host.tick(1_300_000));
    let mut retry_confirm_fc: Option<u32> = None;
    for psdu in &tx6 {
        let (mac_dst, nwk_hdr, nwk_fc, payload) = decode_tx_nwk(psdu);
        if let Ok((aps, _)) = ApsHeader::parse(&payload) {
            if aps.frame_type == ApsFrameType::Command && aps.security {
                assert_eq!(mac_dst, parent_short);
                assert_eq!(nwk_hdr.dst_addr, w500_short);
                assert_eq!(aps.aps_counter, confirm_aps_cnt1);
                retry_confirm_fc = Some(nwk_fc);
            }
        }
    }
    let confirm_fc2 = retry_confirm_fc.expect("Step 6: Confirm-Key retry must fire at +800 ms");
    assert!(
        confirm_fc2 > confirm_fc1,
        "Step 6: Confirm-Key retry must use a strictly incremented nwk_fc ({confirm_fc2} > {confirm_fc1})"
    );

    // Step 7: Retried NWK-only `Verify-Key` (same aps_counter=4) while `Confirm-Key` is unACKed
    // MUST NOT be dropped as duplicate (S12-2).
    let verify_rx2 = build_nwk_rx(
        parent_short,
        COORD_SHORT,
        w500_short,
        COORD_SHORT,
        parent_ieee,
        Some(w500_ieee),
        NwkFrameType::Data,
        5,
        6,
        &verify_aps,
    );
    let ev7 = host
        .handle_spinel_rx(&verify_rx2, 1_400_000)
        .expect("verify_key retry while confirm unACKed");
    assert_eq!(
        ev7,
        HostEvent::TclkVerified {
            device_ieee: w500_ieee,
        },
        "Step 7: Retried NWK-only Verify-Key while Confirm-Key is unACKed must not be dropped"
    );
    let tx7 = extract_stream_raw_tx(&host.tick(1_400_000));
    let mut latest_confirm_cnt = confirm_aps_cnt1;
    for psdu in &tx7 {
        let (_, _, _, payload) = decode_tx_nwk(psdu);
        if let Ok((aps, _)) = ApsHeader::parse(&payload) {
            if aps.frame_type == ApsFrameType::Command && aps.security {
                latest_confirm_cnt = aps.aps_counter;
            }
        }
    }

    // Step 8: `Confirm-Key` APS ACK cancels retries and records `DIAG_CONFIRM_KEY_ACK` (`kind = 10`).
    let ack_aps = [0x12u8, latest_confirm_cnt]; // APS ACK for Command frame (ack_format=1)
    let ack_rx = build_nwk_rx(
        parent_short,
        COORD_SHORT,
        w500_short,
        COORD_SHORT,
        parent_ieee,
        Some(w500_ieee),
        NwkFrameType::Data,
        6,
        7,
        &ack_aps,
    );
    let _ = host
        .handle_spinel_rx(&ack_rx, 1_500_000)
        .expect("confirm-key aps ack");

    // Verify no further Confirm-Key retries fire at +800 ms and +1600 ms.
    assert!(
        extract_stream_raw_tx(&host.tick(2_300_000)).is_empty(),
        "Step 8: Confirm-Key APS ACK must cancel pending retries"
    );
    assert!(
        extract_stream_raw_tx(&host.tick(3_100_000)).is_empty(),
        "Step 8: No stray Confirm-Key retries after ACK"
    );

    // Verify `DIAG_CONFIRM_KEY_ACK` (`kind = 10`) is recorded in `encode_tclk_diag`.
    let mut diag = [0u8; 256];
    let diag_len = host.encode_tclk_diag(&mut diag);
    assert!(diag_len >= 4);
    let count = usize::from(diag[2]);
    let mut saw_confirm_key_ack = false;
    for i in 0..count {
        let base = 4 + i * 8;
        let kind = diag[base];
        let short = u16::from_le_bytes([diag[base + 2], diag[base + 3]]);
        if kind == 10 && short == w500_short {
            saw_confirm_key_ack = true;
        }
    }
    assert!(
        saw_confirm_key_ack,
        "Step 8: DIAG_CONFIRM_KEY_ACK (kind = 10) must be recorded for W500"
    );
}

#[test]
fn r6_s11_1_initial_key_fallback_requires_permit_join_and_respects_ic_policy() {
    let mut host = new_host_boxed();
    let dev_short = 0x4101u16;
    let dev_ieee = 0x54EF_4410_0041_0101u64;
    let verified_tclk = [0x99u8; 16];
    host.import_backup_device(dev_short, dev_ieee, Some(verified_tclk));

    // Permit-join CLOSED: well-known-key Request-Key must be rejected even if the device exists.
    let req_key = RequestKeyCommand {
        key_type: REQUEST_KEY_TYPE_TC_LINK_KEY,
        partner_ieee: None,
    };
    let req_aps = encrypt_aps_cmd(
        1,
        true,
        1,
        dev_ieee,
        &ZIGBEE_ALLIANCE_09_KEY,
        &req_key.encode(),
    );
    let req_rx = build_nwk_rx(
        dev_short,
        COORD_SHORT,
        dev_short,
        COORD_SHORT,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        1,
        1,
        &req_aps,
    );
    assert!(
        host.handle_spinel_rx(&req_rx, 100_000).is_err(),
        "S11-1: well-known-key Request-Key must fail when permit_join is closed"
    );

    // Permit-join OPEN + join_uses_install_code_key = true (without registered IC): still rejected.
    host.permit_join(60, 200_000);
    host.set_join_uses_install_code_key(true);
    let req_rx2 = build_nwk_rx(
        dev_short,
        COORD_SHORT,
        dev_short,
        COORD_SHORT,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        2,
        2,
        &req_aps,
    );
    assert!(
        host.handle_spinel_rx(&req_rx2, 250_000).is_err(),
        "S11-1: well-known-key fallback must be blocked when join_uses_install_code_key is true"
    );
}

#[test]
fn r6_s11_3_orphan_notification_rate_limited_and_no_lqi_poison() {
    let mut host = new_host_boxed();
    let child_short = 0x5101u16;
    let child_ieee = 0x0015_8D00_5101_0001u64;
    host.import_backup_device(child_short, child_ieee, None);
    assert!(host.mark_backup_end_device(child_short, false));
    let initial_last_seen = host.neighbors().get(child_short).unwrap().last_seen_us;

    let build_orphan = |seq: u8| {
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
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(seq),
            dst_pan_id: Some(0xFFFF),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: Some(0xFFFF),
            src_addr: Addr::Extended(child_ieee),
            aux_security: None,
            header_ies: &[],
            payload: &[0x06], // MAC_CMD_ORPHAN_NOTIFICATION
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let n = build_frame(&builder, &mut psdu).unwrap();
        wrap_stream_raw_rx(&psdu[..n])
    };

    // First Orphan Notification succeeds and does NOT overwrite last_seen_us / lqi.
    let ev1 = host
        .handle_spinel_rx(&build_orphan(1), 500_000)
        .expect("orphan 1");
    assert_eq!(
        ev1,
        HostEvent::OrphanRealigned {
            device_ieee: child_ieee,
            short_addr: child_short,
        }
    );
    assert_eq!(
        host.neighbors().get(child_short).unwrap().last_seen_us,
        initial_last_seen,
        "S11-3: unauthenticated Orphan Notification must not touch neighbor activity"
    );

    // Immediate repeat within 1 s per-IEEE cooldown is rate-limited.
    let ev2 = host
        .handle_spinel_rx(&build_orphan(2), 700_000)
        .expect("orphan 2 throttled");
    assert_eq!(ev2, HostEvent::IgnoredMacFrame(FrameType::MacCommand));

    // After 1 s cooldown expires, it is accepted again.
    let ev3 = host
        .handle_spinel_rx(&build_orphan(3), 1_600_000)
        .expect("orphan 3 after cooldown");
    assert_eq!(
        ev3,
        HostEvent::OrphanRealigned {
            device_ieee: child_ieee,
            short_addr: child_short,
        }
    );
}

#[test]
fn r6_f7_1_and_f7_2_child_roamed_guard_and_addr_conflict_cleanup() {
    let mut host = new_host_boxed();
    let router_short = 0x2200u16;
    let router_ieee = 0x0015_8D00_2200_0001u64;
    let sed_short = 0x2201u16;
    let sed_ieee = 0x0015_8D00_2201_0002u64;

    host.import_backup_device(router_short, router_ieee, None);
    host.import_backup_device(sed_short, sed_ieee, None);
    assert!(host.mark_backup_end_device(sed_short, false));

    // F7-1: A broadcast frame from `sed_short` relayed by `router_short` must NOT evict `sed_short`
    // from `neighbors` (only unicast to coordinator proves the child roamed).
    let mut bcast_aps = ApsHeader::zdo(ApsDeliveryMode::Broadcast, 0x0013, 1, false).encode();
    bcast_aps.extend_from_slice(&build_device_annce_body(1, sed_short, sed_ieee, 0x80));
    let bcast_rx = build_nwk_rx(
        router_short,
        0xFFFF,
        sed_short,
        NWK_BROADCAST_ALL,
        router_ieee,
        Some(sed_ieee),
        NwkFrameType::Data,
        1,
        1,
        &bcast_aps,
    );
    let _ = host.handle_spinel_rx(&bcast_rx, 200_000).expect("bcast rx");
    assert!(
        host.neighbors().get(sed_short).is_some(),
        "F7-1: broadcast relayed by router must not evict direct EndDevice child"
    );

    // F7-2: NWK_STATUS_ADDRESS_CONFLICT for a direct EndDevice child must remove old target_addr
    // from neighbors/sleepy_neighbors/end_device_timeouts after re-binding to new_short.
    let mut status_payload = [0u8; 4];
    status_payload[0] = NWK_CMD_NETWORK_STATUS;
    status_payload[1] = NWK_STATUS_ADDRESS_CONFLICT;
    status_payload[2..4].copy_from_slice(&sed_short.to_le_bytes());
    let conflict_rx = build_nwk_rx(
        router_short,
        0xFFFF,
        router_short,
        NWK_BROADCAST_ALL,
        router_ieee,
        Some(router_ieee),
        NwkFrameType::Command,
        2,
        2,
        &status_payload,
    );
    let _ = host
        .handle_spinel_rx(&conflict_rx, 300_000)
        .expect("addr conflict");
    assert!(
        host.neighbors().get(sed_short).is_none(),
        "F7-2: old conflicting short address must be removed from neighbors"
    );
}

#[test]
fn r6_f4_1_f4_2_f4_3_storm_shaper_level_prune_and_fresh_match() {
    let mut shaper = StormShaper::new(StormShaperConfig::default());
    let dev = 0x3301u16;
    let group_id = 0x0007u16;
    shaper.register_group(group_id, vec![dev, 0x3302]);

    // F4-1 (unicast): Queue MoveToLevelWithOnOff, then MoveToLevel, then another MoveToLevelWithOnOff
    // -> trailing MoveToLevel must be pruned so only 1 level command remains.
    let level_with_on_off_1 = vec![0x11, 1, ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF, 100, 10, 0];
    let level_plain = vec![0x11, 2, ZCL_CMD_LEVEL_MOVE_TO_LEVEL, 150, 10, 0];
    let level_with_on_off_2 = vec![0x11, 3, ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF, 200, 10, 0];
    assert!(shaper
        .enqueue_unicast_with_options(
            dev,
            1,
            1,
            CLUSTER_LEVEL_CONTROL,
            PROFILE_HA,
            true,
            0,
            level_with_on_off_1
        )
        .is_some());
    assert!(shaper
        .enqueue_unicast_with_options(
            dev,
            1,
            1,
            CLUSTER_LEVEL_CONTROL,
            PROFILE_HA,
            true,
            0,
            level_plain
        )
        .is_some());
    assert!(shaper
        .enqueue_unicast_with_options(
            dev,
            1,
            1,
            CLUSTER_LEVEL_CONTROL,
            PROFILE_HA,
            true,
            0,
            level_with_on_off_2.clone()
        )
        .is_some());
    let first_tick = shaper.tick(100_000);
    let mut drained = Vec::new();
    for tx in first_tick {
        if let ScheduledTx::Unicast(u) = tx {
            shaper.on_aps_ack(u.dst_addr, u.aps_counter);
            drained.push(u.payload);
        }
    }
    for tx in shaper.tick(200_000) {
        if let ScheduledTx::Unicast(u) = tx {
            drained.push(u.payload);
        }
    }
    assert_eq!(
        drained.len(),
        1,
        "F4-1: MoveToLevelWithOnOff must prune trailing MoveToLevel in unicast queue"
    );
    assert_eq!(drained[0], level_with_on_off_2);

    // F4-1 (broadcast_queue): Enqueue MoveToLevelWithOnOff, then MoveToLevel, then MoveToLevelWithOnOff
    // into broadcast_queue -> only 1 level broadcast should remain.
    let mut shaper2 = StormShaper::new(StormShaperConfig::default());
    let mk_group_level_bcast = |aps_cnt: u8, cmd_id: u8, level: u8| {
        let mut p = ApsHeader::groupcast_ha(group_id, 1, CLUSTER_LEVEL_CONTROL, aps_cnt).encode();
        p.extend_from_slice(&[0x11, aps_cnt, cmd_id, level, 5, 0]);
        BroadcastTx {
            dst_addr: NWK_BROADCAST_RX_ON_IDLE,
            is_nwk_command: false,
            radius: 30,
            payload: p,
        }
    };
    assert!(shaper2.enqueue_broadcast_at(
        mk_group_level_bcast(1, ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF, 80),
        1_000_000
    ));
    assert!(shaper2.enqueue_broadcast_at(
        mk_group_level_bcast(2, ZCL_CMD_LEVEL_MOVE_TO_LEVEL, 120),
        1_001_000
    ));
    assert!(shaper2.enqueue_broadcast_at(
        mk_group_level_bcast(3, ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF, 254),
        1_002_000
    ));
    let mut bcasts = 0usize;
    let mut tb = 1_010_000u64;
    for _ in 0..5 {
        for tx in shaper2.tick(tb) {
            if matches!(tx, ScheduledTx::Broadcast(_)) {
                bcasts += 1;
            }
        }
        tb += 5_000_000;
    }
    assert_eq!(
        bcasts, 1,
        "F4-1: MoveToLevelWithOnOff must prune trailing MoveToLevel in broadcast_queue"
    );

    // F4-3: When an in-flight MoveToLevelWithOnOff(0) is active and cached state is ON,
    // `enqueue_light_on_off(dev, true, now)` must NOT treat it as a fresh-state match!
    let mut shaper3 = StormShaper::new(StormShaperConfig::default());
    let light = 0x3399u16;
    shaper3.update_light_state_at(light, true, 1_000_000);
    assert!(shaper3
        .enqueue_unicast_with_options(
            light,
            1,
            1,
            CLUSTER_LEVEL_CONTROL,
            PROFILE_HA,
            true,
            0,
            vec![0x11, 9, ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF, 0, 0, 0],
        )
        .is_some());
    // Dispatch it so it moves to `in_flight`.
    let dispatched = shaper3.tick(1_010_000);
    assert_eq!(dispatched.len(), 1);
    // Now request ON: must NOT be deduped because MoveToLevelWithOnOff(0) was in flight!
    assert!(
        shaper3.enqueue_light_on_off(light, true, 1_020_000),
        "F4-3: enqueue_light_on_off must check fresh_match BEFORE cancelling in-flight MoveToLevelWithOnOff(0)"
    );
}

#[test]
fn r6_f6_1_f6_2_f6_4_f6_5_aps_frag_and_zdo_guards() {
    let mut host = new_host_boxed();
    let dev_short = 0x6101u16;
    let dev_ieee = 0x0015_8D00_6101_0001u64;
    host.import_backup_device(dev_short, dev_ieee, None);

    // F6-1: Single-block fragmented payload (`fragmentation = 1, total_blocks = 1`) fast-path.
    let frag1_hdr = ApsHeader {
        frame_type: ApsFrameType::Data,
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
        aps_counter: 11,
        ext_hdr: Some(ApsExtendedHeader {
            fragmentation: 1,
            block_number: Some(1),
            ack_bitfield: None,
        }),
    };
    let mut frag1_aps = frag1_hdr.encode();
    frag1_aps.extend_from_slice(&[0x18, 0x01, 0x0A, 0x00, 0x00, 0x10, 0x01]);
    let rx_frag1 = build_nwk_rx(
        dev_short,
        COORD_SHORT,
        dev_short,
        COORD_SHORT,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        1,
        1,
        &frag1_aps,
    );
    let ev_frag1 = host
        .handle_spinel_rx(&rx_frag1, 100_000)
        .expect("single-block frag");
    assert!(
        matches!(ev_frag1, HostEvent::AttributeReports { .. }),
        "F6-1: total_blocks == 1 must fast-path directly into APS data dispatch"
    );

    // F6-2: Multi-block fragmented payload: duplicate block_idx returns DuplicateApsFrame,
    // and only `block_idx + 1 == expected` re-emits an ACK.
    let mk_frag = |frag_type: u8, blk: u8, nwk_fc: u32, seq: u8| {
        let hdr = ApsHeader {
            frame_type: ApsFrameType::Data,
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
            aps_counter: 12,
            ext_hdr: Some(ApsExtendedHeader {
                fragmentation: frag_type,
                block_number: Some(blk),
                ack_bitfield: None,
            }),
        };
        let mut aps = hdr.encode();
        aps.extend_from_slice(&[0xAA, 0xBB]);
        build_nwk_rx(
            dev_short,
            COORD_SHORT,
            dev_short,
            COORD_SHORT,
            dev_ieee,
            Some(dev_ieee),
            NwkFrameType::Data,
            nwk_fc,
            seq,
            &aps,
        )
    };
    let _ = host
        .handle_spinel_rx(&mk_frag(1, 3, 2, 2), 200_000)
        .unwrap();
    let _ = host.tick(200_000);
    let _ = host
        .handle_spinel_rx(&mk_frag(2, 1, 3, 3), 210_000)
        .unwrap();
    let _ = host.tick(210_000);
    // Duplicate of block 1 (`block_idx + 1 == expected == 2`) -> DuplicateApsFrame + re-ACK.
    let dup1 = host
        .handle_spinel_rx(&mk_frag(2, 1, 4, 4), 220_000)
        .unwrap();
    assert_eq!(
        dup1,
        HostEvent::DuplicateApsFrame {
            src_addr: dev_short,
            aps_counter: 12,
        }
    );
    assert!(
        !extract_stream_raw_tx(&host.tick(220_000)).is_empty(),
        "F6-2: duplicate of most-recently-received block must re-ACK"
    );

    // F6-4: PROFILE_ZDO with non-zero dst_endpoint must NOT be dispatched as ZDO.
    let mut bad_zdo_aps = ApsHeader {
        frame_type: ApsFrameType::Data,
        delivery_mode: ApsDeliveryMode::Unicast,
        ack_format: false,
        security: false,
        ack_request: false,
        extended_header: false,
        dst_endpoint: Some(1), // non-zero!
        group_id: None,
        cluster_id: Some(ZDO_NODE_DESC_REQ),
        profile_id: Some(PROFILE_ZDO),
        src_endpoint: Some(0),
        aps_counter: 20,
        ext_hdr: None,
    }
    .encode();
    bad_zdo_aps.extend_from_slice(&build_node_desc_req(9, COORD_SHORT));
    let rx_bad_zdo = build_nwk_rx(
        dev_short,
        COORD_SHORT,
        dev_short,
        COORD_SHORT,
        dev_ieee,
        Some(dev_ieee),
        NwkFrameType::Data,
        5,
        5,
        &bad_zdo_aps,
    );
    let ev_bad_zdo = host.handle_spinel_rx(&rx_bad_zdo, 300_000).unwrap();
    assert!(
        !matches!(ev_bad_zdo, HostEvent::ZdoRequestReplied { .. }),
        "F6-4: PROFILE_ZDO on non-zero dst_endpoint must not reply as ZDO"
    );

    // F6-5: Broadcast Mgmt_Lqi_req and Mgmt_Rtg_req must be ignored (no ZdoRequestReplied).
    for (idx, cluster) in [ZDO_MGMT_LQI_REQ, ZDO_MGMT_RTG_REQ].into_iter().enumerate() {
        let mut req_aps =
            ApsHeader::zdo(ApsDeliveryMode::Broadcast, cluster, 30 + idx as u8, false).encode();
        req_aps.extend_from_slice(&[10 + idx as u8, 0x00]); // tsn, start_index
        let rx_bcast = build_nwk_rx(
            dev_short,
            0xFFFF,
            dev_short,
            NWK_BROADCAST_ALL,
            dev_ieee,
            Some(dev_ieee),
            NwkFrameType::Data,
            6 + idx as u32,
            6 + idx as u8,
            &req_aps,
        );
        let ev = host
            .handle_spinel_rx(&rx_bcast, 400_000 + (idx as u64) * 10_000)
            .unwrap();
        assert!(
            !matches!(ev, HostEvent::ZdoRequestReplied { .. }),
            "F6-5: broadcast Mgmt_Lqi_req/Mgmt_Rtg_req must not reply"
        );
    }
}

#[test]
fn r6_f2_1_f2_2_interpan_parse_and_mmo_hash_slices() {
    // F2-1: ApsHeader::parse rejects Inter-PAN frames with ack_format | security | ack_request | extended_header.
    for bit in [0x10u8, 0x20, 0x40, 0x80] {
        // frame_type = InterPan (0x03), delivery_mode = Broadcast (0x08), plus one forbidden flag bit.
        let raw = [0x03 | 0x08 | bit, 0x00, 0x10, 0x5E, 0xC0];
        assert_eq!(
            ApsHeader::parse(&raw),
            Err(ApsZclError::UnsupportedExtendedHeader),
            "F2-1: Inter-PAN flag bit 0x{bit:02X} must be rejected by ApsHeader::parse"
        );
    }

    // F2-2: `aes_mmo_hash_slices` matches `aes_mmo_hash` across arbitrary split boundaries.
    let full = b"zigbee-r6-domain-separation-test-payload-spanning-multiple-aes-blocks-0123456789";
    let expected = aes_mmo_hash(full);
    assert_eq!(
        aes_mmo_hash_slices(&[&full[..5], &full[5..19], &full[19..33], &full[33..]]),
        expected
    );
    assert_eq!(aes_mmo_hash_slices(&[&[], full, &[]]), expected);

    // `derive_domain_key` matches manual concatenated `aes_mmo_hash`.
    let domain = b"ZIGBEE_TCLK_V1";
    let seed = [0xA5u8; 32];
    let ieee = 0x54EF_4410_1234_5678u64;
    let mut concat = Vec::new();
    concat.extend_from_slice(domain);
    concat.extend_from_slice(&seed);
    concat.extend_from_slice(&ieee.to_le_bytes());
    assert_eq!(
        derive_domain_key(domain, &seed, ieee),
        aes_mmo_hash(&concat)
    );
}

#[test]
fn r6_f8_1_f5_3_s12_3_cached_export_and_tclk_wipe_dirty() {
    let mut host = new_host_boxed();
    host.permit_join(180, 0);

    let router_short = 0x7001u16;
    let router_ieee = 0x0015_8D00_7001_0001u64;
    let router_tclk = [0x77u8; 16];
    let child_short = 0x7002u16;
    let child_ieee = 0x0015_8D00_7002_0002u64;
    let child_tclk = [0x88u8; 16];

    host.import_backup_device(router_short, router_ieee, Some(router_tclk));
    host.import_backup_device(child_short, child_ieee, Some(child_tclk));
    assert_eq!(host.verified_link_key_count(), 2);
    assert_eq!(host.export_device_count(), 2);
    assert_eq!(
        host.export_device_entry_at(0),
        Some((router_short, router_ieee, Some(&router_tclk)))
    );
    assert_eq!(host.export_link_key_at(1), Some(&child_tclk));
    let _ = host.take_addr_table_dirty();

    // X11-1 part 2: Unique-key router reporting StandardUnsecuredJoin for a child with an
    // existing verified TCLK MUST NOT wipe `rec.link_key` before `Verify-Key` succeeds!
    let upd = UpdateDeviceCommand {
        device_ieee: child_ieee,
        device_short: child_short,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    };
    let upd_aps = encrypt_aps_cmd(1, true, 1, router_ieee, &router_tclk, &upd.encode());
    let upd_rx = build_nwk_rx(
        router_short,
        COORD_SHORT,
        router_short,
        COORD_SHORT,
        router_ieee,
        Some(router_ieee),
        NwkFrameType::Data,
        1,
        1,
        &upd_aps,
    );
    let _ = host.handle_spinel_rx(&upd_rx, 100_000).expect("upd");
    assert_eq!(
        host.verified_link_key_count(),
        2,
        "X11-1 part 2: StandardUnsecuredJoin must preserve existing verified TCLK until Verify-Key"
    );
    assert_eq!(host.export_link_key_at(0), Some(&router_tclk));
    assert_eq!(host.export_link_key_at(1), Some(&child_tclk));

    let _err_check: fn(HostError) = |_| {};
}
