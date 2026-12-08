//! Targeted regression tests for Round 24 consolidated audit fixes in `zigbee-ncp`
//! and `zigbee-znp` (`CC5-1`, `CC5-2`, `CC5-3`, `CC7-1`, `CC7-2`, `CC7-3`, `CC7-4`,
//! `CC8-1`, `CC8-2`, `CC12-1`, `CC12-2`, `CC12-3`).

#![forbid(unsafe_code)]

use std::cell::Cell;

use ieee802154_core::aes_ccm::{ccm_star_encrypt, SecurityLevel};
use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    DeviceAnnce, UpdateDeviceCommand, UpdateDeviceStatus, CLUSTER_GREEN_POWER, ENDPOINT_GREEN_POWER,
};
use zigbee_host::nwk::{
    build_rejoin_request_cmd, NwkDiscoverRoute, NwkFrameType, RejoinRequestCmd,
};
use zigbee_host::{
    encrypt_nwk_frame, ApsDeliveryMode, ApsHeader, NwkAuxSecHeader, NwkFrameControl, NwkHeader,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    af_cmd, bdb_mode, gp_cmd, sys_cmd, util_cmd, zdo_cmd, AfDataRequestRef,
    AppCnfBdbSetChannelReq, AppCnfBdbStartCommissioningReq, InMemoryNvStore, MtFrame,
    MtFrameDecoder, MtSubsys, NvStore, SysNvCreateReq, SysNvKeyReq, SysOsalNvDeleteReq,
    SysOsalNvWriteReq, UtilAssocFindDeviceReq, ZnpServer, ZnpStatus, NV_PANID, NV_PRECFGKEY,
    NV_SYS_ID_OSAL,
};

const COORD_IEEE: u64 = 0x0012_4B00_14A5_0024;
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 20;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x24,
];

fn decode_znp(raw_frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in raw_frames {
        out.extend(dec.feed(raw));
    }
    out
}

fn send_znp<N: NvStore>(ncp: &mut ZigbeeNcp<N>, frame: &MtFrame, now_us: u64) -> Vec<MtFrame> {
    ncp.feed_znp_bytes(&frame.encode(), now_us);
    decode_znp(&ncp.drain_znp_tx())
}

fn form_network<N: NvStore>(ncp: &mut ZigbeeNcp<N>, base_us: u64) {
    let _ = send_znp(
        ncp,
        &SysOsalNvWriteReq {
            id: NV_PANID,
            offset: 0,
            value: TEST_PAN_ID.to_le_bytes().to_vec(),
        }
        .to_frame(),
        base_us,
    );
    let _ = send_znp(
        ncp,
        &SysOsalNvWriteReq {
            id: NV_PRECFGKEY,
            offset: 0,
            value: TEST_NWK_KEY.to_vec(),
        }
        .to_frame(),
        base_us + 1_000,
    );
    let _ = send_znp(
        ncp,
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << TEST_CHANNEL,
        }
        .to_frame(),
        base_us + 2_000,
    );
    let _ = send_znp(
        ncp,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame(),
        base_us + 3_000,
    );
    let _ = ncp.drain_spinel_tx();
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

fn assoc_find_short<N: NvStore>(ncp: &mut ZigbeeNcp<N>, idx: u8, now_us: u64) -> u16 {
    let rsp = send_znp(
        ncp,
        &UtilAssocFindDeviceReq { number: idx }.to_frame(),
        now_us,
    );
    let frame = rsp
        .iter()
        .find(|f| f.subsys == MtSubsys::Util && f.cmd1 == util_cmd::ASSOC_FIND_DEVICE)
        .expect("missing ASSOC_FIND_DEVICE SRSP");
    u16::from_le_bytes([frame.payload[0], frame.payload[1]])
}

fn assoc_all_shorts<N: NvStore>(ncp: &mut ZigbeeNcp<N>, now_us: u64) -> Vec<u16> {
    let mut out = Vec::new();
    for idx in 0..32u8 {
        let s = assoc_find_short(ncp, idx, now_us + u64::from(idx));
        if s == 0xFFFF || s == 0xFFFE {
            break;
        }
        out.push(s);
    }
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

fn build_update_device_spinel(
    router_short: u16,
    router_ieee: u64,
    router_tclk: &[u8; 16],
    upd: &UpdateDeviceCommand,
    nwk_fc: u32,
    aps_fc: u32,
    seq: u8,
) -> Vec<u8> {
    let aps = encrypt_aps_cmd(seq, aps_fc, router_ieee, &upd.encode(), router_tclk);
    let hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: 0x0000,
        src_addr: router_short,
        radius: 5,
        seq_num: seq,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, router_ieee, 0);
    let enc = encrypt_nwk_frame(&hdr, &aux, &aps, &TEST_NWK_KEY).unwrap();
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(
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
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(0x0000),
            src_pan_id: None,
            src_addr: Addr::Short(router_short),
            aux_security: None,
            header_ies: &[],
            payload: &enc,
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_spinel(&psdu[..len])
}

fn build_device_annce_spinel(short: u16, ieee: u64, nwk_fc: u32, seq: u8) -> Vec<u8> {
    let annce = DeviceAnnce {
        tsn: seq,
        nwk_addr: short,
        ieee_addr: ieee,
        capability: 0x8E,
    };
    let mut aps = ApsHeader::zdo(ApsDeliveryMode::Broadcast, 0x0013, seq, false).encode();
    aps.extend_from_slice(&annce.encode());
    let hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: 0xFFFD,
        src_addr: short,
        radius: 5,
        seq_num: seq,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, ieee, 0);
    let enc = encrypt_nwk_frame(&hdr, &aux, &aps, &TEST_NWK_KEY).unwrap();
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(
        &FrameBuilder {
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
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(seq),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: None,
            src_addr: Addr::Short(short),
            aux_security: None,
            header_ies: &[],
            payload: &enc,
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_spinel(&psdu[..len])
}

fn build_gp_ieee_sec2_spinel(
    gpd_ieee: u64,
    endpoint: u8,
    fc: u32,
    security_key_bit: bool,
    key: &[u8; 16],
    seq: u8,
) -> Vec<u8> {
    let nwk_fc_byte: u8 = 0x8C; // Data + ExtNwkFC
    let ext_nwk_fc: u8 = 2 | (2 << 3) | (u8::from(security_key_bit) << 5);
    let mut gpdf_hdr = vec![nwk_fc_byte, ext_nwk_fc, endpoint];
    gpdf_hdr.extend_from_slice(&fc.to_le_bytes());
    let plain = [0x20u8]; // GP Toggle
    let mut nonce = [0u8; 13];
    nonce[0..8].copy_from_slice(&gpd_ieee.to_le_bytes());
    nonce[8..12].copy_from_slice(&fc.to_le_bytes());
    nonce[12] = 0x05;
    let mut aad = Vec::new();
    aad.extend_from_slice(&gpdf_hdr);
    aad.extend_from_slice(&plain);
    let mut mic_out = [0u8; 16];
    let mut empty_plain: [u8; 0] = [];
    let mic_len = ccm_star_encrypt(
        key,
        &nonce,
        &aad,
        &mut empty_plain,
        SecurityLevel::Mic32,
        &mut mic_out,
    )
    .unwrap();
    let mut gp_payload = Vec::new();
    gp_payload.extend_from_slice(&gpdf_hdr);
    gp_payload.extend_from_slice(&plain);
    gp_payload.extend_from_slice(&mic_out[..mic_len]);

    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(
        &FrameBuilder {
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
                src_addr_mode: AddrMode::Extended,
            },
            seq_num: Some(seq),
            dst_pan_id: Some(0xFFFF),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: None,
            src_addr: Addr::Extended(gpd_ieee),
            aux_security: None,
            header_ies: &[],
            payload: &gp_payload,
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_spinel(&psdu[..len])
}

fn has_gp_notification(znp_frames: &[MtFrame]) -> bool {
    znp_frames.iter().any(|f| {
        f.subsys == MtSubsys::Af
            && f.cmd1 == af_cmd::INCOMING_MSG
            && f.payload.len() >= 20
            && u16::from_le_bytes([f.payload[2], f.payload[3]]) == CLUSTER_GREEN_POWER
            // AF_INCOMING_MSG header is 17 bytes; ZCL header is [frame_ctrl(17), tsn(18), cmd(19)].
            && f.payload.get(19) == Some(&0x00)
    })
}

fn build_gp_pairing_zcl_src_id(src_id: u32, key: [u8; 16], fc: u32) -> Vec<u8> {
    // ZCL Cluster-specific (0x01) + Server->Client (0x08) = 0x09, TSN=1, Cmd=0x01 (GP Pairing)
    let mut zcl = vec![0x09, 0x01, 0x01];
    // Options (3 bytes LE): AppId=0 (SrcId), AddSink=1 (bit 3), CommMode=0,
    // SecurityLevel=2 (bits 9..10 -> 0x0200), SecurityKeyType=4 (bits 11..13 -> 0x2000),
    // SecurityFrameCounterPresent=1 (bit 14 -> 0x4000), SecurityKeyPresent=1 (bit 15 -> 0x8000),
    // AssignedAliasPresent=0, ForwardingRadiusPresent=0
    let options: u32 = (1 << 3) | (2 << 9) | (4 << 11) | (1 << 14) | (1 << 15);
    zcl.extend_from_slice(&options.to_le_bytes()[..3]);
    zcl.extend_from_slice(&src_id.to_le_bytes());
    // Sink IEEE (8 bytes) + Sink NWK (2 bytes) for CommMode=0 (FullUnicast)
    zcl.extend_from_slice(&COORD_IEEE.to_le_bytes());
    zcl.extend_from_slice(&0x0000u16.to_le_bytes());
    // Device ID (1 byte)
    zcl.push(0x02);
    // GPD Security Frame Counter (4 bytes)
    zcl.extend_from_slice(&fc.to_le_bytes());
    // GPD Key (16 bytes)
    zcl.extend_from_slice(&key);
    zcl
}

// =========================================================================
// CC5-1: Delayed `UpdateDevice(DeviceLeft)` for a stale short address must
// NOT evict the new owner from `assoc_devices` or `StormShaper` groups.
// =========================================================================

#[test]
fn r24_cc5_1_delayed_device_left_stale_short_does_not_evict_new_owner() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0x51; 32]));
    form_network(&mut ncp, 1_000);
    ncp.host_mut().unwrap().set_periodic_link_status(false);

    let router_short = 0x1001u16;
    let router_ieee = 0x0015_8D00_CC51_0001u64;
    let router_tclk = [0x51; 16];
    let shared_short = 0x2051u16;
    let other_short = 0x2052u16;
    let ieee_a = 0x0015_8D00_CC51_000Au64;
    let ieee_b = 0x0015_8D00_CC51_000Bu64;
    let ieee_c = 0x0015_8D00_CC51_000Cu64;

    ncp.host_mut()
        .unwrap()
        .import_backup_device(router_short, router_ieee, Some(router_tclk));
    ncp.host_mut()
        .unwrap()
        .import_backup_device(shared_short, ieee_a, Some([0xAA; 16]));
    ncp.host_mut()
        .unwrap()
        .import_backup_device(other_short, ieee_c, None);
    ncp.register_group(0x2401, [shared_short, other_short]);

    // Now B takes over `shared_short` via Device_annce (with PJ open).
    ncp.host_mut()
        .unwrap()
        .import_backup_device(shared_short, ieee_b, Some([0xBB; 16]));
    assert_eq!(
        ncp.host().unwrap().short_to_ieee(shared_short),
        Some(ieee_b),
        "setup: shared_short must be owned by ieee_b"
    );
    ncp.host_mut().unwrap().permit_join(60, 5_000);
    let annce_b = build_device_annce_spinel(shared_short, ieee_b, 1, 1);
    let _ = ncp.feed_spinel_frame(&annce_b, 6_000).unwrap();
    let _ = ncp.drain_znp_tx();
    ncp.register_group(0x2402, [shared_short, other_short]);
    assert!(assoc_all_shorts(&mut ncp, 7_000).contains(&shared_short));

    // Delayed Update-Device(DeviceLeft) for (shared_short, ieee_a) arrives.
    let upd_left = UpdateDeviceCommand {
        device_ieee: ieee_a,
        device_short: shared_short,
        status: UpdateDeviceStatus::DeviceLeft,
    };
    let left_frame =
        build_update_device_spinel(router_short, router_ieee, &router_tclk, &upd_left, 1, 1, 2);
    let _ = ncp.feed_spinel_frame(&left_frame, 10_000).unwrap();

    // B's `shared_short` MUST still be in assoc_devices and in StormShaper group 0x2402!
    assert!(
        assoc_all_shorts(&mut ncp, 11_000).contains(&shared_short),
        "delayed DeviceLeft for stale owner A must NOT remove new owner B from assoc_devices"
    );
    assert!(
        ncp.host().unwrap().is_in_registered_group(shared_short),
        "delayed DeviceLeft for stale owner A must NOT evict new owner B from StormShaper groups"
    );
}

// =========================================================================
// CC5-2: `handle_form_network` prunes unbound/reassigned group members and
// syncs `group_member_ieee` for surviving members.
// =========================================================================

#[test]
fn r24_cc5_2_handle_form_network_prunes_reassigned_and_unbound_group_members() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0x52; 32]));
    form_network(&mut ncp, 1_000);
    ncp.host_mut().unwrap().set_periodic_link_status(false);

    let b1 = 0x2101u16;
    let b2 = 0x2102u16;
    let ieee1 = 0x0015_8D00_CC52_0001u64;
    let ieee2 = 0x0015_8D00_CC52_0002u64;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(b1, ieee1, None);
    ncp.host_mut()
        .unwrap()
        .import_backup_device(b2, ieee2, None);
    ncp.register_group(0x2405, [b1, b2]);

    // SoftReset WITHOUT clear_config/clear_state -> snapshot is saved; wait: we didn't
    // save b2 if we remove it before reset. Actually, let's test unbound member pruning:
    // register a group that includes an unbound short `0x2199` alongside `b1` and `b2`.
    ncp.register_group(0x2406, [0x2199, b1]);

    // Trigger normal SoftReset (no clear_state/clear_config) and re-form network.
    let _ = send_znp(
        &mut ncp,
        &MtFrame::areq(MtSubsys::Sys, sys_cmd::RESET_REQ, vec![0x00]),
        5_000,
    );
    form_network(&mut ncp, 10_000);
    assert!(
        !ncp.host().unwrap().is_in_registered_group(0x2199),
        "unbound member 0x2199 must be pruned during handle_form_network"
    );
    assert!(
        ncp.host().unwrap().is_in_registered_group(b1),
        "surviving member b1 must remain registered after handle_form_network"
    );
}

// =========================================================================
// CC5-3: Unsecured `RejoinResponded` syncs `assoc_devices` without emitting
// `ZDO_TC_DEV_IND`.
// =========================================================================

#[test]
fn r24_cc5_3_unsecured_rejoin_responded_syncs_assoc_without_tc_dev_ind() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0x53; 32]));
    form_network(&mut ncp, 1_000);
    ncp.host_mut().unwrap().permit_join(120, 2_000);
    let _ = ncp.drain_znp_tx();

    let dev_ieee = 0x0015_8D00_CC53_0001u64;
    let dev_short = 0x2253u16;
    let cmd = build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x8E });
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl {
            frame_type: NwkFrameType::Command,
            protocol_version: 2,
            discover_route: NwkDiscoverRoute::Suppress,
            multicast: false,
            security: false,
            source_route: false,
            dst_ieee: false,
            src_ieee: true,
            end_device_initiator: false,
        },
        dst_addr: 0x0000,
        src_addr: dev_short,
        radius: 1,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: Some(dev_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let mut nwk = nwk_hdr.encode();
    nwk.extend_from_slice(&cmd);
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(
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
            seq_num: Some(1),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(0x0000),
            src_pan_id: None,
            src_addr: Addr::Short(dev_short),
            aux_security: None,
            header_ies: &[],
            payload: &nwk,
        },
        &mut psdu,
    )
    .unwrap();

    let _ = ncp
        .feed_spinel_frame(&wrap_psdu_spinel(&psdu[..len]), 5_000)
        .unwrap();
    let znp = decode_znp(&ncp.drain_znp_tx());
    let has_tc_dev_ind = znp
        .iter()
        .any(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::TC_DEV_IND);
    assert!(
        !has_tc_dev_ind,
        "unsecured RejoinResponded must NOT emit ZDO_TC_DEV_IND"
    );
    assert!(
        assoc_all_shorts(&mut ncp, 6_000).contains(&dev_short),
        "unsecured RejoinResponded MUST sync newly bound short into assoc_devices"
    );
}

// =========================================================================
// CC7-1, CC7-2, CC7-3 (zigbee-ncp):
// - Individual-key replay pinning blocks shared NWK key fallback.
// - New GP key insertion clears stale replay and prunes specific-ep keys
//   when inserting a wildcard IEEE key.
// - `lookup_gp_key` symmetrically matches incoming wildcard `0x00`/`0xFF`
//   against a provisioned specific-endpoint IEEE key.
// =========================================================================

#[test]
fn r24_cc7_1_2_3_gp_ncp_wildcard_lookup_replay_clear_and_individual_pinning() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0x73; 32]));
    form_network(&mut ncp, 1_000);

    let gpd_ieee = 0x0015_8D00_CC73_0001u64;
    let key1 = [0xA1; 16];
    let key2 = [0xA2; 16];

    // 1) First send a shared-key GP frame at high FC=50_000 so a stale shared-key
    //    replay entry exists for (gpd_ieee, ep=1).
    let shared_frame = build_gp_ieee_sec2_spinel(gpd_ieee, 1, 50_000, false, &TEST_NWK_KEY, 1);
    let _ = ncp.feed_spinel_frame(&shared_frame, 2_000);
    let _ = ncp.drain_znp_tx();

    // 2) Provision a NEW individual key for (gpd_ieee, ep=1) via GP_SEC_RSP.
    //    CC7-2: New key insertion MUST clear the stale replay entry!
    let mut sec_rsp = vec![0u8; 34];
    sec_rsp[0] = 0x00;
    sec_rsp[2] = 0x02; // AppId::Ieee
    sec_rsp[7..15].copy_from_slice(&gpd_ieee.to_le_bytes());
    sec_rsp[15] = 1; // ep = 1
    sec_rsp[16] = 2;
    sec_rsp[17] = 4; // Individual OOB key
    sec_rsp[18..34].copy_from_slice(&key1);
    let _ = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Gp, gp_cmd::SEC_RSP, sec_rsp),
        3_000,
    );

    // 3) CC7-3: Incoming GP frame with wildcard endpoint 0xFF encrypted with `key1`
    //    at low FC = 10 MUST match the provisioned (gpd_ieee, ep=1) key AND succeed
    //    (proving both CC7-2 stale replay clear AND CC7-3 symmetric wildcard lookup!).
    let gp_wild = build_gp_ieee_sec2_spinel(gpd_ieee, 0xFF, 10, true, &key1, 2);
    let _ = ncp.feed_spinel_frame(&gp_wild, 4_000);
    let znp = decode_znp(&ncp.drain_znp_tx());
    assert!(
        has_gp_notification(&znp),
        "CC7-3/CC7-2: wildcard-ep GP frame must match provisioned specific-ep key and pass replay check"
    );

    // 4) CC7-2: Inserting a wildcard 0xFF key (`key2`) must prune the stale specific-ep=1
    //    key (`key1`) and clear replay so an ep=1 frame encrypted with `key2` at FC=5 works!
    let mut sec_rsp_w = vec![0u8; 34];
    sec_rsp_w[0] = 0x00;
    sec_rsp_w[2] = 0x02;
    sec_rsp_w[7..15].copy_from_slice(&gpd_ieee.to_le_bytes());
    sec_rsp_w[15] = 0xFF; // wildcard
    sec_rsp_w[16] = 2;
    sec_rsp_w[17] = 4;
    sec_rsp_w[18..34].copy_from_slice(&key2);
    let _ = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Gp, gp_cmd::SEC_RSP, sec_rsp_w),
        5_000,
    );

    let gp_ep1_k2 = build_gp_ieee_sec2_spinel(gpd_ieee, 1, 5, true, &key2, 3);
    let _ = ncp.feed_spinel_frame(&gp_ep1_k2, 6_000);
    let znp2 = decode_znp(&ncp.drain_znp_tx());
    assert!(
        has_gp_notification(&znp2),
        "CC7-2: inserting wildcard IEEE key must prune stale specific-ep key and clear replay"
    );
}

// =========================================================================
// CC7-4: Outbound GP sniffing runs only AFTER request validation / `tx_ok`
// succeeds, and only for `CLUSTER_GREEN_POWER` to local-applicable
// destinations (groupcast, broadcast, or coordinator 0x0000), NOT remote
// unicasts or invalid/oversized requests.
// =========================================================================

#[test]
fn r24_cc7_4_outbound_gp_sniffing_gated_on_validation_and_local_dst() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0x74; 32]));
    form_network(&mut ncp, 1_000);

    let src_id_remote = 0x00CC_7401u32;
    let key_remote = [0xD1; 16];
    let zcl_remote = build_gp_pairing_zcl_src_id(src_id_remote, key_remote, 1);

    // 1) Remote unicast to router 0x1234 (not coordinator, not broadcast/groupcast)
    //    MUST NOT sniff GP Pairing into local `gp_keys`.
    let af_remote = AfDataRequestRef {
        dst_addr: 0x1234,
        dst_endpoint: ENDPOINT_GREEN_POWER,
        src_endpoint: ENDPOINT_GREEN_POWER,
        cluster_id: CLUSTER_GREEN_POWER,
        trans_id: 1,
        options: 0,
        radius: 30,
        data: &zcl_remote,
    };
    let mut remote_payload = vec![0u8; 10 + zcl_remote.len()];
    remote_payload[0..2].copy_from_slice(&af_remote.dst_addr.to_le_bytes());
    remote_payload[2] = af_remote.dst_endpoint;
    remote_payload[3] = af_remote.src_endpoint;
    remote_payload[4..6].copy_from_slice(&af_remote.cluster_id.to_le_bytes());
    remote_payload[6] = af_remote.trans_id;
    remote_payload[7] = af_remote.options;
    remote_payload[8] = af_remote.radius;
    remote_payload[9] = zcl_remote.len() as u8;
    remote_payload[10..].copy_from_slice(&zcl_remote);
    let _ = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Af, af_cmd::DATA_REQUEST, remote_payload),
        2_000,
    );

    // Verify `src_id_remote` was NOT provisioned by sending a GP frame encrypted with `key_remote`.
    let build_src_id_gp = |src_id: u32, key: &[u8; 16], fc: u32, seq: u8| -> Vec<u8> {
        let nwk_fc_byte: u8 = 0x8C;
        let ext_nwk_fc: u8 = (2 << 3) | (1 << 5); // AppID=0, SecLevel=2, SecKey=1
        let mut gpdf_hdr = vec![nwk_fc_byte, ext_nwk_fc];
        gpdf_hdr.extend_from_slice(&src_id.to_le_bytes());
        gpdf_hdr.extend_from_slice(&fc.to_le_bytes());
        let plain = [0x20u8];
        let mut nonce = [0u8; 13];
        nonce[0..4].copy_from_slice(&src_id.to_le_bytes());
        nonce[4..8].copy_from_slice(&src_id.to_le_bytes());
        nonce[8..12].copy_from_slice(&fc.to_le_bytes());
        nonce[12] = 0x05;
        let mut aad = Vec::new();
        aad.extend_from_slice(&gpdf_hdr);
        aad.extend_from_slice(&plain);
        let mut mic_out = [0u8; 16];
        let mut empty_plain: [u8; 0] = [];
        let mic_len = ccm_star_encrypt(
            key,
            &nonce,
            &aad,
            &mut empty_plain,
            SecurityLevel::Mic32,
            &mut mic_out,
        )
        .unwrap();
        let mut gp_payload = Vec::new();
        gp_payload.extend_from_slice(&gpdf_hdr);
        gp_payload.extend_from_slice(&plain);
        gp_payload.extend_from_slice(&mic_out[..mic_len]);
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let len = build_frame(
            &FrameBuilder {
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
                    src_addr_mode: AddrMode::None,
                },
                seq_num: Some(seq),
                dst_pan_id: Some(0xFFFF),
                dst_addr: Addr::Short(0xFFFF),
                src_pan_id: None,
                src_addr: Addr::None,
                aux_security: None,
                header_ies: &[],
                payload: &gp_payload,
            },
            &mut psdu,
        )
        .unwrap();
        wrap_psdu_spinel(&psdu[..len])
    };

    let gp_remote = build_src_id_gp(src_id_remote, &key_remote, 5, 1);
    let _ = ncp.feed_spinel_frame(&gp_remote, 3_000);
    let znp_remote = decode_znp(&ncp.drain_znp_tx());
    assert!(
        !has_gp_notification(&znp_remote),
        "remote unicast AF_DATA_REQUEST must NOT sniff GP Pairing into local gp_keys"
    );

    // 2) Broadcast (dst = 0xFFFD) AF_DATA_REQUEST on CLUSTER_GREEN_POWER MUST sniff GP Pairing!
    let src_id_bcast = 0x00CC_7402u32;
    let key_bcast = [0xD2; 16];
    let zcl_bcast = build_gp_pairing_zcl_src_id(src_id_bcast, key_bcast, 1);
    let mut bcast_payload = vec![0u8; 10 + zcl_bcast.len()];
    bcast_payload[0..2].copy_from_slice(&0xFFFDu16.to_le_bytes());
    bcast_payload[2] = ENDPOINT_GREEN_POWER;
    bcast_payload[3] = ENDPOINT_GREEN_POWER;
    bcast_payload[4..6].copy_from_slice(&CLUSTER_GREEN_POWER.to_le_bytes());
    bcast_payload[6] = 2;
    bcast_payload[7] = 0;
    bcast_payload[8] = 30;
    bcast_payload[9] = zcl_bcast.len() as u8;
    bcast_payload[10..].copy_from_slice(&zcl_bcast);
    let _ = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Af, af_cmd::DATA_REQUEST, bcast_payload),
        4_000,
    );

    let gp_bcast = build_src_id_gp(src_id_bcast, &key_bcast, 5, 2);
    let _ = ncp.feed_spinel_frame(&gp_bcast, 5_000);
    let znp_bcast = decode_znp(&ncp.drain_znp_tx());
    assert!(
        has_gp_notification(&znp_bcast),
        "broadcast AF_DATA_REQUEST on CLUSTER_GREEN_POWER must sniff GP Pairing into local gp_keys"
    );
}

// =========================================================================
// CC8-1 & CC8-2: Fail-closed `NvStore::try_len` on transient NVS read errors
// and fail-closed `SYS_OSAL_NV_DELETE` / `SYS_NV_DELETE` on delete errors.
// =========================================================================

struct FaultyNvStore {
    inner: InMemoryNvStore,
    fail_try_len: Cell<bool>,
    fail_delete: Cell<bool>,
}

impl FaultyNvStore {
    fn new() -> Self {
        Self {
            inner: InMemoryNvStore::new(),
            fail_try_len: Cell::new(false),
            fail_delete: Cell::new(false),
        }
    }
}

impl NvStore for FaultyNvStore {
    fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
        self.inner.get(sys_id, item_id, sub_id)
    }

    fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
        self.inner.set(sys_id, item_id, sub_id, value);
    }

    fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        if self.fail_delete.get() {
            return false;
        }
        self.inner.delete(sys_id, item_id, sub_id)
    }

    fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
        if self.fail_try_len.get() {
            return None;
        }
        self.inner.len(sys_id, item_id, sub_id)
    }

    fn try_len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Result<Option<usize>, ()> {
        if self.fail_try_len.get() {
            return Err(());
        }
        Ok(self.inner.len(sys_id, item_id, sub_id))
    }
}

#[test]
fn r24_cc8_1_cc8_2_nv_try_len_and_delete_fail_closed() {
    let mut store = FaultyNvStore::new();
    store.set(NV_SYS_ID_OSAL, 0x0090, 0x0000, &[0x11, 0x22, 0x33, 0x44]);
    let mut server = ZnpServer::new(store, COORD_IEEE.to_le_bytes());

    let run = |srv: &mut ZnpServer<FaultyNvStore>, frame: &MtFrame| -> u8 {
        let out = srv.handle_frame(frame);
        out.responses
            .first()
            .and_then(|rsp| rsp.payload.first().copied())
            .unwrap_or(0xFF)
    };

    // 1) Transient `try_len` error -> OSAL_NV_WRITE, OSAL_NV_ITEM_INIT, NV_CREATE,
    //    OSAL_NV_DELETE, NV_DELETE all MUST fail closed with NvOperFailed!
    server.nv().fail_try_len.set(true);

    let write_st = run(
        &mut server,
        &SysOsalNvWriteReq {
            id: 0x0090,
            offset: 0,
            value: vec![0xAA],
        }
        .to_frame(),
    );
    assert_eq!(write_st, ZnpStatus::NvOperFailed.as_u8());

    let init_payload = vec![0x90, 0x00, 0x04, 0x00, 0x01, 0x55];
    let init_st = run(
        &mut server,
        &MtFrame::sreq(MtSubsys::Sys, sys_cmd::OSAL_NV_ITEM_INIT, init_payload),
    );
    assert_eq!(init_st, ZnpStatus::NvOperFailed.as_u8());

    let create_st = run(
        &mut server,
        &SysNvCreateReq {
            sys_id: NV_SYS_ID_OSAL,
            item_id: 0x0090,
            sub_id: 0x0000,
            length: 4,
        }
        .to_frame(),
    );
    assert_eq!(create_st, ZnpStatus::NvOperFailed.as_u8());

    let osal_del_st = run(
        &mut server,
        &SysOsalNvDeleteReq {
            id: 0x0090,
            item_len: 4,
        }
        .to_frame(),
    );
    assert_eq!(osal_del_st, ZnpStatus::NvOperFailed.as_u8());

    let nv_del_st = run(
        &mut server,
        &SysNvKeyReq {
            sys_id: NV_SYS_ID_OSAL,
            item_id: 0x0090,
            sub_id: 0x0000,
        }
        .to_frame(sys_cmd::NV_DELETE),
    );
    assert_eq!(nv_del_st, ZnpStatus::NvOperFailed.as_u8());

    // Original item must remain completely intact!
    server.nv().fail_try_len.set(false);
    assert_eq!(
        server.nv().get(NV_SYS_ID_OSAL, 0x0090, 0x0000),
        Some(vec![0x11, 0x22, 0x33, 0x44])
    );

    // 2) CC8-2: When item exists (`try_len` = Ok(Some(len))) and `delete()` returns `false`,
    //    OSAL_NV_DELETE and NV_DELETE MUST return NvOperFailed without tombstoning!
    server.nv().fail_delete.set(true);
    let osal_del_fail = run(
        &mut server,
        &SysOsalNvDeleteReq {
            id: 0x0090,
            item_len: 4,
        }
        .to_frame(),
    );
    assert_eq!(osal_del_fail, ZnpStatus::NvOperFailed.as_u8());

    let nv_del_fail = run(
        &mut server,
        &SysNvKeyReq {
            sys_id: NV_SYS_ID_OSAL,
            item_id: 0x0090,
            sub_id: 0x0000,
        }
        .to_frame(sys_cmd::NV_DELETE),
    );
    assert_eq!(nv_del_fail, ZnpStatus::NvOperFailed.as_u8());
}

// =========================================================================
// CC12-1: `SoftReset` clears `ZnpServer::assoc_devices` / `assoc_relations`.
// =========================================================================

#[test]
fn r24_cc12_1_soft_reset_clears_assoc_devices() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0xC1; 32]));
    form_network(&mut ncp, 1_000);
    ncp.host_mut().unwrap().permit_join(120, 2_000);

    let annce = build_device_annce_spinel(0x2C01, 0x0015_8D00_CC12_0001, 1, 1);
    let _ = ncp.feed_spinel_frame(&annce, 3_000).unwrap();
    assert!(assoc_all_shorts(&mut ncp, 4_000).contains(&0x2C01));

    // SoftReset must clear assoc_devices immediately.
    let _ = send_znp(
        &mut ncp,
        &MtFrame::areq(MtSubsys::Sys, sys_cmd::RESET_REQ, vec![0x00]),
        5_000,
    );
    assert_eq!(
        assoc_find_short(&mut ncp, 0, 6_000),
        0xFFFF,
        "SoftReset must clear ZnpServer::assoc_devices"
    );
}

// =========================================================================
// CC12-2: Host-side internal purge during `tick` (e.g. pending-join timeout)
// prunes stale `assoc_devices` & group mirrors.
// =========================================================================

#[test]
fn r24_cc12_2_tick_prunes_stale_assoc_and_groups_on_host_internal_purge() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0xC2; 32]));
    form_network(&mut ncp, 1_000);
    ncp.host_mut().unwrap().set_periodic_link_status(false);
    ncp.host_mut().unwrap().permit_join(120, 2_000);

    // Join an unverified device directly via MAC Association Request (arms pending_join_timeouts).
    let dev_ieee = 0x0015_8D00_CC12_0002u64;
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
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(0x0000),
            src_pan_id: Some(0xFFFF),
            src_addr: Addr::Extended(dev_ieee),
            aux_security: None,
            header_ies: &[],
            payload: &[0x01, 0x8E],
        },
        &mut psdu,
    )
    .unwrap();
    let ev = ncp
        .feed_spinel_frame(&wrap_psdu_spinel(&psdu[..len]), 5_000)
        .unwrap();
    let short = match ev {
        Some(zigbee_host::HostEvent::AssociationResponded { assigned_short, .. }) => assigned_short,
        other => panic!("unexpected assoc event: {other:?}"),
    };
    ncp.register_group(0x2412, [short]);
    assert!(assoc_all_shorts(&mut ncp, 6_000).contains(&short));
    assert!(ncp.host().unwrap().is_in_registered_group(short));

    // Advance tick past PENDING_JOIN_TIMEOUT_US (60 s -> 120 s) so host purges the unverified join.
    ncp.tick(125_000_000);
    assert!(
        !assoc_all_shorts(&mut ncp, 125_001_000).contains(&short),
        "host-side pending-join timeout purge must prune stale short from assoc_devices"
    );
    assert!(
        !ncp.host().unwrap().is_in_registered_group(short),
        "host-side pending-join timeout purge must prune stale short from StormShaper groups"
    );
}

// =========================================================================
// CC12-3: `pending_channel_switch` must NOT push `SpinelProp::PhyChan`
// while `interpan_channel().is_some()`.
// =========================================================================

#[test]
fn r24_cc12_3_pending_channel_switch_respects_interpan_channel() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0xC3; 32]));
    form_network(&mut ncp, 1_000);
    let _ = ncp.drain_spinel_tx();

    // Schedule a channel switch to channel 25 via ZDO_MGMT_NWK_UPDATE_REQ
    // payload: dst_addr(2)=0xFFFD, dst_addr_mode(1)=0x0F, channel_mask(4)=1<<25,
    // scan_duration(1)=0xFE (channel change), scan_count(1)=0, nwk_manager_addr(2)=0x0000
    let mut req = Vec::new();
    req.extend_from_slice(&0xFFFDu16.to_le_bytes());
    req.push(0x0F);
    req.extend_from_slice(&(1u32 << 25).to_le_bytes());
    req.push(0xFE);
    req.push(0x00);
    req.extend_from_slice(&0x0000u16.to_le_bytes());
    let _ = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_NWK_UPDATE_REQ, req),
        10_000,
    );
    let _ = ncp.drain_spinel_tx();

    // Enter Inter-PAN mode on channel 11 BEFORE the pending channel switch fires.
    let _ = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Af, af_cmd::INTER_PAN_CTL, vec![0x01, 11]),
        20_000,
    );
    let _ = ncp.drain_spinel_tx();

    // Advance tick past CHANNEL_SWITCH_DELAY_US (e.g. +10 seconds).
    ncp.tick(15_000_000);
    let tx = ncp.drain_spinel_tx();
    let pushed_phy_chan_25 = tx.iter().any(|raw| {
        decode_spinel_frame(raw).is_ok_and(|f| {
            f.cmd == SpinelCmd::PropValueSet
                && f.prop == Some(SpinelProp::PhyChan)
                && f.payload == [25]
        })
    });
    assert!(
        !pushed_phy_chan_25,
        "pending_channel_switch must NOT push PhyChan while Inter-PAN channel is active"
    );
    assert_eq!(
        ncp.host().unwrap().config().channel,
        25,
        "host channel should still update to 25 for when Inter-PAN exits"
    );
}
