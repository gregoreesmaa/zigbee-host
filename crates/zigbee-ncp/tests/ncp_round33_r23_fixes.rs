//! Targeted regression tests for Round 23 consolidated audit fixes in `zigbee-ncp`
//! (`BB5-1`/`BB12-1`, `BB5-2`, `BB11-1`, `BB11-3`).

#![forbid(unsafe_code)]

use ieee802154_core::aes_ccm::{ccm_star_encrypt, SecurityLevel};
use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{DeviceAnnce, CLUSTER_GREEN_POWER, PROFILE_GP};
use zigbee_host::{
    encrypt_nwk_frame, ApsDeliveryMode, ApsHeader, NwkAuxSecHeader, NwkFrameControl, NwkHeader,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    af_cmd, bdb_mode, gp_cmd, sys_cmd, AppCnfBdbSetChannelReq, AppCnfBdbStartCommissioningReq,
    InMemoryNvStore, MtFrame, MtFrameDecoder, MtSubsys, SysOsalNvWriteReq, NV_PANID, NV_PRECFGKEY,
    NV_STARTUP_OPTION,
};

const COORD_IEEE: u64 = 0x0012_4B00_14A5_0023;
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 20;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x23,
];

fn decode_znp(raw_frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in raw_frames {
        out.extend(dec.feed(raw));
    }
    out
}

fn send_znp(ncp: &mut ZigbeeNcp<InMemoryNvStore>, frame: &MtFrame, now_us: u64) -> Vec<MtFrame> {
    ncp.feed_znp_bytes(&frame.encode(), now_us);
    decode_znp(&ncp.drain_znp_tx())
}

fn form_network(ncp: &mut ZigbeeNcp<InMemoryNvStore>, base_us: u64) {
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

/// BB5-1 + BB12-1: When a device changes its short address (e.g. via `Device_annce`),
/// stale short addresses MUST be removed from `group_members` / `non_ep1_group_members`,
/// and `sync_group_to_host` must skip members absent from `host.short_to_ieee`.
#[test]
fn r23_bb5_1_bb12_1_stale_group_members_pruned_on_short_addr_change() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0x51; 32]));
    form_network(&mut ncp, 1_000);
    ncp.host_mut().unwrap().set_periodic_link_status(false);

    let old_short: u16 = 0x5101;
    let new_short: u16 = 0x5102;
    let other_short: u16 = 0x5103;
    let dev_ieee: u64 = 0x0015_8D00_BB51_0001;
    let other_ieee: u64 = 0x0015_8D00_BB51_0002;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(old_short, dev_ieee, None);
    ncp.host_mut()
        .unwrap()
        .import_backup_device(other_short, other_ieee, None);
    ncp.register_group(0x2301, [old_short, other_short]);

    // Device re-announces with new_short -> old_short is removed from host and must be pruned from group 0x2301.
    ncp.host_mut().unwrap().permit_join(60, 2_000);
    let annce = build_device_annce_spinel(new_short, dev_ieee, 1, 1);
    let _ = ncp.feed_spinel_frame(&annce, 3_000).unwrap();
    let _ = ncp.drain_spinel_tx();

    // Commands to old_short and other_short must NOT coalesce into group 0x2301 anymore!
    ncp.host_mut()
        .unwrap()
        .command_light_on_off(old_short, true, 10_000);
    ncp.host_mut()
        .unwrap()
        .command_light_on_off(other_short, true, 10_000);
    ncp.tick(200_000);
    assert_eq!(
        ncp.host().unwrap().shaper_stats().coalesced_groupcasts,
        0,
        "stale old_short must be removed from groups when device changes short address"
    );
}

/// BB5-2: `SoftReset` with `clear_config == true, clear_state == false` (STARTOPT_CLEAR_CONFIG = 0x01)
/// MUST clear `group_members` and `non_ep1_group_members`.
#[test]
fn r23_bb5_2_soft_reset_clear_config_clears_group_members() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0x52; 32]));
    form_network(&mut ncp, 1_000);
    ncp.host_mut().unwrap().set_periodic_link_status(false);

    let b1: u16 = 0x5201;
    let b2: u16 = 0x5202;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(b1, 0x0015_8D00_BB52_0001, None);
    ncp.host_mut()
        .unwrap()
        .import_backup_device(b2, 0x0015_8D00_BB52_0002, None);
    ncp.register_group(0x2302, [b1, b2]);

    // Write NV_STARTUP_OPTION = 0x01 (clear_config=true, clear_state=false) and trigger SYS_RESET_REQ.
    let _ = send_znp(
        &mut ncp,
        &SysOsalNvWriteReq {
            id: NV_STARTUP_OPTION,
            offset: 0,
            value: vec![0x01],
        }
        .to_frame(),
        5_000,
    );
    let _ = send_znp(
        &mut ncp,
        &MtFrame::areq(MtSubsys::Sys, sys_cmd::RESET_REQ, vec![0x00]),
        6_000,
    );

    // Re-form network and re-import b1/b2 without re-registering any group.
    form_network(&mut ncp, 10_000);
    ncp.host_mut().unwrap().set_periodic_link_status(false);
    ncp.host_mut()
        .unwrap()
        .import_backup_device(b1, 0x0015_8D00_BB52_0001, None);
    ncp.host_mut()
        .unwrap()
        .import_backup_device(b2, 0x0015_8D00_BB52_0002, None);

    ncp.host_mut().unwrap().command_light_on_off(b1, true, 20_000);
    ncp.host_mut().unwrap().command_light_on_off(b2, true, 20_000);
    ncp.tick(200_000);
    assert_eq!(
        ncp.host().unwrap().shaper_stats().coalesced_groupcasts,
        0,
        "clear_config SoftReset must clear stale group_members"
    );
}

/// BB11-1 (zigbee-ncp): For `GpAppId::Ieee` wildcard endpoints (`0x00 | 0xFF`),
/// `fallback_nwk_key` MUST be blocked whenever ANY key is provisioned in `gp_keys` for that IEEE.
#[test]
fn r23_bb11_1_gp_wildcard_ep_blocks_nwk_key_fallback_when_key_provisioned() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0xB1; 32]));
    form_network(&mut ncp, 1_000);

    let gpd_ieee: u64 = 0x0015_8D00_BB11_00FF;
    let gpd_key = [0xEEu8; 16];

    // Provision individual key for (gpd_ieee, endpoint = 1) via GP_SEC_RSP.
    let mut sec_rsp = vec![0u8; 38];
    sec_rsp[0] = 0x00; // GP_SEC_RSP_MATCH
    sec_rsp[2] = 0x02; // AppId::Ieee
    sec_rsp[7..15].copy_from_slice(&gpd_ieee.to_le_bytes());
    sec_rsp[15] = 1; // endpoint = 1
    sec_rsp[18..34].copy_from_slice(&gpd_key);
    let _ = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Gp, gp_cmd::SEC_RSP, sec_rsp),
        5_000,
    );
    let _ = ncp.drain_znp_tx();

    // Now forge a Green Power Data Frame for (gpd_ieee, endpoint = 0xFF wildcard) with
    // SecurityKey=0 (requesting shared NWK key fallback) encrypted/authenticated with TEST_NWK_KEY!
    let fc: u32 = 9999;
    let nwk_fc_byte: u8 = 0x8C; // Data + ExtNwkFC
    let ext_nwk_fc: u8 = (2) | (2 << 3); // AppID=2 (IEEE), SecLevel=2 (4B FC + 4B MIC), SecKey=0
    let mut gpdf_hdr = vec![nwk_fc_byte, ext_nwk_fc, 0xFF]; // endpoint = 0xFF (wildcard)
    gpdf_hdr.extend_from_slice(&fc.to_le_bytes());
    let plain = [0x20u8]; // GP Toggle command
    let mut nonce = [0u8; 13];
    nonce[0..8].copy_from_slice(&gpd_ieee.to_le_bytes());
    nonce[8..12].copy_from_slice(&fc.to_le_bytes());
    nonce[12] = 0x05; // SecLevel 2, AppID 2, direction 0
    let mut aad = Vec::new();
    aad.extend_from_slice(&gpdf_hdr);
    aad.extend_from_slice(&plain);
    let mut mic_out = [0u8; 16];
    let mut empty_plain: [u8; 0] = [];
    let mic_len = ccm_star_encrypt(
        &TEST_NWK_KEY,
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
            seq_num: Some(1),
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

    let _ = ncp.feed_spinel_frame(&wrap_psdu_spinel(&psdu[..len]), 10_000);
    let znp = decode_znp(&ncp.drain_znp_tx());
    let emitted_gp_notif = znp.iter().any(|f| {
        f.subsys == MtSubsys::Af
            && f.cmd1 == af_cmd::INCOMING_MSG
            && f.payload.len() >= 4
            && u16::from_le_bytes([f.payload[2], f.payload[3]]) == CLUSTER_GREEN_POWER
    });
    assert!(
        !emitted_gp_notif,
        "wildcard-endpoint GP frame must NOT fall back to shared NWK key when a key is provisioned for that IEEE (profile 0x{:04X})",
        PROFILE_GP
    );
}

/// BB11-3 (zigbee-ncp): Follow-up `Transport-Key` after `AssociationResponded` for a known
/// verified-TCLK IEEE must be capped under the bounded denied indirect cap so an attacker
/// cannot flood `indirect_tx_queue` across 12 known IEEEs.
#[test]
fn r23_bb11_3_ncp_assoc_transport_key_for_verified_tclk_is_bounded() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0xB3; 32]));
    form_network(&mut ncp, 1_000);
    ncp.host_mut().unwrap().permit_join(60, 2_000);

    for i in 0..10u16 {
        let short = 0x5B00 + i;
        let ieee = 0x0015_8D00_BB13_5000 + u64::from(i);
        ncp.host_mut()
            .unwrap()
            .import_backup_device(short, ieee, Some([0xAA; 16]));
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
                seq_num: Some((i + 1) as u8),
                dst_pan_id: Some(TEST_PAN_ID),
                dst_addr: Addr::Short(0x0000),
                src_pan_id: Some(0xFFFF),
                src_addr: Addr::Extended(ieee),
                aux_security: None,
                header_ies: &[],
                payload: &[0x01, 0x8E],
            },
            &mut psdu,
        )
        .unwrap();
        let ev = ncp
            .feed_spinel_frame(&wrap_psdu_spinel(&psdu[..len]), 10_000 + u64::from(i) * 100)
            .unwrap();
        if i == 0 {
            assert!(
                matches!(ev, Some(zigbee_host::HostEvent::AssociationResponded { status: 0, .. })),
                "expected AssociationResponded(SUCCESS) for i=0, got {ev:?}"
            );
        }
    }

    let occupied: usize = (0..10u64)
        .filter(|&i| ncp.host().unwrap().indirect_tx_len(0x0015_8D00_BB13_5000 + i) > 0)
        .count();
    assert!(
        occupied <= 4,
        "verified-TCLK AssociationResponded + Transport-Key must stay within MAX_DENIED_ASSOC_INDIRECT_DEVICES (4), got {occupied}"
    );
    // First device received both AssociationResponse + Transport-Key (2 frames).
    assert_eq!(
        ncp.host().unwrap().indirect_tx_len(0x0015_8D00_BB13_5000),
        2
    );
}
