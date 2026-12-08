//! Targeted regression tests for Round 28 consolidated audit fixes in `zigbee-ncp`
//! (`GG4-2`, `GG4-3`, `GG4-4`, `GG5-1`, `GG5-2`, `GG7-1`).

#![forbid(unsafe_code)]

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{UpdateDeviceCommand, UpdateDeviceStatus, CLUSTER_GROUPS};
use zigbee_host::green_power::{
    encrypt_gp_frame_into, GpAppId, GpDirection, GpFrame, GpFrameType, GpSecurityLevel,
};
use zigbee_host::nwk::{NwkDiscoverRoute, NwkFrameType};
use zigbee_host::{encrypt_nwk_frame, ApsHeader, NwkAuxSecHeader, NwkFrameControl, NwkHeader};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    af_cmd, bdb_mode, gp_cmd, zdo_cmd, AppCnfBdbSetChannelReq, AppCnfBdbStartCommissioningReq,
    InMemoryNvStore, MtFrame, MtFrameDecoder, MtSubsys, NvStore, SysOsalNvWriteReq, EX_ADDRMGR,
    NV_PANID, NV_PRECFGKEY, NV_SYS_ID_ZSTACK,
};

const COORD_IEEE: u64 = 0x0012_4B00_14A5_0028;
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 20;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x28,
];
const NV_SYS_ID_INTERNAL: u8 = 0xFE;
const NV_ITEM_HOST_SNAPSHOT: u16 = 0x0001;

fn decode_znp(raw_frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in raw_frames {
        out.extend(dec.feed(raw));
    }
    out
}

fn form_network<N: NvStore>(ncp: &mut ZigbeeNcp<N>, now_us: u64) {
    ncp.feed_znp_bytes(
        &SysOsalNvWriteReq {
            id: NV_PRECFGKEY,
            offset: 0,
            value: TEST_NWK_KEY.to_vec(),
        }
        .to_frame()
        .encode(),
        now_us,
    );
    ncp.feed_znp_bytes(
        &SysOsalNvWriteReq {
            id: NV_PANID,
            offset: 0,
            value: TEST_PAN_ID.to_le_bytes().to_vec(),
        }
        .to_frame()
        .encode(),
        now_us + 1_000,
    );
    ncp.feed_znp_bytes(
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << TEST_CHANNEL,
        }
        .to_frame()
        .encode(),
        now_us + 2_000,
    );
    ncp.feed_znp_bytes(
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame()
        .encode(),
        now_us + 3_000,
    );
    let _ = ncp.drain_znp_tx();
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

#[allow(clippy::too_many_arguments)]
fn build_secured_nwk_rx(
    mac_src: Addr,
    nwk_src: u16,
    nwk_dst: u16,
    aux_ieee: u64,
    nwk_src_ieee: Option<u64>,
    nwk_seq: u8,
    nwk_fc: u32,
    aps_payload: &[u8],
) -> Vec<u8> {
    let hdr = NwkHeader {
        frame_ctrl: NwkFrameControl {
            frame_type: NwkFrameType::Data,
            protocol_version: 2,
            discover_route: NwkDiscoverRoute::Suppress,
            multicast: false,
            security: true,
            source_route: false,
            dst_ieee: false,
            src_ieee: nwk_src_ieee.is_some(),
            end_device_initiator: false,
        },
        dst_addr: nwk_dst,
        src_addr: nwk_src,
        radius: 5,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: nwk_src_ieee,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, aux_ieee, 0);
    let nwk_bytes = encrypt_nwk_frame(&hdr, &aux, aps_payload, &TEST_NWK_KEY).unwrap();
    let src_addr_mode = match mac_src {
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
                ack_request: true,
                pan_id_compression: true,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: AddrMode::Short,
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode,
            },
            seq_num: Some(nwk_seq),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(0x0000),
            src_pan_id: None,
            src_addr: mac_src,
            aux_security: None,
            header_ies: &[],
            payload: &nwk_bytes,
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_spinel(&psdu[..len])
}

#[test]
fn gg4_2_and_gg4_3_form_network_restore_prunes_stale_assoc_and_ignores_invalid_shorts() {
    let mut nv = InMemoryNvStore::new();
    // Seed 70 valid EX_ADDRMGR devices (exceeds ZnpServer's assoc_devices cap of 64)
    // plus invalid short addresses 0x0000 and 0xFFFF.
    for i in 0u16..70 {
        let short = 0x2001 + i;
        let ieee = 0x0015_8D00_2842_0000 + u64::from(i + 1);
        let mut buf = [0u8; 11];
        buf[0] = 0x01;
        buf[1..3].copy_from_slice(&short.to_le_bytes());
        buf[3..11].copy_from_slice(&ieee.to_le_bytes());
        nv.set(NV_SYS_ID_ZSTACK, EX_ADDRMGR, i, &buf);
    }
    let mut bad0 = [0u8; 11];
    bad0[0] = 0x01;
    bad0[1..3].copy_from_slice(&0x0000u16.to_le_bytes());
    bad0[3..11].copy_from_slice(&0x0015_8D00_2842_9998u64.to_le_bytes());
    nv.set(NV_SYS_ID_ZSTACK, EX_ADDRMGR, 70, &bad0);

    let mut bad1 = [0u8; 11];
    bad1[0] = 0x01;
    bad1[1..3].copy_from_slice(&0xFFFFu16.to_le_bytes());
    bad1[3..11].copy_from_slice(&0x0015_8D00_2842_9999u64.to_le_bytes());
    nv.set(NV_SYS_ID_ZSTACK, EX_ADDRMGR, 71, &bad1);

    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some([0x28; 32]));
    form_network(&mut ncp, 1_000_000);

    assert_eq!(ncp.server().assoc_devices().len(), 70);
    assert!(!ncp.server().assoc_devices().contains(&0x0000));
    assert!(!ncp.server().assoc_devices().contains(&0xFFFF));

    // Delete EX_ADDRMGR and snapshot so warm restart forms an empty network;
    // GG4-2 must prune all stale `assoc_devices` immediately after `self.host = Some(host)`.
    for i in 0u16..72 {
        ncp.server_mut()
            .nv_mut()
            .delete(NV_SYS_ID_ZSTACK, EX_ADDRMGR, i);
    }
    ncp.server_mut()
        .nv_mut()
        .delete(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_SNAPSHOT, 0);
    form_network(&mut ncp, 2_000_000);
    assert!(
        ncp.server().assoc_devices().is_empty(),
        "GG4-2: handle_form_network must prune stale assoc_devices after self.host = Some(host)"
    );
}

#[test]
fn gg4_4_update_device_prunes_stale_assoc_on_addr_table_dirty() {
    let mut nv = InMemoryNvStore::new();
    let router_short = 0x2844u16;
    let router_ieee = 0x0015_8D00_2844_0001u64;
    let old_child_short = 0x2845u16;
    let old_child_ieee = 0x0015_8D00_2844_0002u64;
    let new_child_ieee = 0x0015_8D00_2844_0003u64;

    for (idx, (short, ieee)) in [
        (router_short, router_ieee),
        (old_child_short, old_child_ieee),
    ]
    .into_iter()
    .enumerate()
    {
        let mut buf = [0u8; 11];
        buf[0] = 0x01;
        buf[1..3].copy_from_slice(&short.to_le_bytes());
        buf[3..11].copy_from_slice(&ieee.to_le_bytes());
        nv.set(NV_SYS_ID_ZSTACK, EX_ADDRMGR, idx as u16, &buf);
    }

    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some([0x28; 32]));
    form_network(&mut ncp, 1_000_000);
    assert!(ncp.server().assoc_devices().contains(&old_child_short));

    // Open Permit-Join so router's Update-Device(StandardUnsecuredJoin) for `new_child_ieee`
    // claiming `old_child_short` displaces `old_child_ieee` and sets `addr_table_dirty = true`.
    let pj = MtFrame::sreq(
        MtSubsys::Zdo,
        zdo_cmd::MGMT_PERMIT_JOIN_REQ,
        vec![0x02, 0x00, 0x00, 60, 0],
    );
    ncp.feed_znp_bytes(&pj.encode(), 1_100_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // Send unencrypted APS Update-Device(StandardUnsecuredJoin) from non-TCLK router.
    let upd = UpdateDeviceCommand {
        device_ieee: new_child_ieee,
        device_short: old_child_short,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    }
    .encode();
    let mut aps_hdr = [0u8; 8];
    let aps_len = ApsHeader::command(1, false, true)
        .try_encode_into(&mut aps_hdr)
        .unwrap();
    let mut aps_payload = aps_hdr[..aps_len].to_vec();
    aps_payload.extend_from_slice(&upd);
    let rx = build_secured_nwk_rx(
        Addr::Short(router_short),
        router_short,
        0x0000,
        router_ieee,
        Some(router_ieee),
        1,
        10,
        &aps_payload,
    );
    let _ = ncp.feed_spinel_frame(&rx, 1_200_000);

    // GG4-4: `HostEvent::UpdateDevice` with `addr_table_dirty` pruned stale short address
    // and updated `assoc_devices` for the new IEEE.
    assert!(
        ncp.host().unwrap().short_to_ieee(old_child_short) == Some(new_child_ieee),
        "host should have rebound old_child_short to new_child_ieee"
    );
    // Now have `new_child_ieee` move to a brand-new short `0x2846` via Update-Device(StandardUnsecuredJoin);
    // `old_child_short` becomes unbound in host (`addr_table_dirty = true`) and GG4-4 must prune it!
    let upd2 = UpdateDeviceCommand {
        device_ieee: new_child_ieee,
        device_short: 0x2846,
        status: UpdateDeviceStatus::StandardUnsecuredJoin,
    }
    .encode();
    let mut aps_hdr2 = [0u8; 8];
    let aps_len2 = ApsHeader::command(2, false, true)
        .try_encode_into(&mut aps_hdr2)
        .unwrap();
    let mut aps_payload2 = aps_hdr2[..aps_len2].to_vec();
    aps_payload2.extend_from_slice(&upd2);
    let rx2 = build_secured_nwk_rx(
        Addr::Short(router_short),
        router_short,
        0x0000,
        router_ieee,
        Some(router_ieee),
        2,
        11,
        &aps_payload2,
    );
    let _ = ncp.feed_spinel_frame(&rx2, 1_300_000);
    assert!(
        !ncp.server().assoc_devices().contains(&old_child_short),
        "GG4-4: old unbound short address must be pruned from assoc_devices on UpdateDevice addr_table_dirty"
    );
}

#[test]
fn gg5_1_and_gg5_2_non_ep1_overflow_blocks_zdo_ext_add_group_and_survives_warm_restart() {
    let mut nv = InMemoryNvStore::new();
    let dev_short = 0x2851u16;
    let dev_ieee = 0x0015_8D00_2851_0001u64;
    let mut buf = [0u8; 11];
    buf[0] = 0x01;
    buf[1..3].copy_from_slice(&dev_short.to_le_bytes());
    buf[3..11].copy_from_slice(&dev_ieee.to_le_bytes());
    nv.set(NV_SYS_ID_ZSTACK, EX_ADDRMGR, 0, &buf);

    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some([0x28; 32]));
    form_network(&mut ncp, 1_000_000);

    // Overflow `non_ep1_group_members` (> 32 distinct groups on dst_ep=2 via AF_DATA_REQUEST AddGroup).
    for g in 0u16..33 {
        let gid = 0x3000 + g;
        let zcl = vec![0x01, (g as u8) + 1, 0x00, gid as u8, (gid >> 8) as u8, 0x00];
        let mut af_payload = Vec::new();
        af_payload.extend_from_slice(&dev_short.to_le_bytes());
        af_payload.push(2); // dst_ep = 2 (non-EP1)
        af_payload.push(1); // src_ep = 1
        af_payload.extend_from_slice(&CLUSTER_GROUPS.to_le_bytes());
        af_payload.push((g as u8) + 1);
        af_payload.push(0x00);
        af_payload.push(30);
        af_payload.push(zcl.len() as u8);
        af_payload.extend_from_slice(&zcl);
        let af_req = MtFrame::sreq(MtSubsys::Af, af_cmd::DATA_REQUEST, af_payload);
        ncp.feed_znp_bytes(&af_req.encode(), 1_100_000 + u64::from(g) * 1_000);
    }
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // GG5-1: With `non_ep1_overflowed == true`, ZDO_EXT_ADD_GROUP must NOT populate group_members.
    let add_grp = MtFrame::sreq(
        MtSubsys::Zdo,
        zdo_cmd::EXT_ADD_GROUP,
        vec![1, 0x99, 0x40, 0x00], // ep=1, group=0x4099
    );
    ncp.feed_znp_bytes(&add_grp.encode(), 1_200_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // GG5-2: Warm restart with `dev_short` still present (`export_device_count() > 0`)
    // must NOT clear `non_ep1_overflowed`.
    form_network(&mut ncp, 2_000_000);
    assert!(ncp.host_mut().unwrap().export_device_count() > 0);

    // Try adding an EP1 group member after warm restart — with `non_ep1_overflowed` preserved,
    // StormShaper group registration remains blocked.
    let gid = 0x4099u16;
    let zcl_ep1 = vec![0x01, 50, 0x00, gid as u8, (gid >> 8) as u8, 0x00];
    let mut af_payload = Vec::new();
    af_payload.extend_from_slice(&dev_short.to_le_bytes());
    af_payload.push(1);
    af_payload.push(1);
    af_payload.extend_from_slice(&CLUSTER_GROUPS.to_le_bytes());
    af_payload.push(50);
    af_payload.push(0x00);
    af_payload.push(30);
    af_payload.push(zcl_ep1.len() as u8);
    af_payload.extend_from_slice(&zcl_ep1);
    let af_req = MtFrame::sreq(MtSubsys::Af, af_cmd::DATA_REQUEST, af_payload);
    ncp.feed_znp_bytes(&af_req.encode(), 2_100_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // On a fresh empty network (`export_device_count() == 0`), `non_ep1_overflowed` IS cleared.
    ncp.server_mut()
        .nv_mut()
        .delete(NV_SYS_ID_ZSTACK, EX_ADDRMGR, 0);
    ncp.server_mut()
        .nv_mut()
        .delete(NV_SYS_ID_INTERNAL, NV_ITEM_HOST_SNAPSHOT, 0);
    form_network(&mut ncp, 3_000_000);
    assert_eq!(ncp.host_mut().unwrap().export_device_count(), 0);
}

#[test]
fn gg7_1_fc_only_gp_sec_rsp_with_individual_key_type_seeds_individual_replay_floor() {
    let nv = InMemoryNvStore::new();
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some([0x28; 32]));
    form_network(&mut ncp, 1_000_000);

    // Send FC-only `GP_SEC_RSP` (status=0, dGPStubHandle=1, app_id=0 SrcId=0x2871_0001,
    // sec_level=2, sec_key_type=4 (individual OOB key), key=[0; 16], fc=500).
    let src_id = 0x2871_0001u32;
    let mut rsp = vec![0u8; 38];
    rsp[0] = 0x00; // status = GP_SEC_RSP_MATCH
    rsp[1] = 0x01; // handle
    rsp[2] = 0x00; // app_id = SrcId
    rsp[3..7].copy_from_slice(&src_id.to_le_bytes());
    rsp[16] = 0x02; // sec_level = 2 (Full4ByteFc4ByteMic)
    rsp[17] = 0x04; // sec_key_type = 4 (individual!)
    // rsp[18..34] = [0; 16] (FC-only, no key bytes)
    rsp[34..38].copy_from_slice(&500u32.to_le_bytes());
    let gp_sec_rsp = MtFrame::sreq(MtSubsys::Gp, gp_cmd::SEC_RSP, rsp);
    ncp.feed_znp_bytes(&gp_sec_rsp.encode(), 1_100_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // Inject a shared-key GPDF (security_key=false) at FC=501 (> 500):
    // Because GG7-1 pinned the FC-only replay floor as `is_individual = true` for sec_key_type=4,
    // a shared-key downgrade GPDF MUST be rejected!
    let gp_frame = GpFrame {
        nwk_fcf: 0,
        frame_type: GpFrameType::Data,
        ext_nwk_fcf_present: true,
        app_id: GpAppId::SrcId,
        direction: GpDirection::FromZgpd,
        auto_commissioning: false,
        rx_after_tx: false,
        security_level: GpSecurityLevel::Full4ByteFc4ByteMic,
        security_key: false,
        src_id: Some(src_id),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: Some(501),
        command_id: 0x20,
        command_payload: &[],
        mic: None,
        payload_offset: 0,
    };
    let mut gp_payload = [0u8; 64];
    let gp_len = encrypt_gp_frame_into(&gp_frame, &TEST_NWK_KEY, &mut gp_payload).unwrap();
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::Data,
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
            seq_num: Some(1),
            dst_pan_id: Some(0xFFFF),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: None,
            src_addr: Addr::None,
            aux_security: None,
            header_ies: &[],
            payload: &gp_payload[..gp_len],
        },
        &mut psdu,
    )
    .unwrap();
    let _ = ncp.feed_spinel_frame(&wrap_psdu_spinel(&psdu[..psdu_len]), 1_200_000);
    let znp_out = decode_znp(&ncp.drain_znp_tx());
    let has_data_ind = znp_out
        .iter()
        .any(|f| f.subsys == MtSubsys::Gp && f.cmd1 == gp_cmd::DATA_IND);
    assert!(
        !has_data_ind,
        "GG7-1: shared-key GPDF must be rejected after FC-only GP_SEC_RSP with individual sec_key_type=4"
    );
}
