//! Targeted regression tests for Round 22 consolidated audit fixes in `zigbee-ncp` & `zigbee-znp`
//! (`AA4-2`, `AA7-1`, `AA11-1`).

#![forbid(unsafe_code)]

use ieee802154_core::aes_ccm::{ccm_star_encrypt, SecurityLevel};
use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::{
    UpdateDeviceCommand, UpdateDeviceStatus, CLUSTER_GREEN_POWER, ENDPOINT_GREEN_POWER, PROFILE_GP,
};
use zigbee_host::{
    decode_snapshot, encrypt_nwk_frame, ApsDeliveryMode, ApsFrameType, ApsHeader, NwkAuxSecHeader,
    NwkFrameControl, NwkHeader,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    af_cmd, bdb_mode, sys_cmd, AppCnfBdbSetChannelReq, AppCnfBdbStartCommissioningReq,
    InMemoryNvStore, MtFrame, MtFrameDecoder, MtSubsys, NvStore, SysOsalNvWriteReq, ZnpServer,
    ZnpStatus, NV_PANID, NV_PRECFGKEY,
};

const COORD_IEEE: u64 = 0x0012_4B00_14A5_0022;
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 20;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x22,
];
const NV_SYS_ID_INTERNAL: u8 = 0xFE;
const NV_ITEM_HOST_SNAPSHOT: u16 = 0x0001;
const NV_SUB_HOST_SNAPSHOT: u16 = 0x0000;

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

fn build_rf_nwk_spinel(
    src_short: u16,
    src_ieee: u64,
    nwk_dst: u16,
    mac_dst: u16,
    nwk_seq: u8,
    nwk_fc: u32,
    aps_bytes: &[u8],
) -> Vec<u8> {
    let hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: nwk_dst,
        src_addr: src_short,
        radius: 5,
        seq_num: nwk_seq,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, 0);
    let enc = encrypt_nwk_frame(&hdr, &aux, aps_bytes, &TEST_NWK_KEY).unwrap();
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(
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
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(mac_dst),
            src_pan_id: None,
            src_addr: Addr::Short(src_short),
            aux_security: None,
            header_ies: &[],
            payload: &enc,
        },
        &mut psdu,
    )
    .unwrap();
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: &psdu[..len],
    };
    let mut out = vec![0u8; len + 16];
    let n = encode_spinel_frame(&sp, &mut out).unwrap();
    out.truncate(n);
    out
}

/// AA4-2: `HostEvent::UpdateDevice(DeviceLeft)` and `HostEvent::Disassociated` MUST remove
/// the leaving device from all groups (and `ZnpServer` assoc list) so StormShaper group
/// membership and non-EP1 group taint do not desync.
#[test]
fn r22_aa4_2_update_device_left_and_disassociated_remove_from_all_groups() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, None);
    form_network(&mut ncp, 10_000);

    let rtr_short = 0x2200u16;
    let rtr_ieee = 0x0015_8D00_AA42_2200u64;
    let dev_a_short = 0x3301u16;
    let dev_a_ieee = 0x0015_8D00_AA42_3301u64;
    let dev_b_short = 0x3302u16;
    let dev_b_ieee = 0x0015_8D00_AA42_3302u64;

    let rtr_tclk = [0x42u8; 16];
    ncp.host_mut()
        .unwrap()
        .import_backup_device(rtr_short, rtr_ieee, Some(rtr_tclk));
    ncp.host_mut()
        .unwrap()
        .import_backup_device(dev_a_short, dev_a_ieee, None);
    ncp.host_mut()
        .unwrap()
        .import_backup_device(dev_b_short, dev_b_ieee, None);

    // Add dev_a and dev_b to group 0x0010 on EP 1 via ZCL Groups AddGroup (cluster 0x0004, cmd 0x00).
    for (short, tsn) in [(dev_a_short, 1u8), (dev_b_short, 2u8)] {
        let mut af_req = Vec::new();
        af_req.extend_from_slice(&short.to_le_bytes());
        af_req.push(1); // DstEp
        af_req.push(1); // SrcEp
        af_req.extend_from_slice(&0x0004u16.to_le_bytes()); // Groups cluster
        af_req.push(tsn);
        af_req.push(0x00);
        af_req.push(0x1E);
        let zcl = [0x01u8, tsn, 0x00, 0x10, 0x00, 0x00]; // AddGroup 0x0010, ""
        af_req.push(zcl.len() as u8);
        af_req.extend_from_slice(&zcl);
        let _ = send_znp(
            &mut ncp,
            &MtFrame::sreq(MtSubsys::Af, af_cmd::DATA_REQUEST, af_req),
            20_000 + u64::from(tsn) * 1_000,
        );
    }
    assert!(ncp.host().unwrap().is_in_registered_group(dev_a_short));
    assert!(ncp.host().unwrap().is_in_registered_group(dev_b_short));

    // 1. Router reports APS-encrypted Update-Device(DeviceLeft) for dev_a.
    let upd = UpdateDeviceCommand {
        device_ieee: dev_a_ieee,
        device_short: dev_a_short,
        status: UpdateDeviceStatus::DeviceLeft,
    };
    let aps_hdr = ApsHeader::command(1, true, false).encode();
    let mut aux_bytes = [0u8; 13];
    aux_bytes[0] = 0x20;
    aux_bytes[1..5].copy_from_slice(&1u32.to_le_bytes());
    aux_bytes[5..13].copy_from_slice(&rtr_ieee.to_le_bytes());
    let mut aad = Vec::with_capacity(aps_hdr.len() + aux_bytes.len());
    aad.extend_from_slice(&aps_hdr);
    aad.extend_from_slice(&aux_bytes);
    let mut ccm_aad = aad.clone();
    ccm_aad[aps_hdr.len()] = 0x25;
    let mut nonce = [0u8; 13];
    nonce[0..8].copy_from_slice(&rtr_ieee.to_le_bytes());
    nonce[8..12].copy_from_slice(&1u32.to_le_bytes());
    nonce[12] = 0x25;
    let mut cipher = upd.encode().to_vec();
    let mut mic = [0u8; 16];
    let mic_len = ccm_star_encrypt(
        &rtr_tclk,
        &nonce,
        &ccm_aad,
        &mut cipher,
        SecurityLevel::EncMic32,
        &mut mic,
    )
    .unwrap();
    let mut aps = aad;
    aps.extend_from_slice(&cipher);
    aps.extend_from_slice(&mic[..mic_len]);
    let rx = build_rf_nwk_spinel(rtr_short, rtr_ieee, 0x0000, 0x0000, 1, 1, &aps);
    ncp.feed_spinel_frame(&rx, 50_000).unwrap();

    assert!(
        !ncp.host().unwrap().is_in_registered_group(dev_a_short),
        "AA4-2: UpdateDevice(DeviceLeft) must remove device from all groups"
    );

    // 2. MAC Disassociation Notification from dev_b (when opt-in flag is enabled).
    ncp.host_mut()
        .unwrap()
        .set_allow_unauthenticated_mac_disassoc(true);
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(
        &FrameBuilder {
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
            seq_num: Some(2),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(0x0000),
            src_pan_id: None,
            src_addr: Addr::Extended(dev_b_ieee),
            aux_security: None,
            header_ies: &[],
            payload: &[0x03, 0x02], // MAC_CMD_DISASSOC_NOTIFICATION, reason=device_leave
        },
        &mut psdu,
    )
    .unwrap();
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: &psdu[..len],
    };
    let mut raw = vec![0u8; len + 16];
    let n = encode_spinel_frame(&sp, &mut raw).unwrap();
    raw.truncate(n);
    ncp.feed_spinel_frame(&raw, 60_000).unwrap();

    assert!(
        !ncp.host().unwrap().is_in_registered_group(dev_b_short),
        "AA4-2: MAC Disassociated must remove device from all groups"
    );
}

/// AA7-1: `ZnpServer::write_nv_slice` slow path (`end > 256`) MUST fail closed with
/// `NvOperFailed` when `NvStore::len()` returns `Some` but `NvStore::get()` returns `None`.
#[test]
fn r22_aa7_1_write_nv_slice_slow_path_fails_closed_on_get_none() {
    struct FailingGetNv {
        inner: InMemoryNvStore,
        fail_item: u16,
    }
    impl NvStore for FailingGetNv {
        fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
            if item_id == self.fail_item {
                return None;
            }
            self.inner.get(sys_id, item_id, sub_id)
        }
        fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
            self.inner.len(sys_id, item_id, sub_id)
        }
        fn get_into(&self, sys_id: u8, item_id: u16, sub_id: u16, dst: &mut [u8]) -> Option<usize> {
            self.inner.get_into(sys_id, item_id, sub_id, dst)
        }
        fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
            self.inner.set(sys_id, item_id, sub_id, value);
        }
        fn try_set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) -> bool {
            self.inner.try_set(sys_id, item_id, sub_id, value)
        }
        fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
            self.inner.delete(sys_id, item_id, sub_id)
        }
    }

    let item_id = 0x0501u16;
    let mut store = FailingGetNv {
        inner: InMemoryNvStore::new(),
        fail_item: item_id,
    };
    let original = vec![0xA5u8; 300];
    assert!(store.try_set(0x01, item_id, 0x0000, &original));

    let mut srv = ZnpServer::new(store, COORD_IEEE.to_le_bytes());
    // Write 4 bytes at offset 260 (end = 264 > 256 -> slow path).
    let mut payload = Vec::new();
    payload.push(0x01); // sys_id
    payload.extend_from_slice(&item_id.to_le_bytes());
    payload.extend_from_slice(&0x0000u16.to_le_bytes()); // sub_id
    payload.extend_from_slice(&260u16.to_le_bytes()); // offset
    payload.push(4); // len
    payload.extend_from_slice(&[0x11, 0x22, 0x33, 0x44]);
    let req = MtFrame::sreq(MtSubsys::Sys, sys_cmd::NV_WRITE, payload);
    let out = srv.handle_frame(&req);
    assert_eq!(out.responses.len(), 1);
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::NvOperFailed.as_u8()],
        "AA7-1: slow-path NV write must fail closed when len() is Some but get() returns None"
    );
    assert_eq!(
        srv.nv().inner.get(0x01, item_id, 0x0000),
        Some(original),
        "AA7-1: existing NV item must not be overwritten with zeros"
    );
}

/// AA11-1: A compromised NWK-key holder sending OTA `GP Pairing` (`RemoveGPD=1` or key overwrite)
/// on EP 242 MUST NOT delete or overwrite an existing GPD key.
#[test]
fn r22_aa11_1_ota_gp_pairing_cannot_overwrite_or_wipe_keys_or_replay() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, None);
    form_network(&mut ncp, 10_000);

    let rtr_short = 0x4444u16;
    let rtr_ieee = 0x0015_8D00_AA11_4444u64;
    let rtr_tclk = [0x42u8; 16];
    ncp.host_mut()
        .unwrap()
        .import_backup_device(rtr_short, rtr_ieee, Some(rtr_tclk));

    let gpd_src_id = 0x1234_5678u32;
    let real_key = [0x5Au8; 16];
    let attacker_key = [0xEEu8; 16];

    let build_gp_pairing_zcl = |key: Option<[u8; 16]>, remove_gpd: bool| -> Vec<u8> {
        let options: u32 = if remove_gpd {
            1 << 4 // RemoveGPD = 1
        } else {
            (1 << 3) | (2 << 9) | (4 << 11) | (1 << 14) | (1 << 15)
        };
        let mut zcl = vec![0x19, 0x01, 0x01];
        zcl.extend_from_slice(&options.to_le_bytes()[..3]);
        zcl.extend_from_slice(&gpd_src_id.to_le_bytes());
        if !remove_gpd {
            zcl.extend_from_slice(&COORD_IEEE.to_le_bytes());
            zcl.extend_from_slice(&0x0000u16.to_le_bytes());
            zcl.push(0x02);
            zcl.extend_from_slice(&100u32.to_le_bytes());
            if let Some(k) = key {
                zcl.extend_from_slice(&k);
            }
        }
        zcl
    };

    // 1. Local host adds real_key via outbound AF_DATA_REQUEST on EP 242.
    let add_zcl = build_gp_pairing_zcl(Some(real_key), false);
    let mut af_req = Vec::new();
    af_req.extend_from_slice(&0xFFFDu16.to_le_bytes());
    af_req.push(ENDPOINT_GREEN_POWER);
    af_req.push(ENDPOINT_GREEN_POWER);
    af_req.extend_from_slice(&CLUSTER_GREEN_POWER.to_le_bytes());
    af_req.push(0x01);
    af_req.push(0x00);
    af_req.push(0x1E);
    af_req.push(add_zcl.len() as u8);
    af_req.extend_from_slice(&add_zcl);
    let _ = send_znp(
        &mut ncp,
        &MtFrame::sreq(MtSubsys::Af, af_cmd::DATA_REQUEST, af_req),
        20_000_000,
    );

    // 2. Compromised router sends OTA GP Pairing trying to overwrite key and then RemoveGPD=1.
    for (idx, zcl) in [
        build_gp_pairing_zcl(Some(attacker_key), false),
        build_gp_pairing_zcl(None, true),
    ]
    .into_iter()
    .enumerate()
    {
        let mut aps = ApsHeader {
            frame_type: ApsFrameType::Data,
            delivery_mode: ApsDeliveryMode::Unicast,
            ack_format: false,
            security: false,
            ack_request: false,
            extended_header: false,
            dst_endpoint: Some(ENDPOINT_GREEN_POWER),
            group_id: None,
            cluster_id: Some(CLUSTER_GREEN_POWER),
            profile_id: Some(PROFILE_GP),
            src_endpoint: Some(ENDPOINT_GREEN_POWER),
            aps_counter: (idx + 1) as u8,
            ext_hdr: None,
        }
        .encode();
        aps.extend_from_slice(&zcl);
        let rx = build_rf_nwk_spinel(
            rtr_short,
            rtr_ieee,
            0x0000,
            0x0000,
            (idx + 1) as u8,
            (idx + 1) as u32,
            &aps,
        );
        ncp.feed_spinel_frame(&rx, 40_000_000 + (idx as u64) * 10_000_000)
            .unwrap();
    }

    // 3. Snapshot must STILL contain real_key untouched!
    let snap_bytes = ncp
        .server()
        .nv()
        .get(
            NV_SYS_ID_INTERNAL,
            NV_ITEM_HOST_SNAPSHOT,
            NV_SUB_HOST_SNAPSHOT,
        )
        .unwrap();
    let snap = decode_snapshot(&snap_bytes).unwrap();
    assert!(
        snap.gp_keys
            .iter()
            .any(|k| k.device_id == u64::from(gpd_src_id) && k.key == real_key),
        "AA11-1: OTA GP Pairing must NOT overwrite or delete existing GPD key"
    );
}
