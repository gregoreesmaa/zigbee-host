//! Round 4 regression tests for `zigbee-ncp`:
//! 1. `ZDO_MGMT_LEAVE_REQ` (`0x25 0x34`) TI ZNP -> Zigbee PRO OTA flag bit-remapping.
//! 2. Z-Stack backup restore of `network_key_seq_num`, `nwk_update_id`, legacy `NV_NWKKEY`
//!    frame counter fallback, and `EX_TCLK_TABLE` / `EX_APS_KEY_DATA_TABLE` `txFrmCntr`.
//! 3. Symmetric Z-Stack backup export overlays for `NV_APS_LINK_KEY_TABLE`,
//!    `EX_APS_KEY_DATA_TABLE`, and `EX_ADDRMGR` `user` byte (`0x01` vs `0x02`).
//! 4. Green Power shared NWK key fallback (`!gp.security_key`) and ZCL `GP Pairing` (`cmd 0x01`)
//!    sniff (add + remove).
//! 5. `APP_CNF_BDB_SET_JOIN_USES_INSTALL_CODE_KEY` enforcement end-to-end.

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::parse_transport_key_aps;
use zigbee_host::green_power::{encrypt_gp_frame_into, GpDirection, GpFrame};
use zigbee_host::security::{derive_install_code_link_key, zigbee_install_code_crc16};
use zigbee_host::{
    decrypt_nwk_frame, ApsHeader, GpAppId, GpFrameType, GpSecurityLevel, HostEvent,
    MAC_ASSOC_STATUS_PAN_ACCESS_DENIED, MAC_ASSOC_STATUS_SUCCESS, MAC_CMD_ASSOCIATION_REQUEST,
    SNAPSHOT_FC_SAFETY_JUMP,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::nv::{
    EX_ADDRMGR, EX_APS_KEY_DATA_TABLE, EX_TCLK_TABLE, NV_APS_LINK_KEY_TABLE, NV_NIB, NV_NWKKEY,
    NV_NWK_ACTIVE_KEY_INFO, NV_PANID, NV_PRECFGKEY, NV_SYS_ID_ZSTACK,
};
use zigbee_znp::{
    af_cmd, app_cnf_cmd, bdb_mode, sys_cmd, zdo_cmd, AfDataRequest, AfIncomingMsg,
    AppCnfBdbSetChannelReq, AppCnfBdbSetJoinUsesInstallCodeKeyReq, AppCnfBdbStartCommissioningReq,
    InMemoryNvStore, MtFrame, MtFrameDecoder, MtSubsys, NvStore, SysNvKeyReq, SysNvReadReq,
    SysNvReadRsp, SysOsalNvLengthReq, SysOsalNvReadExtReq, SysOsalNvReadReq, SysOsalNvWriteReq,
    ZdoMgmtPermitJoinReq, ZnpStatus,
};

const COORD_IEEE: u64 = 0x0012_4B00_2500_0001;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
];

fn decode_znp(frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in frames {
        for &b in raw {
            if let Some(f) = dec.push_byte(b) {
                out.push(f);
            }
        }
    }
    out
}

fn wrap_spinel_rx_psdu(psdu: &[u8]) -> Vec<u8> {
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

fn form_network(ncp: &mut ZigbeeNcp<InMemoryNvStore>, pan_id: u16, now_us: u64) {
    ncp.feed_znp_bytes(
        &SysOsalNvWriteReq {
            id: NV_PANID,
            offset: 0,
            value: pan_id.to_le_bytes().to_vec(),
        }
        .to_frame()
        .encode(),
        now_us,
    );
    ncp.feed_znp_bytes(
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << 15,
        }
        .to_frame()
        .encode(),
        now_us + 100,
    );
    ncp.feed_znp_bytes(
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame()
        .encode(),
        now_us + 200,
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
}

fn build_assoc_request_spinel(pan_id: u16, device_ieee: u64, capability: u8) -> Vec<u8> {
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
        seq_num: Some(2),
        dst_pan_id: Some(pan_id),
        dst_addr: Addr::Short(0x0000),
        src_pan_id: Some(0xFFFF),
        src_addr: Addr::Extended(device_ieee),
        aux_security: None,
        header_ies: &[],
        payload: &[MAC_CMD_ASSOCIATION_REQUEST, capability],
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&builder, &mut psdu).unwrap();
    wrap_spinel_rx_psdu(&psdu[..len])
}

fn build_data_request_spinel(pan_id: u16, device_ieee: u64, seq: u8) -> Vec<u8> {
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
        dst_pan_id: Some(pan_id),
        dst_addr: Addr::Short(0x0000),
        src_pan_id: None,
        src_addr: Addr::Extended(device_ieee),
        aux_security: None,
        header_ies: &[],
        payload: &[0x04], // MAC_CMD_DATA_REQUEST
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&builder, &mut psdu).unwrap();
    wrap_spinel_rx_psdu(&psdu[..len])
}

fn wrap_gp_mac_spinel(gp_nwk: &[u8], seq: u8) -> Vec<u8> {
    let builder = FrameBuilder {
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
        seq_num: Some(seq),
        dst_pan_id: Some(0xFFFF),
        dst_addr: Addr::Short(0xFFFF),
        src_pan_id: None,
        src_addr: Addr::None,
        aux_security: None,
        header_ies: &[],
        payload: gp_nwk,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&builder, &mut psdu).unwrap();
    wrap_spinel_rx_psdu(&psdu[..len])
}

#[test]
fn zdo_mgmt_leave_req_remaps_ti_znp_flags_to_zigbee_pro_ota_bits() {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some([0x22; 32]));
    form_network(&mut ncp, 0x1A62, 1_000);

    let target_short = 0x2345u16;
    let target_ieee = 0x0015_8D00_0400_9999u64;

    // Test all 4 combinations of TI ZNP flags (bit 0 = Rejoin, bit 1 = RemoveChildren)
    // mapped to Zigbee PRO §2.4.3.3.4 OTA flags (bit 7 = Rejoin, bit 6 = RemoveChildren).
    for (i, (raw_flags, expected_ota_flags)) in [
        (0x00u8, 0x00u8),
        (0x01u8, 0x80u8), // Rejoin only
        (0x02u8, 0x40u8), // RemoveChildren only
        (0x03u8, 0xC0u8), // Rejoin + RemoveChildren
    ]
    .into_iter()
    .enumerate()
    {
        let mut payload = Vec::with_capacity(11);
        payload.extend_from_slice(&target_short.to_le_bytes());
        payload.extend_from_slice(&target_ieee.to_le_bytes());
        payload.push(raw_flags);

        let now_us = 100_000 + (i as u64) * 50_000;
        ncp.feed_znp_bytes(
            &MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_LEAVE_REQ, payload).encode(),
            now_us,
        );
        let _ = ncp.drain_znp_tx();
        let spinel_frames = ncp.drain_spinel_tx();
        let tx_raw = spinel_frames
            .iter()
            .find(|raw| {
                let sp = decode_spinel_frame(raw).unwrap();
                sp.header.iid == Iid::Zigbee
                    && sp.prop == Some(SpinelProp::StreamRaw)
                    && parse_frame(sp.payload)
                        .is_ok_and(|m| m.prefix.dst_addr == Addr::Short(target_short))
            })
            .expect("expected outbound ZDO Mgmt_Leave_req Spinel frame");
        let sp = decode_spinel_frame(tx_raw).unwrap();
        let mac = parse_frame(sp.payload).unwrap();
        let dec_nwk = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).unwrap();
        let (aps, aps_len) = ApsHeader::parse(&dec_nwk.payload).unwrap();
        assert_eq!(aps.cluster_id, Some(0x0034));
        let zdo_body = &dec_nwk.payload[aps_len..];
        assert_eq!(zdo_body.len(), 1 + 8 + 1); // TSN + DeviceAddress(8) + Flags(1)
        assert_eq!(&zdo_body[1..9], &target_ieee.to_le_bytes());
        assert_eq!(
            zdo_body[9], expected_ota_flags,
            "TI ZNP raw=0x{:02X} must map to OTA 0x{:02X}",
            raw_flags, expected_ota_flags
        );
    }
}

#[test]
fn backup_restore_loads_key_seq_num_nwk_update_id_and_aps_tx_frame_counter() {
    let mut nv = InMemoryNvStore::new();

    // 1. Active key seq num = 7 in NV_NWK_ACTIVE_KEY_INFO[0] + key in [1..17]
    let mut active_key_info = [0u8; 17];
    active_key_info[0] = 7;
    active_key_info[1..17].copy_from_slice(&TEST_NWK_KEY);
    nv.set_osal(NV_NWK_ACTIVE_KEY_INFO, &active_key_info);
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);

    // 2. Legacy NV_NWKKEY[17..21] provides NWK frame counter fallback when EX_NWK_SEC_MATERIAL_TABLE[0] is absent
    let mut nwkkey = [0u8; 21];
    nwkkey[0] = 5;
    nwkkey[1..17].copy_from_slice(&TEST_NWK_KEY);
    nwkkey[17..21].copy_from_slice(&50_000u32.to_le_bytes());
    nv.set_osal(NV_NWKKEY, &nwkkey);

    // 3. NV_NIB (110 B) with nwkUpdateId = 9 at byte 109
    let mut nib = [0u8; 110];
    nib[109] = 9;
    nv.set_osal(NV_NIB, &nib);

    // 4. EX_TCLK_TABLE[0] with txFrmCntr = 70_000 at [8..12]
    let mut tclk_entry = [0u8; 19];
    tclk_entry[0..8].copy_from_slice(&0x0015_8D00_0100_0001u64.to_le_bytes());
    tclk_entry[8..12].copy_from_slice(&70_000u32.to_le_bytes());
    nv.set(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 0, &tclk_entry);

    // 5. NV_APS_LINK_KEY_TABLE + EX_APS_KEY_DATA_TABLE[0] with higher txFrmCntr = 90_000 at [16..20]
    let mut lk_table = [0u8; 322];
    lk_table[0..2].copy_from_slice(&64u16.to_le_bytes());
    for slot in 0..64 {
        let base = 2 + slot * 5;
        lk_table[base..base + 2].copy_from_slice(&0xFFFEu16.to_le_bytes());
        lk_table[base + 2..base + 4].copy_from_slice(&0xFFFFu16.to_le_bytes());
    }
    lk_table[2..4].copy_from_slice(&0u16.to_le_bytes()); // ami = 0
    lk_table[4..6].copy_from_slice(&0u16.to_le_bytes()); // key_nv_id = 0
    nv.set_osal(NV_APS_LINK_KEY_TABLE, &lk_table);

    let mut key_data = [0u8; 24];
    key_data[0..16].copy_from_slice(&[0xAB; 16]);
    key_data[16..20].copy_from_slice(&90_000u32.to_le_bytes());
    nv.set(NV_SYS_ID_ZSTACK, EX_APS_KEY_DATA_TABLE, 0, &key_data);

    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some([0x33; 32]));
    form_network(&mut ncp, 0x1A62, 1_000);

    let host = ncp.host().expect("host formed");
    assert_eq!(host.config().network_key_seq_num, 7);
    assert_eq!(host.config().nwk_update_id, 9);
    assert!(
        host.nwk_frame_counter() >= 50_000 + SNAPSHOT_FC_SAFETY_JUMP,
        "NWK FC {} must include legacy NV_NWKKEY fallback + safety jump",
        host.nwk_frame_counter()
    );
    assert!(
        host.aps_frame_counter() >= 90_000 + SNAPSHOT_FC_SAFETY_JUMP,
        "APS FC {} must include max(EX_TCLK_TABLE, EX_APS_KEY_DATA_TABLE) + safety jump",
        host.aps_frame_counter()
    );
}

#[test]
fn symmetric_backup_export_overlays_for_aps_link_keys_and_addrmgr_user_byte() {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some([0x44; 32]));
    form_network(&mut ncp, 0x1A62, 1_000);

    let dev_a_short = 0x1111u16;
    let dev_a_ieee = 0x0015_8D00_0000_000Au64;
    let dev_b_short = 0x2222u16;
    let dev_b_ieee = 0x0015_8D00_0000_000Bu64;
    let dev_b_key = [0x5A; 16];
    let dev_c_ieee = 0x0015_8D00_0000_000Cu64;
    let dev_c_key = [0xA5; 16];

    {
        let host = ncp.host_mut().unwrap();
        // Device A: associated, no custom link key
        host.import_backup_device(dev_a_short, dev_a_ieee, None);
        // Device B: associated + custom link key
        host.import_backup_device(dev_b_short, dev_b_ieee, Some(dev_b_key));
        // Device C: security-only (no valid short addr 0xFFFE) + custom link key -> user byte 0x02
        host.import_backup_device(0xFFFE, dev_c_ieee, Some(dev_c_key));
    }

    // 1. Check EX_ADDRMGR user byte: 0x01 for A & B, 0x02 for C.
    for (sub_id, expected_user, expected_ieee) in [
        (0u16, 0x01u8, dev_a_ieee),
        (1u16, 0x01u8, dev_b_ieee),
        (2u16, 0x02u8, dev_c_ieee),
    ] {
        ncp.feed_znp_bytes(
            &SysNvReadReq {
                sys_id: NV_SYS_ID_ZSTACK,
                item_id: EX_ADDRMGR,
                sub_id,
                offset: 0,
                len: 11,
            }
            .to_frame()
            .encode(),
            2_000,
        );
        let rsps = decode_znp(&ncp.drain_znp_tx());
        let rd = SysNvReadRsp::decode(&rsps[0].payload).unwrap();
        assert_eq!(rd.status, ZnpStatus::Success.as_u8());
        assert_eq!(rd.value.len(), 11);
        assert_eq!(rd.value[0], expected_user);
        assert_eq!(&rd.value[3..11], &expected_ieee.to_le_bytes());
    }

    // 2. Check NV_APS_LINK_KEY_TABLE length == 322 via OSAL_NV_LENGTH and NV_LENGTH.
    ncp.feed_znp_bytes(
        &SysOsalNvLengthReq {
            id: NV_APS_LINK_KEY_TABLE,
        }
        .to_frame()
        .encode(),
        3_000,
    );
    let rsps = decode_znp(&ncp.drain_znp_tx());
    assert_eq!(rsps[0].payload, 322u16.to_le_bytes());

    // Read full 322-byte NV_APS_LINK_KEY_TABLE in 2 chunks (0..248 and 248..322).
    ncp.feed_znp_bytes(
        &SysOsalNvReadReq {
            id: NV_APS_LINK_KEY_TABLE,
            offset: 0,
        }
        .to_frame()
        .encode(),
        3_100,
    );
    let rd0 = SysNvReadRsp::decode(&decode_znp(&ncp.drain_znp_tx())[0].payload).unwrap();
    assert_eq!(rd0.status, ZnpStatus::Success.as_u8());
    assert_eq!(rd0.value.len(), 248);

    ncp.feed_znp_bytes(
        &SysOsalNvReadExtReq {
            id: NV_APS_LINK_KEY_TABLE,
            offset: 248,
        }
        .to_frame()
        .encode(),
        3_200,
    );
    let rd1 = SysNvReadRsp::decode(&decode_znp(&ncp.drain_znp_tx())[0].payload).unwrap();
    assert_eq!(rd1.status, ZnpStatus::Success.as_u8());
    assert_eq!(rd1.value.len(), 74);

    let mut full_table = rd0.value;
    full_table.extend_from_slice(&rd1.value);
    assert_eq!(full_table.len(), 322);
    assert_eq!(u16::from_le_bytes([full_table[0], full_table[1]]), 64);

    // Slot 0 -> Device B (ami = 1, key_nv_id = 0)
    assert_eq!(u16::from_le_bytes([full_table[2], full_table[3]]), 1);
    assert_eq!(u16::from_le_bytes([full_table[4], full_table[5]]), 0);
    // Slot 1 -> Device C (ami = 2, key_nv_id = 1)
    assert_eq!(u16::from_le_bytes([full_table[7], full_table[8]]), 2);
    assert_eq!(u16::from_le_bytes([full_table[9], full_table[10]]), 1);
    // Slot 2 -> unused (0xFFFE, 0xFFFF, 0x00)
    assert_eq!(u16::from_le_bytes([full_table[12], full_table[13]]), 0xFFFE);
    assert_eq!(u16::from_le_bytes([full_table[14], full_table[15]]), 0xFFFF);

    // 3. Check EX_APS_KEY_DATA_TABLE length == 24 for sub_id < 64, 0 for sub_id >= 64.
    ncp.feed_znp_bytes(
        &SysNvKeyReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_APS_KEY_DATA_TABLE,
            sub_id: 0,
        }
        .to_frame(sys_cmd::NV_LENGTH)
        .encode(),
        4_000,
    );
    assert_eq!(
        decode_znp(&ncp.drain_znp_tx())[0].payload,
        24u32.to_le_bytes()
    );

    ncp.feed_znp_bytes(
        &SysNvKeyReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_APS_KEY_DATA_TABLE,
            sub_id: 64,
        }
        .to_frame(sys_cmd::NV_LENGTH)
        .encode(),
        4_100,
    );
    assert_eq!(
        decode_znp(&ncp.drain_znp_tx())[0].payload,
        0u32.to_le_bytes()
    );

    // Read EX_APS_KEY_DATA_TABLE[0] (dev_b_key) and [1] (dev_c_key).
    for (slot, expected_key) in [(0u16, dev_b_key), (1u16, dev_c_key)] {
        ncp.feed_znp_bytes(
            &SysNvReadReq {
                sys_id: NV_SYS_ID_ZSTACK,
                item_id: EX_APS_KEY_DATA_TABLE,
                sub_id: slot,
                offset: 0,
                len: 24,
            }
            .to_frame()
            .encode(),
            4_200 + u64::from(slot),
        );
        let rd = SysNvReadRsp::decode(&decode_znp(&ncp.drain_znp_tx())[0].payload).unwrap();
        assert_eq!(rd.status, ZnpStatus::Success.as_u8());
        assert_eq!(rd.value.len(), 24);
        assert_eq!(&rd.value[0..16], &expected_key);
        let exported_tx_fc =
            u32::from_le_bytes([rd.value[16], rd.value[17], rd.value[18], rd.value[19]]);
        assert_eq!(exported_tx_fc, ncp.host().unwrap().aps_frame_counter());
    }
}

#[test]
fn green_power_shared_nwk_key_fallback_and_zcl_gp_pairing_sniff() {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some([0x55; 32]));
    form_network(&mut ncp, 0x1A62, 1_000);

    // 1. Shared NWK key fallback: GPD frame with security_key == false encrypted with TEST_NWK_KEY
    //    must decrypt and emit GP Notification (0x00) without any explicit GP_SEC_RSP!
    let shared_src_id = 0x1122_3344u32;
    let gp_shared = GpFrame {
        nwk_fcf: 0x8C,
        frame_type: GpFrameType::Data,
        auto_commissioning: false,
        ext_nwk_fcf_present: true,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        security_key: false,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: Some(shared_src_id),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: Some(10),
        command_id: 0x22,
        command_payload: &[0xDE, 0xAD],
        mic: None,
        payload_offset: 0,
    };
    let mut gp_buf = [0u8; 64];
    let gp_len = encrypt_gp_frame_into(&gp_shared, &TEST_NWK_KEY, &mut gp_buf).unwrap();
    ncp.feed_spinel_frame(&wrap_gp_mac_spinel(&gp_buf[..gp_len], 1), 10_000)
        .unwrap();
    let znp = decode_znp(&ncp.drain_znp_tx());
    let af = AfIncomingMsg::decode(
        &znp.iter()
            .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
            .expect("expected GP Notification AF_INCOMING_MSG for shared NWK key")
            .payload,
    )
    .unwrap();
    assert_eq!(
        af.data[2], 0x00,
        "shared NWK key GPD must emit GP Notification (0x00)"
    );

    // 2. ZCL GP Pairing (cmd 0x01) sniff: send AF_DATA_REQUEST on EP 242 / cluster 0x0021
    //    with AddSink (bit 3) + GpdKeyPresent (bit 15) + GpdSecurityFcPresent (bit 14),
    //    CommMode = 1 (Groupcast, 2B SinkGroupID).
    let indiv_src_id = 0x5566_7788u32;
    let indiv_key = [0x7E; 16];
    let opts: u32 = (1 << 3) | (1 << 5) | (1 << 14) | (1 << 15); // AppID=0, AddSink, CommMode=1, FcPresent, KeyPresent
    let mut zcl_pairing = vec![0x09, 0x01, 0x01]; // FCF=cluster-specific server->client, TSN=1, Cmd=GP Pairing(0x01)
    zcl_pairing.extend_from_slice(&opts.to_le_bytes()[0..3]);
    zcl_pairing.extend_from_slice(&indiv_src_id.to_le_bytes());
    zcl_pairing.extend_from_slice(&0x1234u16.to_le_bytes()); // SinkGroupID
    zcl_pairing.push(0x02); // DeviceID
    zcl_pairing.extend_from_slice(&1u32.to_le_bytes()); // SecurityFC
    zcl_pairing.extend_from_slice(&indiv_key); // 16-byte GPD key

    ncp.feed_znp_bytes(
        &AfDataRequest {
            dst_addr: 0xFFFD,
            dst_endpoint: 242,
            src_endpoint: 242,
            cluster_id: 0x0021,
            trans_id: 1,
            options: 0,
            radius: 30,
            data: zcl_pairing,
        }
        .to_frame()
        .encode(),
        20_000,
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // Feed individual-key GP frame (security_key == true) -> decrypted via sniffed GP Pairing key!
    let gp_indiv = GpFrame {
        nwk_fcf: 0x8C,
        frame_type: GpFrameType::Data,
        auto_commissioning: false,
        ext_nwk_fcf_present: true,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
        security_key: true,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: Some(indiv_src_id),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: Some(20),
        command_id: 0x22,
        command_payload: &[0xCA, 0xFE],
        mic: None,
        payload_offset: 0,
    };
    let gp_len2 = encrypt_gp_frame_into(&gp_indiv, &indiv_key, &mut gp_buf).unwrap();
    ncp.feed_spinel_frame(&wrap_gp_mac_spinel(&gp_buf[..gp_len2], 2), 30_000)
        .unwrap();
    let af2 = AfIncomingMsg::decode(
        &decode_znp(&ncp.drain_znp_tx())
            .iter()
            .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
            .expect("expected GP Notification after GP Pairing sniff")
            .payload,
    )
    .unwrap();
    assert_eq!(af2.data[2], 0x00);

    // 3. ZCL GP Pairing with RemoveGpd (bit 4) removes key -> subsequent frame emits
    //    GP Commissioning Notification (0x04) with SecurityProcessingFailed = 1.
    let remove_opts: u32 = 1 << 4; // AppID=0, RemoveGpd
    let mut zcl_remove = vec![0x09, 0x02, 0x01];
    zcl_remove.extend_from_slice(&remove_opts.to_le_bytes()[0..3]);
    zcl_remove.extend_from_slice(&indiv_src_id.to_le_bytes());
    ncp.feed_znp_bytes(
        &AfDataRequest {
            dst_addr: 0xFFFD,
            dst_endpoint: 242,
            src_endpoint: 242,
            cluster_id: 0x0021,
            trans_id: 2,
            options: 0,
            radius: 30,
            data: zcl_remove,
        }
        .to_frame()
        .encode(),
        40_000,
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // Enable GP Proxy Commissioning Mode (14-0563-19 §A.3.3.5.3) so the removed GPD's
    // unknown-key frame emits GP Commissioning Notification (0x04) with SecurityProcessingFailed=1.
    ncp.feed_znp_bytes(
        &AfDataRequest {
            dst_addr: 0xFFFD,
            dst_endpoint: 242,
            src_endpoint: 242,
            cluster_id: 0x0021,
            trans_id: 3,
            options: 0,
            radius: 30,
            data: vec![0x19, 0x01, 0x02, 0x01],
        }
        .to_frame()
        .encode(),
        45_000,
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    let gp_indiv_next = GpFrame {
        sec_frame_counter: Some(21),
        ..gp_indiv
    };
    let gp_len3 = encrypt_gp_frame_into(&gp_indiv_next, &indiv_key, &mut gp_buf).unwrap();
    ncp.feed_spinel_frame(&wrap_gp_mac_spinel(&gp_buf[..gp_len3], 3), 50_000)
        .unwrap();
    let af3 = AfIncomingMsg::decode(
        &decode_znp(&ncp.drain_znp_tx())
            .iter()
            .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG)
            .expect("expected GP Commissioning Notification after RemoveGpd")
            .payload,
    )
    .unwrap();
    assert_eq!(af3.data[2], 0x04);
    let opts3 = u16::from_le_bytes([af3.data[3], af3.data[4]]);
    assert_ne!(opts3 & (1 << 9), 0);
}

#[test]
fn bdb_join_uses_install_code_key_refuses_unknown_and_accepts_provisioned_device() {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some([0x66; 32]));
    let pan_id = 0x1A62u16;
    form_network(&mut ncp, pan_id, 1_000);

    // Enable bdbJoinUsesInstallCodeKey and open permit join.
    ncp.feed_znp_bytes(
        &AppCnfBdbSetJoinUsesInstallCodeKeyReq {
            join_uses_install_code_key: true,
        }
        .to_frame()
        .encode(),
        5_000,
    );
    ncp.feed_znp_bytes(
        &ZdoMgmtPermitJoinReq {
            addr_mode: 0x0F,
            dst_addr: 0xFFFC,
            duration: 60,
            tc_significance: 0x01,
        }
        .to_frame()
        .encode(),
        6_000,
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // 1. Device WITHOUT install code must be denied during MAC Association (no Transport-Key).
    let unknown_ieee = 0x0015_8D00_DEAD_0001u64;
    let ev_denied = ncp
        .feed_spinel_frame(
            &build_assoc_request_spinel(pan_id, unknown_ieee, 0x8E),
            10_000,
        )
        .unwrap();
    assert!(matches!(
        ev_denied,
        Some(HostEvent::AssociationResponded {
            device_ieee,
            status,
            ..
        }) if device_ieee == unknown_ieee && status == MAC_ASSOC_STATUS_PAN_ACCESS_DENIED
    ));
    let _ = ncp.drain_spinel_tx();

    // 2. Register an install code for `allowed_ieee`, then associate + poll twice -> succeeds!
    let allowed_ieee = 0x0015_8D00_CAFE_0002u64;
    let code_body: [u8; 16] = [
        0x10, 0x21, 0x32, 0x43, 0x54, 0x65, 0x76, 0x87, 0x98, 0xA9, 0xBA, 0xCB, 0xDC, 0xED, 0xFE,
        0x0F,
    ];
    let crc = zigbee_install_code_crc16(&code_body);
    let mut ic_with_crc = [0u8; 18];
    ic_with_crc[..16].copy_from_slice(&code_body);
    ic_with_crc[16..18].copy_from_slice(&crc.to_le_bytes());
    let expected_lk = derive_install_code_link_key(&ic_with_crc).unwrap();

    let mut add_ic_payload = Vec::with_capacity(27);
    add_ic_payload.push(0x01);
    add_ic_payload.extend_from_slice(&allowed_ieee.to_le_bytes());
    add_ic_payload.extend_from_slice(&ic_with_crc);
    ncp.feed_znp_bytes(
        &MtFrame::sreq(
            MtSubsys::AppCnf,
            app_cnf_cmd::BDB_ADD_INSTALLCODE,
            add_ic_payload,
        )
        .encode(),
        20_000,
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    let ev_ok = ncp
        .feed_spinel_frame(
            &build_assoc_request_spinel(pan_id, allowed_ieee, 0x8E),
            30_000,
        )
        .unwrap();
    assert!(matches!(
        ev_ok,
        Some(HostEvent::AssociationResponded {
            device_ieee,
            status,
            ..
        }) if device_ieee == allowed_ieee && status == MAC_ASSOC_STATUS_SUCCESS
    ));
    let _ = ncp.drain_spinel_tx();

    // Poll 1 -> Association Response, Poll 2 -> Transport-Key encrypted with install-code key.
    ncp.feed_spinel_frame(&build_data_request_spinel(pan_id, allowed_ieee, 3), 35_000)
        .unwrap();
    let _ = ncp.drain_spinel_tx();
    ncp.feed_spinel_frame(&build_data_request_spinel(pan_id, allowed_ieee, 4), 40_000)
        .unwrap();
    let poll2 = ncp.drain_spinel_tx();
    let tk_raw = poll2
        .iter()
        .find(|raw| {
            let sp = decode_spinel_frame(raw).unwrap();
            sp.header.iid == Iid::Zigbee
                && sp.prop == Some(SpinelProp::StreamRaw)
                && parse_frame(sp.payload).unwrap().prefix.fcf.frame_type == FrameType::Data
        })
        .expect("expected APS Transport-Key for install-code device");
    let tk_mac = parse_frame(decode_spinel_frame(tk_raw).unwrap().payload).unwrap();
    let (_nwk_hdr, nwk_len) = zigbee_host::NwkHeader::parse(tk_mac.payload).unwrap();
    let (_, _, tk_cmd) = parse_transport_key_aps(&tk_mac.payload[nwk_len..], &expected_lk, None)
        .expect("Transport-Key must decrypt with install-code link key");
    assert_eq!(tk_cmd.network_key, TEST_NWK_KEY);
}
