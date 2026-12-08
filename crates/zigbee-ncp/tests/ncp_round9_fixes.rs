//! Round 9 regression tests for `zigbee-ncp`:
//! 1. Incoming Green Power `GpDirection::ToZgpd` GPDFs are dropped (never
//!    forwarded as `AF_INCOMING_MSG` on endpoint 242).
//! 2. Replacing an existing device's short address prunes the stale short
//!    address from `ZnpServer::assoc_devices` via `remove_assoc_short_addr`.

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::{
    encode_gp_frame_into, encrypt_nwk_frame, ApsDeliveryMode, ApsFrameType, ApsHeader, GpAppId,
    GpDirection, GpFrame, GpFrameType, GpSecurityLevel, NwkAuxSecHeader, NwkDiscoverRoute,
    NwkFrameControl, NwkFrameType, NwkHeader, PROFILE_ZDO,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    af_cmd, bdb_mode, AppCnfBdbSetChannelReq, AppCnfBdbStartCommissioningReq, InMemoryNvStore,
    MtCmdType, MtFrame, MtFrameDecoder, MtSubsys, SysOsalNvWriteReq, NV_PANID, NV_PRECFGKEY,
};

const COORD_IEEE: u64 = 0x0012_4B00_2900_0001;
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 15;
const TEST_NWK_KEY: [u8; 16] = [
    0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3A, 0x3B, 0x3C, 0x3D, 0x3E, 0x3F, 0x40,
];

fn decode_znp(frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in frames {
        out.extend(dec.feed(raw));
    }
    out
}

fn send_znp(ncp: &mut ZigbeeNcp<InMemoryNvStore>, frame: &MtFrame, now_us: u64) -> Vec<MtFrame> {
    ncp.feed_znp_bytes(&frame.encode(), now_us);
    decode_znp(&ncp.drain_znp_tx())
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

fn form_test_network() -> ZigbeeNcp<InMemoryNvStore> {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0x99; 32]));
    let _ = send_znp(
        &mut ncp,
        &SysOsalNvWriteReq {
            id: NV_PANID,
            offset: 0,
            value: TEST_PAN_ID.to_le_bytes().to_vec(),
        }
        .to_frame(),
        1_000,
    );
    let _ = send_znp(
        &mut ncp,
        &SysOsalNvWriteReq {
            id: NV_PRECFGKEY,
            offset: 0,
            value: TEST_NWK_KEY.to_vec(),
        }
        .to_frame(),
        2_000,
    );
    let _ = send_znp(
        &mut ncp,
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << TEST_CHANNEL,
        }
        .to_frame(),
        3_000,
    );
    let _ = send_znp(
        &mut ncp,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame(),
        4_000,
    );
    ncp.tick(5_000);
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();
    ncp
}

#[test]
fn round9_gp_to_zgpd_direction_gpdf_is_dropped() {
    let mut ncp = form_test_network();

    // Build an incoming GPDF with Direction::ToZgpd (must be dropped).
    let to_zgpd = GpFrame {
        frame_type: GpFrameType::Data,
        ext_nwk_fcf_present: true,
        nwk_fcf: 0,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::NoSecurity,
        security_key: false,
        rx_after_tx: false,
        direction: GpDirection::ToZgpd,
        auto_commissioning: false,
        src_id: Some(0x0102_0304),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: None,
        command_id: 0x20, // Toggle
        command_payload: &[],
        mic: None,
        payload_offset: 0,
    };
    let mut gp_buf = [0u8; 64];
    let gp_len = encode_gp_frame_into(&to_zgpd, &mut gp_buf).unwrap();
    let spinel = wrap_gp_mac_spinel(&gp_buf[..gp_len], 1);
    let _ = ncp.feed_spinel_frame(&spinel, 10_000);
    let znp_out = decode_znp(&ncp.drain_znp_tx());
    assert!(
        !znp_out.iter().any(|f| f.cmd_type == MtCmdType::Areq
            && f.subsys == MtSubsys::Af
            && f.cmd1 == af_cmd::INCOMING_MSG),
        "ToZgpd GPDF must be dropped without emitting AF_INCOMING_MSG"
    );

    // Sanity check: identical GPDF with Direction::FromZgpd IS delivered.
    let from_zgpd = GpFrame {
        direction: GpDirection::FromZgpd,
        ..to_zgpd
    };
    let gp_len2 = encode_gp_frame_into(&from_zgpd, &mut gp_buf).unwrap();
    let spinel2 = wrap_gp_mac_spinel(&gp_buf[..gp_len2], 2);
    let _ = ncp.feed_spinel_frame(&spinel2, 20_000);
    let znp_out2 = decode_znp(&ncp.drain_znp_tx());
    assert!(
        znp_out2.iter().any(|f| f.cmd_type == MtCmdType::Areq
            && f.subsys == MtSubsys::Af
            && f.cmd1 == af_cmd::INCOMING_MSG),
        "FromZgpd GPDF must be delivered as AF_INCOMING_MSG"
    );
}

#[test]
fn round9_device_short_addr_replacement_prunes_stale_assoc_entry() {
    let mut ncp = form_test_network();

    let dev_ieee: u64 = 0x0015_8D00_1122_3344;
    let build_device_annce_spinel = |short_addr: u16, nwk_fc: u32, mac_seq: u8| -> Vec<u8> {
        let mut zdo_payload = [0u8; 12];
        zdo_payload[0] = mac_seq; // ZDO TSN
        zdo_payload[1..3].copy_from_slice(&short_addr.to_le_bytes());
        zdo_payload[3..11].copy_from_slice(&dev_ieee.to_le_bytes());
        zdo_payload[11] = 0x8E; // router capability

        let aps_hdr = ApsHeader {
            frame_type: ApsFrameType::Data,
            delivery_mode: ApsDeliveryMode::Broadcast,
            ack_format: false,
            security: false,
            ack_request: false,
            extended_header: false,
            dst_endpoint: Some(0),
            group_id: None,
            cluster_id: Some(0x0013), // Device_annce
            profile_id: Some(PROFILE_ZDO),
            src_endpoint: Some(0),
            aps_counter: mac_seq,
            ext_hdr: None,
        };
        let mut aps_frame = aps_hdr.encode();
        aps_frame.extend_from_slice(&zdo_payload);

        let nwk_hdr = NwkHeader {
            frame_ctrl: NwkFrameControl {
                frame_type: NwkFrameType::Data,
                protocol_version: 2,
                discover_route: NwkDiscoverRoute::Suppress,
                multicast: false,
                security: true,
                source_route: false,
                dst_ieee: false,
                src_ieee: true,
                end_device_initiator: false,
            },
            dst_addr: 0xFFFD,
            src_addr: short_addr,
            radius: 30,
            seq_num: mac_seq,
            dst_ieee: None,
            src_ieee: Some(dev_ieee),
            multicast_ctrl: None,
            source_route: None,
        };
        let aux = NwkAuxSecHeader::network_key(nwk_fc, dev_ieee, 0);
        let encrypted_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, &aps_frame, &TEST_NWK_KEY).unwrap();

        let mac = FrameBuilder {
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
            seq_num: Some(mac_seq),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(0xFFFF),
            src_pan_id: None,
            src_addr: Addr::Short(short_addr),
            aux_security: None,
            header_ies: &[],
            payload: &encrypted_nwk,
        };
        let mut psdu = [0u8; MAX_PSDU_LEN];
        let psdu_len = build_frame(&mac, &mut psdu).unwrap();
        wrap_spinel_rx_psdu(&psdu[..psdu_len])
    };

    // Open permit-join so Device_annce for a newly-joining device is permitted to bind (DD11-2).
    ncp.host_mut().unwrap().permit_join(60, 5_000);

    // First Device_annce with short_addr 0x1234.
    let _ = ncp.feed_spinel_frame(&build_device_annce_spinel(0x1234, 1, 1), 10_000);
    let _ = ncp.drain_znp_tx();
    assert_eq!(ncp.server().assoc_devices(), &[0x1234]);

    // Same IEEE re-announces with new short_addr 0x5678 -> 0x1234 must be pruned.
    let _ = ncp.feed_spinel_frame(&build_device_annce_spinel(0x5678, 2, 2), 20_000);
    let _ = ncp.drain_znp_tx();
    assert_eq!(
        ncp.server().assoc_devices(),
        &[0x5678],
        "stale short address 0x1234 must be removed when replaced by 0x5678"
    );
}
