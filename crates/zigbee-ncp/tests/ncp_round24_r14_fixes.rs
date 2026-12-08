//! Targeted regression tests for Round 14 consolidated audit fixes in `zigbee-ncp` (`N10-1`).

#![forbid(unsafe_code)]

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::ApsDeliveryMode;
use zigbee_host::{encrypt_nwk_frame, ApsHeader, NwkAuxSecHeader, NwkFrameControl, NwkHeader};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    bdb_mode, zdo_cmd, AppCnfBdbSetChannelReq, AppCnfBdbStartCommissioningReq, InMemoryNvStore,
    MtFrame, MtFrameDecoder, MtSubsys, SysOsalNvWriteReq, NV_PANID, NV_PRECFGKEY,
};

const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 20;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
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
    ncp.tick(base_us + 4_000);
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();
    assert!(ncp.host().is_some());
}

fn wrap_nwk_rx_spinel(
    src_short: u16,
    src_ieee: u64,
    nwk_fc: u32,
    seq: u8,
    aps_payload: &[u8],
) -> Vec<u8> {
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: 0x0000,
        src_addr: src_short,
        radius: 5,
        seq_num: seq,
        dst_ieee: None,
        src_ieee: Some(src_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, 0);
    let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, aps_payload, &TEST_NWK_KEY).unwrap();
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
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(0x0000),
            src_pan_id: None,
            src_addr: Addr::Short(src_short),
            aux_security: None,
            header_ies: &[],
            payload: &enc_nwk,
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

/// N10-1: Paginated or truncated remote `NWK_addr_rsp` (`0x8000`) and `IEEE_addr_rsp` (`0x8001`)
/// must clamp MT `NumAssocDev` (`buf[12]`) to the actual count of 2-byte short addresses present
/// in `buf[13..]` so `zigbee-herdsman` never throws `RangeError`.
#[test]
fn n10_1_remote_nwk_and_ieee_addr_rsp_clamp_num_assoc_dev() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, None);
    form_network(&mut ncp, 1_000);

    let router_short = 0x3001u16;
    let router_ieee = 0x0015_8D00_3001_0001u64;

    // 1. Paginated remote NWK_addr_rsp (0x8000): OTA NumAssocDev = 10 (total), StartIndex = 8,
    //    and 2 associated short addresses present (4 bytes).
    let mut zdo_paginated = vec![0x01u8, 0x00]; // TSN=1, Status=Success
    zdo_paginated.extend_from_slice(&router_ieee.to_le_bytes());
    zdo_paginated.extend_from_slice(&router_short.to_le_bytes());
    zdo_paginated.push(10); // OTA NumAssocDev = 10
    zdo_paginated.push(8); // OTA StartIndex = 8
    zdo_paginated.extend_from_slice(&0x4001u16.to_le_bytes());
    zdo_paginated.extend_from_slice(&0x4002u16.to_le_bytes());
    let mut aps1 = ApsHeader::zdo(ApsDeliveryMode::Unicast, 0x8000, 1, false).encode();
    aps1.extend_from_slice(&zdo_paginated);
    let rx1 = wrap_nwk_rx_spinel(router_short, router_ieee, 1, 1, &aps1);
    ncp.feed_spinel_frame(&rx1, 10_000).unwrap();
    let inds = decode_znp(&ncp.drain_znp_tx());
    let rsp1 = inds
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::NWK_ADDR_RSP)
        .expect("ZDO_NWK_ADDR_RSP");
    assert_eq!(rsp1.payload.len(), 17);
    assert_eq!(rsp1.payload[11], 8, "StartIndex must be preserved");
    assert_eq!(
        rsp1.payload[12], 2,
        "NumAssocDev must be clamped to actual 2-byte entry count (2)"
    );

    // 2. Truncated remote IEEE_addr_rsp (0x8001): OTA NumAssocDev = 5, StartIndex = 0,
    //    with only 1 full short address + 1 dangling byte (3 bytes).
    let mut zdo_trunc = vec![0x02u8, 0x00];
    zdo_trunc.extend_from_slice(&router_ieee.to_le_bytes());
    zdo_trunc.extend_from_slice(&router_short.to_le_bytes());
    zdo_trunc.push(5); // OTA NumAssocDev = 5
    zdo_trunc.push(0); // OTA StartIndex = 0
    zdo_trunc.extend_from_slice(&0x4003u16.to_le_bytes());
    zdo_trunc.push(0xAA); // dangling trailing byte
    let mut aps2 = ApsHeader::zdo(ApsDeliveryMode::Unicast, 0x8001, 2, false).encode();
    aps2.extend_from_slice(&zdo_trunc);
    let rx2 = wrap_nwk_rx_spinel(router_short, router_ieee, 2, 2, &aps2);
    ncp.feed_spinel_frame(&rx2, 20_000).unwrap();
    let inds = decode_znp(&ncp.drain_znp_tx());
    let rsp2 = inds
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::IEEE_ADDR_RSP)
        .expect("ZDO_IEEE_ADDR_RSP");
    assert_eq!(rsp2.payload.len(), 16);
    assert_eq!(rsp2.payload[11], 0);
    assert_eq!(
        rsp2.payload[12], 1,
        "NumAssocDev must be clamped to floor((16 - 13) / 2) = 1"
    );

    // 3. Malformed 12-byte OTA NWK_addr_rsp claiming NumAssocDev = 7 with 0 entries present.
    let mut zdo12 = vec![0x03u8, 0x00];
    zdo12.extend_from_slice(&router_ieee.to_le_bytes());
    zdo12.extend_from_slice(&router_short.to_le_bytes());
    zdo12.push(7); // bogus NumAssocDev=7 with no StartIndex or AssocDevList
    let mut aps3 = ApsHeader::zdo(ApsDeliveryMode::Unicast, 0x8000, 3, false).encode();
    aps3.extend_from_slice(&zdo12);
    let rx3 = wrap_nwk_rx_spinel(router_short, router_ieee, 3, 3, &aps3);
    ncp.feed_spinel_frame(&rx3, 30_000).unwrap();
    let inds = decode_znp(&ncp.drain_znp_tx());
    let rsp3 = inds
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::NWK_ADDR_RSP)
        .expect("ZDO_NWK_ADDR_RSP for 12-byte OTA body");
    assert_eq!(rsp3.payload.len(), 13);
    assert_eq!(rsp3.payload[11], 0);
    assert_eq!(
        rsp3.payload[12], 0,
        "12-byte body has 0 AssocDevList entries"
    );
}
