//! Targeted regression tests for Round 16 consolidated audit fixes in `zigbee-ncp` (`S12-1`).

#![forbid(unsafe_code)]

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

#[test]
fn r16_s12_1_local_zdo_ieee_addr_req_answers_for_direct_end_device_child() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0x55u8; 32]));
    let t0 = 1_000_000u64;
    form_network(&mut ncp, t0);

    // Register a direct sleepy End Device child in the coordinator's neighbor table.
    let child_short = 0x4242u16;
    let child_ieee = 0x0015_8D00_4242_BEEFu64;
    {
        let host = ncp.host_mut().unwrap();
        host.import_backup_device(child_short, child_ieee, None);
        assert!(host.mark_backup_end_device(child_short, false));
    }
    let _ = ncp.drain_spinel_tx();

    // Send ZDO_IEEE_ADDR_REQ (0x01): [ShortAddr(2), ReqType(1), StartIndex(1)].
    let mut payload = Vec::with_capacity(4);
    payload.extend_from_slice(&child_short.to_le_bytes());
    payload.push(0x00); // Single device response
    payload.push(0x00); // StartIndex = 0
    let req = MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::IEEE_ADDR_REQ, payload);

    let replies = send_znp(&mut ncp, &req, t0 + 10_000);
    ncp.tick(t0 + 20_000);

    // Must emit an immediate local ZDO_IEEE_ADDR_RSP AREQ with status=0, child_ieee, child_short
    // and ZERO over-the-air Spinel TX frames.
    let rf_tx = ncp.drain_spinel_tx();
    assert!(
        rf_tx.is_empty(),
        "S12-1: local ZDO_IEEE_ADDR_REQ for direct End Device child must NOT transmit over RF, got {} frames",
        rf_tx.len()
    );

    let rsp = replies
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::IEEE_ADDR_RSP)
        .expect("S12-1: expected local ZDO_IEEE_ADDR_RSP AREQ");
    assert!(
        rsp.payload.len() >= 11,
        "unexpected ZDO_IEEE_ADDR_RSP length: {}",
        rsp.payload.len()
    );
    assert_eq!(rsp.payload[0], 0x00, "expected ZDO_STATUS_SUCCESS");
    let got_ieee = u64::from_le_bytes(rsp.payload[1..9].try_into().unwrap());
    let got_short = u16::from_le_bytes(rsp.payload[9..11].try_into().unwrap());
    assert_eq!(got_ieee, child_ieee);
    assert_eq!(got_short, child_short);
}
