//! Targeted regression tests for Round 12 consolidated audit fixes in `zigbee-ncp` (`S11-3`).

#![forbid(unsafe_code)]

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::nwk::{build_rejoin_request_cmd, RejoinRequestCmd, ZigbeeKeyType};
use zigbee_host::{encrypt_nwk_frame, NwkAuxSecHeader, NwkFrameControl, NwkHeader};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    bdb_mode, zdo_cmd, AppCnfBdbSetChannelReq, AppCnfBdbStartCommissioningReq, InMemoryNvStore,
    MtCmdType, MtFrame, MtFrameDecoder, MtSubsys, SysOsalNvWriteReq, NV_PANID, NV_PRECFGKEY,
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

fn build_mac_data_spinel(src_short: u16, seq: u8, nwk_payload: &[u8]) -> Vec<u8> {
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
                frame_version: FrameVersion::Ieee2006,
                src_addr_mode: AddrMode::Short,
            },
            seq_num: Some(seq),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(0x0000),
            src_pan_id: None,
            src_addr: Addr::Short(src_short),
            aux_security: None,
            header_ies: &[],
            payload: nwk_payload,
        },
        &mut psdu,
    )
    .unwrap();
    wrap_psdu_spinel(&psdu[..psdu_len])
}

/// S11-3: `ZigbeeNcp` must suppress `ZDO_TC_DEV_IND` on unauthenticated unsecured TC Rejoin
/// (`HostEvent::RejoinResponded { secured: false }`) and emit `ZDO_TC_DEV_IND` on NWK-secured
/// Rejoin (`HostEvent::RejoinResponded { secured: true }`).
#[test]
fn s11_3_ncp_suppresses_zdo_tc_dev_ind_on_unsecured_rejoin_and_emits_on_secured_rejoin() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0x5A; 32]));
    form_network(&mut ncp, 100_000);

    let dev_short = 0x3101u16;
    let dev_ieee = 0x0015_8D00_3101_0001u64;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(dev_short, dev_ieee, Some([0x55u8; 16]));

    // 1. Unsecured TC Rejoin Request (`secured: false`) -> MUST NOT emit ZDO_TC_DEV_IND.
    let mut unsec_fcf = NwkFrameControl::command_secured();
    unsec_fcf.security = false;
    unsec_fcf.src_ieee = true;
    let unsec_hdr = NwkHeader {
        frame_ctrl: unsec_fcf,
        dst_addr: 0x0000,
        src_addr: dev_short,
        radius: 1,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: Some(dev_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let mut unsec_nwk = unsec_hdr.encode();
    unsec_nwk.extend_from_slice(&build_rejoin_request_cmd(&RejoinRequestCmd {
        capability: 0x8E,
    }));
    let unsec_spinel = build_mac_data_spinel(dev_short, 1, &unsec_nwk);
    ncp.feed_spinel_frame(&unsec_spinel, 1_000_000).unwrap();
    let znp_unsec = decode_znp(&ncp.drain_znp_tx());
    assert!(
        !znp_unsec.iter().any(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::TC_DEV_IND
        }),
        "unsecured TC Rejoin must NOT emit ZDO_TC_DEV_IND to ZNP host"
    );

    // 2. NWK-secured Rejoin Request (`secured: true`) -> MUST emit ZDO_TC_DEV_IND.
    let mut sec_fcf = NwkFrameControl::command_secured();
    sec_fcf.src_ieee = true;
    let sec_hdr = NwkHeader {
        frame_ctrl: sec_fcf,
        dst_addr: 0x0000,
        src_addr: dev_short,
        radius: 1,
        seq_num: 2,
        dst_ieee: None,
        src_ieee: Some(dev_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader {
        key_type: ZigbeeKeyType::NetworkKey,
        extended_nonce: true,
        sec_ctrl_upper: 0,
        frame_counter: 1,
        source_ieee: Some(dev_ieee),
        key_seq_num: Some(0),
    };
    let sec_cmd = build_rejoin_request_cmd(&RejoinRequestCmd { capability: 0x8E });
    let sec_nwk = encrypt_nwk_frame(&sec_hdr, &aux, &sec_cmd, &TEST_NWK_KEY).unwrap();
    let sec_spinel = build_mac_data_spinel(dev_short, 2, &sec_nwk);
    ncp.feed_spinel_frame(&sec_spinel, 2_000_000).unwrap();
    let znp_sec = decode_znp(&ncp.drain_znp_tx());
    let tc_ind = znp_sec
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::TC_DEV_IND
        })
        .expect("NWK-secured Rejoin must emit ZDO_TC_DEV_IND");
    assert_eq!(tc_ind.payload.len(), 12);
    assert_eq!(
        u16::from_le_bytes([tc_ind.payload[0], tc_ind.payload[1]]),
        dev_short
    );
    assert_eq!(
        u64::from_le_bytes(tc_ind.payload[2..10].try_into().unwrap()),
        dev_ieee
    );
}
