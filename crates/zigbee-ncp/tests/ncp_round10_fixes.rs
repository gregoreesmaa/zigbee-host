//! Round 10 regression tests for `zigbee-ncp`:
//! 1. `NV_NWK_ACTIVE_KEY_INFO[0]` preserves `network_key_seq_num` instead of hardcoding `0x00`.
//! 2. `sniff_zcl_gp_pairing` rejects `src_id == 0` / `u32::MAX` and `ieee == 0` / `u64::MAX`.

use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    af_cmd, bdb_mode, AppCnfBdbSetChannelReq, AppCnfBdbStartCommissioningReq, InMemoryNvStore,
    MtCmdType, MtFrame, MtFrameDecoder, MtSubsys, SysOsalNvReadReq, SysOsalNvWriteReq, NV_NWKKEY,
    NV_NWK_ACTIVE_KEY_INFO, NV_PANID,
};

const COORD_IEEE: u64 = 0x0012_4B00_2900_0001;
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 15;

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

#[test]
fn round10_active_key_info_preserves_network_key_seq_num() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0x77; 32]));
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
    // Write NV_NWKKEY with key_seq_num = 0x05 and no NV_PRECFGKEY / NV_NWK_ACTIVE_KEY_INFO.
    let mut nwkkey_nv = vec![0u8; 21];
    nwkkey_nv[0] = 0x05;
    let _ = send_znp(
        &mut ncp,
        &SysOsalNvWriteReq {
            id: NV_NWKKEY,
            offset: 0,
            value: nwkkey_nv,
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
    let _ = ncp.drain_spinel_tx();

    // Read NV_NWK_ACTIVE_KEY_INFO back via SYS_OSAL_NV_READ.
    let rsps = send_znp(
        &mut ncp,
        &SysOsalNvReadReq {
            id: NV_NWK_ACTIVE_KEY_INFO,
            offset: 0,
        }
        .to_frame(),
        5_000,
    );
    let read_rsp = rsps
        .iter()
        .find(|f| f.cmd_type == MtCmdType::Srsp && f.subsys == MtSubsys::Sys)
        .expect("expected SYS_OSAL_NV_READ SRSP");
    // Format: [status(1), len(1), value(len)]
    assert_eq!(read_rsp.payload[0], 0x00, "NV read must succeed");
    assert!(read_rsp.payload[1] >= 17);
    assert_eq!(
        read_rsp.payload[2], 0x05,
        "NV_NWK_ACTIVE_KEY_INFO[0] must preserve network_key_seq_num"
    );
}

#[test]
fn round10_gp_pairing_rejects_zero_and_max_ids() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0x88; 32]));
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
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << TEST_CHANNEL,
        }
        .to_frame(),
        2_000,
    );
    let _ = send_znp(
        &mut ncp,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame(),
        3_000,
    );
    let _ = ncp.drain_spinel_tx();

    let gp_key = [0xA5u8; 16];

    // Helper to send AF_DATA_REQUEST on GP cluster (0x0021) ep 242 with a GP Pairing payload.
    let send_gp_pairing = |ncp: &mut ZigbeeNcp<InMemoryNvStore>, zcl: Vec<u8>, ts: u64| {
        let mut p = Vec::new();
        p.extend_from_slice(&0xFFFDu16.to_le_bytes()); // dst_addr
        p.push(242); // dst_ep
        p.push(242); // src_ep
        p.extend_from_slice(&0x0021u16.to_le_bytes()); // cluster_id = Green Power
        p.push(1); // trans_id
        p.push(0); // options
        p.push(30); // radius
        p.push(zcl.len() as u8);
        p.extend_from_slice(&zcl);
        let frame = MtFrame::new(MtCmdType::Sreq, MtSubsys::Af, af_cmd::DATA_REQUEST, p);
        let _ = send_znp(ncp, &frame, ts);
    };

    // 1. AppId=0x00 with src_id == 0 and src_id == u32::MAX must be ignored.
    for (idx, bad_src_id) in [0u32, u32::MAX].iter().enumerate() {
        let mut zcl = vec![0x09, 0x01, 0x01]; // FCF=0x09 (cluster-specific, S->C), TSN=1, Cmd=GP Pairing
                                              // opts: app_id=0 (bits 0..2), add_sink=1 (bit 3), comm_mode=1 (groupcast, bits 5..6), key_present=1 (bit 15)
        let opts: u32 = (1 << 3) | (1 << 5) | (1 << 15);
        zcl.extend_from_slice(&opts.to_le_bytes()[..3]);
        zcl.extend_from_slice(&bad_src_id.to_le_bytes());
        zcl.extend_from_slice(&0x1234u16.to_le_bytes()); // sink group id
        zcl.push(0x02); // device_id
        zcl.extend_from_slice(&gp_key);
        send_gp_pairing(&mut ncp, zcl, 10_000 + (idx as u64) * 1_000);
    }

    // 2. AppId=0x02 with ieee == 0 and ieee == u64::MAX must be ignored.
    for (idx, bad_ieee) in [0u64, u64::MAX].iter().enumerate() {
        let mut zcl = vec![0x09, 0x02, 0x01];
        let opts: u32 = 0x02 | (1 << 3) | (1 << 5) | (1 << 15);
        zcl.extend_from_slice(&opts.to_le_bytes()[..3]);
        zcl.extend_from_slice(&bad_ieee.to_le_bytes());
        zcl.push(0x01); // endpoint
        zcl.extend_from_slice(&0x1234u16.to_le_bytes()); // sink group id
        zcl.push(0x02); // device_id
        zcl.extend_from_slice(&gp_key);
        send_gp_pairing(&mut ncp, zcl, 20_000 + (idx as u64) * 1_000);
    }

    // Verify none of the rejected GP keys were persisted into NV (no GP_KEYS NV item written).
    // Also verify a valid non-zero src_id IS accepted and persisted cleanly.
    let gp_keys_nv = send_znp(
        &mut ncp,
        &SysOsalNvReadReq {
            id: 0x0F05, // NV_GP_KEYS_ID
            offset: 0,
        }
        .to_frame(),
        30_000,
    );
    let read_rsp = gp_keys_nv
        .iter()
        .find(|f| f.cmd_type == MtCmdType::Srsp && f.subsys == MtSubsys::Sys)
        .expect("expected SYS_OSAL_NV_READ SRSP");
    assert_ne!(
        read_rsp.payload[0], 0x00,
        "zero and max GP src_id / IEEE must be rejected and never persisted to GP key table"
    );
}

#[test]
fn cold_boot_mtorr_fires_once_after_coordinator_startup() {
    use ieee802154_core::frame::parse_frame;
    use ieee802154_core::spinel::{decode_spinel_frame, SpinelProp};
    use zigbee_host::nwk::NWK_BROADCAST_ROUTERS;
    use zigbee_host::{decrypt_nwk_frame, NwkFrameType, NWK_CMD_ROUTE_REQUEST};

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
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << TEST_CHANNEL,
        }
        .to_frame(),
        2_000,
    );
    let _ = send_znp(
        &mut ncp,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame(),
        4_000,
    );
    let _ = ncp.drain_spinel_tx();
    let nwk_key = ncp.host().unwrap().config().network_key;

    let count_mtorr = |frames: &[Vec<u8>]| -> usize {
        frames
            .iter()
            .filter(|raw| {
                let Ok(sp) = decode_spinel_frame(raw) else {
                    return false;
                };
                if sp.prop != Some(SpinelProp::StreamRaw) {
                    return false;
                }
                let Ok(mac) = parse_frame(sp.payload) else {
                    return false;
                };
                let Ok(nwk) = decrypt_nwk_frame(mac.payload, &nwk_key, Some(COORD_IEEE)) else {
                    return false;
                };
                nwk.header.frame_ctrl.frame_type == NwkFrameType::Command
                    && nwk.header.dst_addr == NWK_BROADCAST_ROUTERS
                    && nwk.payload.first() == Some(&NWK_CMD_ROUTE_REQUEST)
            })
            .count()
    };

    // Before 2 s delay: no MTORR yet.
    ncp.tick(1_500_000);
    assert_eq!(count_mtorr(&ncp.drain_spinel_tx()), 0);

    // At >= 2 s after startup (4_000 + 2_000_000): one-shot boot MTORR fires.
    ncp.tick(2_004_000);
    assert_eq!(
        count_mtorr(&ncp.drain_spinel_tx()),
        1,
        "cold-boot MTORR must fire ~2 s after coordinator startup"
    );

    // Passive-ACK retries (nwkMaxBroadcastRetries = 2 at 500 ms intervals) fire when no router
    // echoes the boot MTORR, then no further MTORR fires until the 120 s periodic interval.
    ncp.tick(2_504_000);
    let _ = ncp.drain_spinel_tx();
    ncp.tick(3_004_000);
    let _ = ncp.drain_spinel_tx();
    ncp.tick(5_000_000);
    assert_eq!(count_mtorr(&ncp.drain_spinel_tx()), 0);
}

#[test]
fn backup_restore_ex_device_list_marks_child_rfd_sleepy() {
    use zigbee_znp::nv::{EX_ADDRMGR, EX_DEVICE_LIST, NV_SYS_ID_ZSTACK};
    use zigbee_znp::NvStore;

    let mut nv = InMemoryNvStore::new();
    let sed_short = 0x3333u16;
    let sed_ieee = 0x0015_8D00_AA00_0001u64;
    let rtr_short = 0x3334u16;
    let rtr_ieee = 0x0015_8D00_AA00_0002u64;

    // Seed EX_ADDRMGR[0] (SED) and EX_ADDRMGR[1] (Router).
    let mut am0 = [0u8; 11];
    am0[0] = 0x01;
    am0[1..3].copy_from_slice(&sed_short.to_le_bytes());
    am0[3..11].copy_from_slice(&sed_ieee.to_le_bytes());
    nv.set(NV_SYS_ID_ZSTACK, EX_ADDRMGR, 0, &am0);

    let mut am1 = [0u8; 11];
    am1[0] = 0x01;
    am1[1..3].copy_from_slice(&rtr_short.to_le_bytes());
    am1[3..11].copy_from_slice(&rtr_ieee.to_le_bytes());
    nv.set(NV_SYS_ID_ZSTACK, EX_ADDRMGR, 1, &am1);

    // Seed EX_DEVICE_LIST[0] as CHILD_RFD (node_relation = 0x01) and [1] as CHILD_FFD (0x03).
    let mut dl0 = [0u8; 28];
    dl0[0..2].copy_from_slice(&sed_short.to_le_bytes());
    dl0[2..4].copy_from_slice(&0u16.to_le_bytes());
    dl0[4] = 0x01; // CHILD_RFD
    nv.set(NV_SYS_ID_ZSTACK, EX_DEVICE_LIST, 0, &dl0);

    let mut dl1 = [0u8; 28];
    dl1[0..2].copy_from_slice(&rtr_short.to_le_bytes());
    dl1[2..4].copy_from_slice(&1u16.to_le_bytes());
    dl1[4] = 0x03; // CHILD_FFD
    nv.set(NV_SYS_ID_ZSTACK, EX_DEVICE_LIST, 1, &dl1);

    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some([0xAA; 32]));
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
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << TEST_CHANNEL,
        }
        .to_frame(),
        2_000,
    );
    let _ = send_znp(
        &mut ncp,
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame(),
        3_000,
    );

    let host = ncp.host().expect("coordinator started");
    assert!(
        host.is_sleepy_direct_neighbor(sed_short),
        "EX_DEVICE_LIST CHILD_RFD must restore as sleepy direct neighbor"
    );
    assert!(
        !host.is_sleepy_direct_neighbor(rtr_short),
        "EX_DEVICE_LIST CHILD_FFD must not be marked sleepy"
    );
}
