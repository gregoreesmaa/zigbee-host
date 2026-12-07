//! Clean-room specification compliance tests for Zigbee Green Power Basic
//! Specification (`14-0563-19` v1.1.2, `specs/14-0563-19_Green-Power-Basic_specification_v1.1.2.pdf`):
//!
//! 1. **§A.1.5.1.1 (p. 44), §A.3.6.1.2 (p. 182–183), §A.3.6.1.2.1 `gpDuplicateTimeout` (p. 184):**
//!    Unsecured Green Power (`SecurityLevel = 0b00`) 2 s duplicate filtering keyed by
//!    `(AppID, GPD_ID[, Endpoint], MAC sequence number)`.
//! 2. **§A.3.6.1.2 (p. 182), §A.3.6.1.3 (p. 184), §A.3.6.3.3 (p. 197):**
//!    `ApplicationID = 0b010` (`GpAppId::Ieee`) per-`(src_ieee, endpoint)` keying for both
//!    GP key lookup and replay protection (including persistence across reboot).
//! 3. **§A.3.3.5.3 (p. 136–137), §A.3.6.3.2 `gppCommissioningWindow` (p. 197),
//!    §A.3.8.1 Figures 98–99 (p. 214–215), §A.3.8.2 (p. 216):**
//!    `GP_COMMISSIONING_NOTIFICATION` (`0x04`) forwarding gated on active GP Proxy
//!    Commissioning Mode (command `0x02` enter/exit + default 180 s / explicit window timeout).

use ieee802154_core::frame::{
    build_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion, MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::{
    encode_gp_frame_into, encrypt_gp_frame_into, GpAppId, GpDirection, GpFrame, GpFrameType,
    GpSecurityLevel, CLUSTER_GREEN_POWER, ENDPOINT_GREEN_POWER,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::{
    af_cmd, bdb_mode, gp_cmd, AfDataRequest, AfIncomingMsg, AppCnfBdbSetChannelReq,
    AppCnfBdbStartCommissioningReq, InMemoryNvStore, MtCmdType, MtFrame, MtFrameDecoder, MtSubsys,
    NvStore, SysOsalNvWriteReq, NV_PANID, NV_PRECFGKEY,
};

const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 15;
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

fn wrap_gp_mac_spinel(gp_nwk: &[u8], mac_seq: u8, src_ieee: Option<u64>) -> Vec<u8> {
    let (src_addr_mode, src_addr) = match src_ieee {
        Some(ieee) => (AddrMode::Extended, Addr::Extended(ieee)),
        None => (AddrMode::None, Addr::None),
    };
    let builder = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::Data,
            security_enabled: false,
            frame_pending: false,
            ack_request: false,
            pan_id_compression: src_ieee.is_some(),
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2003,
            src_addr_mode,
        },
        seq_num: Some(mac_seq),
        dst_pan_id: Some(0xFFFF),
        dst_addr: Addr::Short(0xFFFF),
        src_pan_id: None,
        src_addr,
        aux_security: None,
        header_ies: &[],
        payload: gp_nwk,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(&builder, &mut psdu).unwrap();
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: &psdu[..psdu_len],
    };
    let mut out = vec![0u8; psdu_len + 16];
    let len = encode_spinel_frame(&sp, &mut out).unwrap();
    out.truncate(len);
    out
}

fn drain_gp_af_incoming(ncp: &mut ZigbeeNcp<InMemoryNvStore>) -> Vec<AfIncomingMsg> {
    decode_znp(&ncp.drain_znp_tx())
        .into_iter()
        .filter(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Af
                && f.cmd1 == af_cmd::INCOMING_MSG
        })
        .map(|f| AfIncomingMsg::decode(&f.payload).unwrap())
        .filter(|m| m.dst_endpoint == ENDPOINT_GREEN_POWER && m.cluster_id == CLUSTER_GREEN_POWER)
        .collect()
}

fn send_gp_proxy_commissioning_mode(
    ncp: &mut ZigbeeNcp<InMemoryNvStore>,
    enter: bool,
    window_secs: Option<u16>,
    now_us: u64,
) {
    let mut zcl = Vec::new();
    // Cluster-specific (0x01) | Server-to-Client (0x08) | DisableDefaultResponse (0x10) = 0x19.
    zcl.push(0x19);
    zcl.push(0x01); // TSN
    zcl.push(0x02); // GP Proxy Commissioning Mode (14-0563-19 §A.3.3.5.3 p. 136)
    let mut options = u8::from(enter);
    if window_secs.is_some() {
        options |= 0x02; // CommissioningWindow present (bit 1)
    }
    zcl.push(options);
    if let Some(w) = window_secs {
        zcl.extend_from_slice(&w.to_le_bytes());
    }
    let _ = send_znp(
        ncp,
        &AfDataRequest {
            dst_addr: 0xFFFD,
            dst_endpoint: ENDPOINT_GREEN_POWER,
            src_endpoint: ENDPOINT_GREEN_POWER,
            cluster_id: CLUSTER_GREEN_POWER,
            trans_id: 0x01,
            options: 0x00,
            radius: 30,
            data: zcl,
        }
        .to_frame(),
        now_us,
    );
    let _ = ncp.drain_spinel_tx();
}

/// `14-0563-19` §A.1.5.1.1 (p. 44), §A.3.6.1.2 (p. 182–183), §A.3.6.1.2.1 `gpDuplicateTimeout` (p. 184):
/// Three identical unsecured (`SecLevel = 0b00`) GPDFs with the same `(AppID, GPD_ID, mac_seq)`
/// within 2 s MUST produce only 1 `GP_NOTIFICATION` (not 3), and after 2 s expire so the next
/// press with the same `mac_seq` succeeds. Also verifies `AppId::Ieee` unsecured dedup isolates
/// endpoints on the same IEEE address.
#[test]
fn zgp_unsecured_dedup_within_2s_and_expiry_after_2s() {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some([0x5A; 32]));
    form_network(&mut ncp, 10_000);

    // 1. AppId::SrcId unsecured Toggle (0x22) burst: 3 identical copies within 30 ms.
    let gp_src = GpFrame {
        nwk_fcf: 0x0C,
        frame_type: GpFrameType::Data,
        auto_commissioning: false,
        ext_nwk_fcf_present: false,
        app_id: GpAppId::SrcId,
        security_level: GpSecurityLevel::NoSecurity,
        security_key: false,
        rx_after_tx: false,
        direction: GpDirection::FromZgpd,
        src_id: Some(0x0102_0304),
        src_ieee: None,
        endpoint: None,
        sec_frame_counter: None,
        command_id: 0x22, // Toggle
        command_payload: &[],
        mic: None,
        payload_offset: 0,
    };
    let mut gpdf = [0u8; 32];
    let gpdf_len = encode_gp_frame_into(&gp_src, &mut gpdf).unwrap();
    let sp_seq42 = wrap_gp_mac_spinel(&gpdf[..gpdf_len], 0x42, None);

    let t0 = 1_000_000u64;
    ncp.feed_spinel_frame(&sp_seq42, t0).unwrap();
    ncp.feed_spinel_frame(&sp_seq42, t0 + 10_000).unwrap();
    ncp.feed_spinel_frame(&sp_seq42, t0 + 20_000).unwrap();

    let notifs = drain_gp_af_incoming(&mut ncp);
    assert_eq!(
        notifs.len(),
        1,
        "3 identical unsecured GPDFs within 2 s must produce exactly 1 GP Notification"
    );
    assert_eq!(notifs[0].data[2], 0x00);

    // Still duplicate at t0 + 1_999_999 us (< 2 s).
    ncp.feed_spinel_frame(&sp_seq42, t0 + 1_999_999).unwrap();
    assert!(
        drain_gp_af_incoming(&mut ncp).is_empty(),
        "identical unsecured GPDF before 2 s gpDuplicateTimeout must be dropped"
    );

    // Expired at t0 + 2_000_000 us (== 2 s): next press with same mac_seq succeeds.
    ncp.feed_spinel_frame(&sp_seq42, t0 + 2_000_000).unwrap();
    let after_expiry = drain_gp_af_incoming(&mut ncp);
    assert_eq!(
        after_expiry.len(),
        1,
        "unsecured GPDF after 2 s gpDuplicateTimeout expiry must succeed"
    );
    assert_eq!(after_expiry[0].data[2], 0x00);

    // Different mac_seq within 2 s from the same SrcId is NOT a duplicate.
    let sp_seq43 = wrap_gp_mac_spinel(&gpdf[..gpdf_len], 0x43, None);
    ncp.feed_spinel_frame(&sp_seq43, t0 + 2_050_000).unwrap();
    assert_eq!(
        drain_gp_af_incoming(&mut ncp).len(),
        1,
        "distinct mac_seq from same GPD must not be dropped"
    );

    // 2. AppId::Ieee unsecured dedup isolates (src_ieee, endpoint):
    // same IEEE + same mac_seq on ep=1 and ep=2 within 2 s must both pass, while ep=1 repeat drops.
    let ieee = 0x0015_8D00_1122_3344u64;
    let make_ieee_gpdf = |ep: u8| {
        let f = GpFrame {
            nwk_fcf: 0x8C,
            frame_type: GpFrameType::Data,
            auto_commissioning: false,
            ext_nwk_fcf_present: true,
            app_id: GpAppId::Ieee,
            security_level: GpSecurityLevel::NoSecurity,
            security_key: false,
            rx_after_tx: false,
            direction: GpDirection::FromZgpd,
            src_id: None,
            src_ieee: Some(ieee),
            endpoint: Some(ep),
            sec_frame_counter: None,
            command_id: 0x22,
            command_payload: &[],
            mic: None,
            payload_offset: 0,
        };
        let mut buf = [0u8; 32];
        let len = encode_gp_frame_into(&f, &mut buf).unwrap();
        wrap_gp_mac_spinel(&buf[..len], 0x55, Some(ieee))
    };

    let t_ieee = 5_000_000u64;
    let sp_ep1 = make_ieee_gpdf(1);
    let sp_ep2 = make_ieee_gpdf(2);
    ncp.feed_spinel_frame(&sp_ep1, t_ieee).unwrap();
    ncp.feed_spinel_frame(&sp_ep1, t_ieee + 10_000).unwrap(); // dup on ep 1 -> drop
    ncp.feed_spinel_frame(&sp_ep2, t_ieee + 20_000).unwrap(); // distinct ep 2 -> accept
    let ieee_notifs = drain_gp_af_incoming(&mut ncp);
    assert_eq!(
        ieee_notifs.len(),
        2,
        "AppId::Ieee unsecured dedup must isolate (src_ieee, endpoint)"
    );
    assert_eq!(ieee_notifs[0].data[13], 1);
    assert_eq!(ieee_notifs[1].data[13], 2);
}

/// `14-0563-19` §A.3.6.1.2 (p. 182), §A.3.6.1.3 (p. 184), §A.3.6.3.3 (p. 197):
/// For `ApplicationID = 0b010` (`GpAppId::Ieee`), both the GP key table and replay protection
/// table MUST key by `(src_ieee, endpoint)` so two endpoints on the same IEEE address do not
/// overwrite each other's keys or collide in replay frame counters (including across reboot).
#[test]
fn zgp_appid_ieee_keys_and_replay_isolated_by_endpoint() {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some([0x5A; 32]));
    form_network(&mut ncp, 10_000);

    let gpd_ieee: u64 = 0x0015_8D00_DEAD_BEEF;
    let key_ep1: [u8; 16] = [0x11; 16];
    let key_ep2: [u8; 16] = [0x22; 16];

    // Provision distinct keys for (gpd_ieee, ep=1) and (gpd_ieee, ep=2) via GP_SEC_RSP.
    for (ep, key, ts) in [(1u8, key_ep1, 20_000u64), (2u8, key_ep2, 21_000u64)] {
        let mut sec_rsp = vec![0u8; 38];
        sec_rsp[0] = 0x00; // GP_SEC_RSP_MATCH
        sec_rsp[2] = 0x02; // AppId::Ieee
        sec_rsp[7..15].copy_from_slice(&gpd_ieee.to_le_bytes());
        sec_rsp[15] = ep;
        sec_rsp[18..34].copy_from_slice(&key);
        ncp.feed_znp_bytes(
            &MtFrame::sreq(MtSubsys::Gp, gp_cmd::SEC_RSP, sec_rsp).encode(),
            ts,
        );
        let _ = ncp.drain_znp_tx();
    }

    let make_sec_ieee = |ep: u8, fc: u32, key: &[u8; 16], mac_seq: u8| {
        let f = GpFrame {
            nwk_fcf: 0x8C,
            frame_type: GpFrameType::Data,
            auto_commissioning: false,
            ext_nwk_fcf_present: true,
            app_id: GpAppId::Ieee,
            security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
            security_key: true,
            rx_after_tx: false,
            direction: GpDirection::FromZgpd,
            src_id: None,
            src_ieee: Some(gpd_ieee),
            endpoint: Some(ep),
            sec_frame_counter: Some(fc),
            command_id: 0x22,
            command_payload: &[ep],
            mic: None,
            payload_offset: 0,
        };
        let mut buf = [0u8; 64];
        let len = encrypt_gp_frame_into(&f, key, &mut buf).unwrap();
        wrap_gp_mac_spinel(&buf[..len], mac_seq, Some(gpd_ieee))
    };

    // 1. Frame on ep=1 with FC=10 decrypts with key_ep1 -> GP Notification (0x00).
    ncp.feed_spinel_frame(&make_sec_ieee(1, 10, &key_ep1, 1), 30_000)
        .unwrap();
    let n1 = drain_gp_af_incoming(&mut ncp);
    assert_eq!(n1.len(), 1, "ep=1 FC=10 must decrypt with key_ep1");
    assert_eq!(n1[0].data[2], 0x00);
    assert_eq!(n1[0].data[13], 1);

    // 2. Frame on ep=2 with LOWER FC=5 decrypts with key_ep2 -> must NOT collide with ep=1 FC=10!
    ncp.feed_spinel_frame(&make_sec_ieee(2, 5, &key_ep2, 2), 31_000)
        .unwrap();
    let n2 = drain_gp_af_incoming(&mut ncp);
    assert_eq!(
        n2.len(),
        1,
        "ep=2 FC=5 must decrypt with key_ep2 and not collide with ep=1 replay counter"
    );
    assert_eq!(n2[0].data[2], 0x00);
    assert_eq!(n2[0].data[13], 2);

    // 3. Replaying ep=1 FC=10 or ep=2 FC=5 is dropped; advancing ep=2 to FC=6 succeeds.
    ncp.feed_spinel_frame(&make_sec_ieee(1, 10, &key_ep1, 3), 32_000)
        .unwrap();
    ncp.feed_spinel_frame(&make_sec_ieee(2, 5, &key_ep2, 4), 33_000)
        .unwrap();
    assert!(
        drain_gp_af_incoming(&mut ncp).is_empty(),
        "replayed FC on ep=1 and ep=2 must be dropped"
    );

    ncp.feed_spinel_frame(&make_sec_ieee(2, 6, &key_ep2, 5), 34_000)
        .unwrap();
    let n3 = drain_gp_af_incoming(&mut ncp);
    assert_eq!(n3.len(), 1, "ep=2 FC=6 must succeed");
    assert_eq!(n3[0].data[13], 2);

    // 4. Cold reboot preserves both (gpd_ieee, ep=1) and (gpd_ieee, ep=2) keys & replay counters.
    ncp.flush_persistence(10_000_000);
    let nv_after = ncp.server().nv().clone();
    let mut ncp2 = ZigbeeNcp::new(nv_after, COORD_IEEE, Some([0x5A; 32]));
    form_network(&mut ncp2, 20_000_000);

    // Replayed ep=1 FC=10 and ep=2 FC=6 are still rejected after reboot.
    ncp2.feed_spinel_frame(&make_sec_ieee(1, 10, &key_ep1, 6), 21_000_000)
        .unwrap();
    ncp2.feed_spinel_frame(&make_sec_ieee(2, 6, &key_ep2, 7), 21_001_000)
        .unwrap();
    assert!(
        drain_gp_af_incoming(&mut ncp2).is_empty(),
        "per-endpoint replay counters must survive reboot"
    );

    // Fresh ep=2 FC=7 (still < ep=1's FC=10!) and ep=1 FC=11 both succeed after reboot.
    ncp2.feed_spinel_frame(&make_sec_ieee(2, 7, &key_ep2, 8), 21_002_000)
        .unwrap();
    ncp2.feed_spinel_frame(&make_sec_ieee(1, 11, &key_ep1, 9), 21_003_000)
        .unwrap();
    let post_reboot = drain_gp_af_incoming(&mut ncp2);
    assert_eq!(
        post_reboot.len(),
        2,
        "both endpoints must remain independently decryptable after reboot"
    );
    assert_eq!(post_reboot[0].data[13], 2);
    assert_eq!(post_reboot[1].data[13], 1);
}

/// `14-0563-19` §A.3.3.5.3 (p. 136–137), §A.3.6.3.2 `gppCommissioningWindow` (p. 197),
/// §A.3.8.1 Figures 98–99 (p. 214–215), §A.3.8.2 (p. 216):
/// `GP_COMMISSIONING_NOTIFICATION` (`0x04`) MUST only be forwarded when GP Proxy Commissioning
/// Mode is active (command `0x02` enter/exit, with default 180 s timeout or explicit
/// `CommissioningWindow`), and random unpaired neighbor GPDFs MUST be dropped in operational mode.
#[test]
fn zgp_commissioning_notification_gated_by_proxy_commissioning_mode() {
    let mut nv = InMemoryNvStore::new();
    nv.set_osal(NV_PRECFGKEY, &TEST_NWK_KEY);
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some([0x5A; 32]));
    form_network(&mut ncp, 10_000);

    let make_comm_gpdf = |src_id: u32, mac_seq: u8| {
        let f = GpFrame {
            nwk_fcf: 0x8C,
            frame_type: GpFrameType::Data,
            auto_commissioning: false,
            ext_nwk_fcf_present: true,
            app_id: GpAppId::SrcId,
            security_level: GpSecurityLevel::NoSecurity,
            security_key: false,
            rx_after_tx: true,
            direction: GpDirection::FromZgpd,
            src_id: Some(src_id),
            src_ieee: None,
            endpoint: None,
            sec_frame_counter: None,
            command_id: 0xE0, // Commissioning
            command_payload: &[0x02, 0x11],
            mic: None,
            payload_offset: 0,
        };
        let mut buf = [0u8; 32];
        let len = encode_gp_frame_into(&f, &mut buf).unwrap();
        wrap_gp_mac_spinel(&buf[..len], mac_seq, None)
    };

    let make_unknown_key_gpdf = |src_id: u32, fc: u32, mac_seq: u8| {
        let f = GpFrame {
            nwk_fcf: 0x8C,
            frame_type: GpFrameType::Data,
            auto_commissioning: false,
            ext_nwk_fcf_present: true,
            app_id: GpAppId::SrcId,
            security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
            security_key: true,
            rx_after_tx: false,
            direction: GpDirection::FromZgpd,
            src_id: Some(src_id),
            src_ieee: None,
            endpoint: None,
            sec_frame_counter: Some(fc),
            command_id: 0x22,
            command_payload: &[],
            mic: None,
            payload_offset: 0,
        };
        let unknown_key = [0x99u8; 16];
        let mut buf = [0u8; 64];
        let len = encrypt_gp_frame_into(&f, &unknown_key, &mut buf).unwrap();
        wrap_gp_mac_spinel(&buf[..len], mac_seq, None)
    };

    // 1. Operational mode (commissioning mode NOT active):
    // Commissioning GPDF (0xE0) and unknown-key neighbor GPDF MUST be dropped!
    ncp.feed_spinel_frame(&make_comm_gpdf(0xAABB_0001, 1), 1_000_000)
        .unwrap();
    ncp.feed_spinel_frame(&make_unknown_key_gpdf(0xAABB_0002, 1, 2), 1_010_000)
        .unwrap();
    assert!(
        drain_gp_af_incoming(&mut ncp).is_empty(),
        "unpaired / commissioning GPDFs must NOT emit GP Commissioning Notification (0x04) in operational mode"
    );

    // 2. Enter GP Proxy Commissioning Mode with default timeout (180 s per §A.3.6.3.2 p. 197).
    let t_enter = 2_000_000u64;
    send_gp_proxy_commissioning_mode(&mut ncp, true, None, t_enter);

    // Commissioning GPDF at t_enter + 10 s -> forwarded as 0x04!
    ncp.feed_spinel_frame(&make_comm_gpdf(0xAABB_0001, 3), t_enter + 10_000_000)
        .unwrap();
    let c1 = drain_gp_af_incoming(&mut ncp);
    assert_eq!(c1.len(), 1);
    assert_eq!(c1[0].data[2], 0x04);

    // Unknown-key GPDF at t_enter + 179 s -> still active, forwarded as 0x04 with SecurityProcessingFailed=1!
    ncp.feed_spinel_frame(
        &make_unknown_key_gpdf(0xAABB_0002, 2, 4),
        t_enter + 179_000_000,
    )
    .unwrap();
    let c2 = drain_gp_af_incoming(&mut ncp);
    assert_eq!(c2.len(), 1);
    assert_eq!(c2[0].data[2], 0x04);
    let opts = u16::from_le_bytes([c2[0].data[3], c2[0].data[4]]);
    assert_ne!(opts & (1 << 9), 0);

    // At t_enter + 180 s -> default commissioning window expired, dropped!
    ncp.feed_spinel_frame(&make_comm_gpdf(0xAABB_0001, 5), t_enter + 180_000_000)
        .unwrap();
    assert!(
        drain_gp_af_incoming(&mut ncp).is_empty(),
        "commissioning mode must expire after default 180 s window"
    );

    // 3. Enter with explicit CommissioningWindow = 30 s, then exit early via Action = 0.
    let t_enter2 = t_enter + 200_000_000;
    send_gp_proxy_commissioning_mode(&mut ncp, true, Some(30), t_enter2);
    ncp.feed_spinel_frame(&make_comm_gpdf(0xAABB_0003, 6), t_enter2 + 5_000_000)
        .unwrap();
    assert_eq!(drain_gp_af_incoming(&mut ncp).len(), 1);

    send_gp_proxy_commissioning_mode(&mut ncp, false, None, t_enter2 + 6_000_000);
    ncp.feed_spinel_frame(&make_comm_gpdf(0xAABB_0003, 7), t_enter2 + 7_000_000)
        .unwrap();
    assert!(
        drain_gp_af_incoming(&mut ncp).is_empty(),
        "GP Proxy Commissioning Mode (Action=0) must immediately stop forwarding 0x04"
    );
}
