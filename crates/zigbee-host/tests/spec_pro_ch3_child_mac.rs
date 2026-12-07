//! Zigbee PRO `05-3474-23` (R23.1) Chapter 3 End Device Child Aging / Rejoin & Annex D MAC
//! Specification Compliance Suite.
//!
//! Covers:
//! 1. `05-3474-23` R23.1 §3.6.10.4 & §3.6.10.4.1 (pp. 402, 405–407; R21/R22 §3.6.11.2):
//!    Aged-out direct SED polling via MAC `Data Request` (`0x04`) enqueues an NWK
//!    `Leave (request=1, rejoin=1, remove_children=0, dst_ieee=None)` in `indirect_tx_queue`.
//! 2. `05-3474-23` R23.1 §3.6.1.6.1.2 (p. 347) & §3.6.1.6.1.3 (pp. 349–350; R21/R22 §3.6.1.4.2):
//!    Denied secured or unsecured `Rejoin Response` (`PAN_AT_CAPACITY` / `PAN_ACCESS_DENIED`) to a
//!    sleepy end device (`(capability & (1 << 3)) == 0`) MUST be queued in `indirect_tx_queue`.
//! 3. Unsecured TC Rejoin SED child-state restore on direct-hop NWK-secured `Device_annce`
//!    (`0x0013`) for ZHA 1.2 SEDs that do not send `End_Device_Timeout_Req` (`0x0B`).
//! 4. `05-3474-23` R23.1 §3.4.11–§3.4.12 & Table 3-61 (pp. 313–316) & §3.6.10.2 (pp. 400–401;
//!    R21/R22 §3.6.11 / Table 3-57): Re-admitting an untracked direct SED on `0x0B` inserts it
//!    into `sleepy_neighbors` so `End_Device_Timeout_Rsp` and future downlinks go via
//!    `indirect_tx_queue`; rejecting `0x0B` for non-children / capacity-full / unsupported config
//!    returns `0x02` (`UNSUPPORTED_FEATURE`) instead of `0x01` (`INCORRECT_VALUE`).
//! 5. `05-3474-23` R23.1 Annex D.6 (p. 562) & §3.2.2.13 (pp. 257–258) / IEEE 802.15.4:
//!    `Orphan Notification` (`0x06`) from a known direct child emits `Coordinator Realignment`
//!    (`0x08`, Frame Version 0) with PAN ID, coordinator short `0x0000`, channel, and child short
//!    address; `Disassociation Notification` (`0x03`) removes the direct child.

#![forbid(unsafe_code)]

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::ZDO_DEVICE_ANNCE;
use zigbee_host::{
    build_end_device_timeout_req_cmd, build_link_status_cmd, build_rejoin_request_cmd,
    decrypt_nwk_frame, encrypt_nwk_frame, parse_end_device_timeout_rsp_cmd, parse_leave_cmd,
    parse_rejoin_response_cmd, ApsDeliveryMode, ApsHeader, DeviceAnnce, EndDeviceTimeoutReqCmd,
    HostEvent, NwkAuxSecHeader, NwkDiscoverRoute, NwkFrameControl, NwkFrameType, NwkHeader,
    RejoinRequestCmd, ZigbeeHost, ZigbeeHostConfig, ED_TIMEOUT_STATUS_INCORRECT_VALUE,
    ED_TIMEOUT_STATUS_SUCCESS, ED_TIMEOUT_STATUS_UNSUPPORTED_FEATURE, LINK_STATUS_PERIOD_US,
    MAC_ASSOC_STATUS_PAN_ACCESS_DENIED, MAC_ASSOC_STATUS_PAN_AT_CAPACITY, MAC_ASSOC_STATUS_SUCCESS,
    MAC_CMD_ASSOCIATION_REQUEST, MAC_CMD_COORDINATOR_REALIGNMENT, MAC_CMD_DATA_REQUEST,
    MAC_CMD_DISASSOCIATION_NOTIFICATION, MAC_CMD_ORPHAN_NOTIFICATION,
};

const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 15;
const COORD_SHORT: u16 = 0x0000;
const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const TEST_NWK_KEY: [u8; 16] = [
    0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C, 0x0D,
];
const TEST_CUSTOM_TCLK: [u8; 16] = [
    0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x00, 0xEE, 0xFF,
];

fn new_host(max_ed_children: u8) -> ZigbeeHost {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.max_end_device_children = max_ed_children;
    ZigbeeHost::new(cfg)
}

fn encode_stream_raw_rx(psdu: &[u8]) -> Vec<u8> {
    let mut sp_buf = [0u8; MAX_PSDU_LEN + 32];
    let sp_len = encode_spinel_frame(
        &SpinelFrame {
            header: SpinelHeader::new(Iid::Zigbee, 0),
            cmd: SpinelCmd::PropValueIs,
            prop: Some(SpinelProp::StreamRaw),
            payload: psdu,
        },
        &mut sp_buf,
    )
    .expect("Spinel frame encodes");
    sp_buf[..sp_len].to_vec()
}

fn build_mac_cmd_rx(
    dst_pan_id: u16,
    dst_addr: Addr,
    src_pan_id: Option<u16>,
    src_addr: Addr,
    pan_id_compression: bool,
    seq: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(
        &FrameBuilder {
            fcf: FrameControl {
                frame_type: FrameType::MacCommand,
                security_enabled: false,
                frame_pending: false,
                ack_request: dst_addr != Addr::Short(0xFFFF),
                pan_id_compression,
                seq_num_suppression: false,
                ie_present: false,
                dst_addr_mode: match dst_addr {
                    Addr::None => AddrMode::None,
                    Addr::Short(_) => AddrMode::Short,
                    Addr::Extended(_) => AddrMode::Extended,
                },
                frame_version: FrameVersion::Ieee2003,
                src_addr_mode: match src_addr {
                    Addr::None => AddrMode::None,
                    Addr::Short(_) => AddrMode::Short,
                    Addr::Extended(_) => AddrMode::Extended,
                },
            },
            seq_num: Some(seq),
            dst_pan_id: Some(dst_pan_id),
            dst_addr,
            src_pan_id,
            src_addr,
            aux_security: None,
            header_ies: &[],
            payload,
        },
        &mut psdu,
    )
    .expect("MAC command encodes");
    encode_stream_raw_rx(&psdu[..psdu_len])
}

fn build_data_req_short(short_addr: u16, seq: u8) -> Vec<u8> {
    build_mac_cmd_rx(
        TEST_PAN_ID,
        Addr::Short(COORD_SHORT),
        None,
        Addr::Short(short_addr),
        true,
        seq,
        &[MAC_CMD_DATA_REQUEST],
    )
}

fn build_data_req_ext(ext_addr: u64, seq: u8) -> Vec<u8> {
    build_mac_cmd_rx(
        TEST_PAN_ID,
        Addr::Short(COORD_SHORT),
        None,
        Addr::Extended(ext_addr),
        true,
        seq,
        &[MAC_CMD_DATA_REQUEST],
    )
}

fn build_assoc_req(ext_addr: u64, capability: u8, seq: u8) -> Vec<u8> {
    build_mac_cmd_rx(
        TEST_PAN_ID,
        Addr::Short(COORD_SHORT),
        Some(0xFFFF),
        Addr::Extended(ext_addr),
        false,
        seq,
        &[MAC_CMD_ASSOCIATION_REQUEST, capability],
    )
}

fn build_secured_nwk_rx(
    mac_src: u16,
    nwk_src: u16,
    nwk_dst: u16,
    aux_ieee: u64,
    nwk_src_ieee: Option<u64>,
    frame_type: NwkFrameType,
    frame_counter: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut fcf = match frame_type {
        NwkFrameType::Data => NwkFrameControl::data_secured(),
        NwkFrameType::Command => NwkFrameControl::command_secured(),
    };
    fcf.src_ieee = nwk_src_ieee.is_some();
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: nwk_dst,
        src_addr: nwk_src,
        radius: 1,
        seq_num: (frame_counter & 0xFF) as u8,
        dst_ieee: None,
        src_ieee: nwk_src_ieee,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(frame_counter, aux_ieee, 0);
    let nwk_bytes =
        encrypt_nwk_frame(&hdr, &aux, payload, &TEST_NWK_KEY).expect("NWK frame encrypts");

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
            seq_num: Some((frame_counter & 0xFF) as u8),
            dst_pan_id: Some(TEST_PAN_ID),
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr: Addr::Short(mac_src),
            aux_security: None,
            header_ies: &[],
            payload: &nwk_bytes,
        },
        &mut psdu,
    )
    .expect("MAC data encodes");
    encode_stream_raw_rx(&psdu[..psdu_len])
}

fn build_unsecured_rejoin_rx(
    mac_src: u16,
    nwk_src: u16,
    src_ieee: u64,
    capability: u8,
    seq: u8,
) -> Vec<u8> {
    let mut fcf = NwkFrameControl::command_secured();
    fcf.security = false;
    fcf.discover_route = NwkDiscoverRoute::Suppress;
    fcf.src_ieee = true;
    let hdr = NwkHeader {
        frame_ctrl: fcf,
        dst_addr: COORD_SHORT,
        src_addr: nwk_src,
        radius: 1,
        seq_num: seq,
        dst_ieee: None,
        src_ieee: Some(src_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let mut nwk_bytes = vec![0u8; hdr.encoded_len() + 2];
    let hlen = hdr.encoded_len();
    hdr.try_encode_into(&mut nwk_bytes[..hlen]).unwrap();
    let cmd = build_rejoin_request_cmd(&RejoinRequestCmd { capability });
    nwk_bytes[hlen..].copy_from_slice(&cmd);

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
            dst_addr: Addr::Short(COORD_SHORT),
            src_pan_id: None,
            src_addr: Addr::Short(mac_src),
            aux_security: None,
            header_ies: &[],
            payload: &nwk_bytes,
        },
        &mut psdu,
    )
    .expect("MAC data encodes");
    encode_stream_raw_rx(&psdu[..psdu_len])
}

fn extract_stream_raw_payloads(frames: &[Vec<u8>]) -> Vec<Vec<u8>> {
    frames
        .iter()
        .filter_map(|f| {
            let dec = decode_spinel_frame(f).ok()?;
            (dec.prop == Some(SpinelProp::StreamRaw)).then(|| dec.payload.to_vec())
        })
        .collect()
}

fn join_direct_sed(host: &mut ZigbeeHost, sed_ieee: u64, now_us: u64) -> u16 {
    host.permit_join(60, now_us);
    // RFD (bit 1 = 0), rx_on_when_idle = false (bit 3 = 0), allocate_addr = 1 (bit 7 = 1).
    let assoc_rx = build_assoc_req(sed_ieee, 0b1000_0000, 1);
    let assigned_short = match host.handle_spinel_rx(&assoc_rx, now_us).unwrap() {
        HostEvent::AssociationResponded {
            device_ieee,
            assigned_short,
            status,
        } => {
            assert_eq!(device_ieee, sed_ieee);
            assert_eq!(status, MAC_ASSOC_STATUS_SUCCESS);
            assigned_short
        }
        other => panic!("expected AssociationResponded, got {other:?}"),
    };
    let _ = host.tick(now_us);
    // Poll out Association Response.
    assert_eq!(
        host.handle_spinel_rx(&build_data_req_ext(sed_ieee, 2), now_us + 100_000)
            .unwrap(),
        HostEvent::IndirectPoll {
            device_ieee: sed_ieee,
            frame_sent: true,
        }
    );
    let _ = host.tick(now_us + 100_000);
    assigned_short
}

/// 1. `05-3474-23` R23.1 §3.6.10.4 & §3.6.10.4.1 (pp. 402, 405–407; R21/R22 §3.6.11.2):
/// When an aged-out direct SED (removed on timeout) later polls via MAC `Data Request`,
/// coordinator enqueues an NWK `Leave (request=1, rejoin=1, remove_children=0, dst_ieee=None)`
/// in `indirect_tx_queue` so it triggers a fast rejoin instead of sitting in a downlink blackhole.
#[test]
fn aged_out_direct_sed_poll_enqueues_nwk_leave_rejoin() {
    let mut host = new_host(8);
    let sed_ieee = 0x0015_8D00_CC01_0001u64;
    let t0 = 1_000_000u64;
    let sed_short = join_direct_sed(&mut host, sed_ieee, t0);
    assert!(host.is_sleepy_direct_neighbor(sed_short));

    // Negotiate shortest End Device Timeout (index 0 = 10 s).
    let ed_req = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 0,
        end_device_config: 0,
    });
    let ed_rx = build_secured_nwk_rx(
        sed_short,
        sed_short,
        COORD_SHORT,
        sed_ieee,
        Some(sed_ieee),
        NwkFrameType::Command,
        1,
        &ed_req,
    );
    host.handle_spinel_rx(&ed_rx, t0 + 200_000).unwrap();
    let _ = host.tick(t0 + 200_000);
    // Poll out End_Device_Timeout_Rsp.
    assert_eq!(
        host.handle_spinel_rx(&build_data_req_short(sed_short, 3), t0 + 300_000)
            .unwrap(),
        HostEvent::IndirectPoll {
            device_ieee: sed_ieee,
            frame_sent: true,
        }
    );
    let _ = host.tick(t0 + 300_000);
    assert_eq!(host.indirect_tx_len(sed_ieee), 0);

    // Advance past 10 s timeout + Link Status period so child aging evicts the silent SED.
    let t_age = t0 + 300_000 + LINK_STATUS_PERIOD_US + 1_000_000;
    host.tick_link_status(t_age);
    let _ = host.tick(t_age);
    assert!(
        host.neighbors().get(sed_short).is_none(),
        "SED must be aged out from neighbor table after exceeding its 10 s timeout"
    );
    assert!(!host.is_sleepy_direct_neighbor(sed_short));

    // Aged-out SED wakes up and polls via MAC Data Request -> coordinator MUST enqueue
    // NWK Leave (request=1, rejoin=1, remove_children=0) in indirect_tx_queue.
    let t_poll1 = t_age + 500_000;
    let ev1 = host
        .handle_spinel_rx(&build_data_req_short(sed_short, 4), t_poll1)
        .unwrap();
    assert_eq!(
        ev1,
        HostEvent::IndirectPoll {
            device_ieee: sed_ieee,
            frame_sent: false,
        }
    );
    assert_eq!(
        host.indirect_tx_len(sed_ieee),
        1,
        "05-3474-23 §3.6.10.4 (p. 402): aged-out SED poll must enqueue NWK Leave in indirect_tx_queue"
    );
    let setup_tx = host.tick(t_poll1);
    assert!(
        extract_stream_raw_payloads(&setup_tx).is_empty(),
        "NWK Leave for aged-out SED must be queued indirectly (MacSrcMatch insert), not sent immediately"
    );

    // Next MAC Data Request poll retrieves the NWK Leave (request=1, rejoin=1, remove_children=0).
    let t_poll2 = t_poll1 + 200_000;
    let ev2 = host
        .handle_spinel_rx(&build_data_req_short(sed_short, 5), t_poll2)
        .unwrap();
    assert_eq!(
        ev2,
        HostEvent::IndirectPoll {
            device_ieee: sed_ieee,
            frame_sent: true,
        }
    );
    let tx2 = host.tick(t_poll2);
    let raw_frames = extract_stream_raw_payloads(&tx2);
    assert_eq!(raw_frames.len(), 1, "expected exactly 1 NWK Leave frame");
    let mac = parse_frame(&raw_frames[0]).unwrap();
    let dec = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).unwrap();
    assert_eq!(dec.header.dst_addr, sed_short);
    assert_eq!(
        dec.header.dst_ieee, None,
        "05-3474-23 §3.6.10.4.1 (p. 402): NWK Leave dst_ieee MUST be omitted"
    );
    let leave = parse_leave_cmd(&dec.payload).expect("valid NWK Leave command");
    assert!(leave.request, "Leave.request MUST be 1");
    assert!(leave.rejoin, "Leave.rejoin MUST be 1");
    assert!(!leave.remove_children, "Leave.remove_children MUST be 0");
}

/// 2. `05-3474-23` R23.1 §3.6.1.6.1.2 (p. 347) & §3.6.1.6.1.3 (pp. 349–350; R21/R22 §3.6.1.4.2):
/// When a sleepy end device (`(capability & (1 << 3)) == 0`) sends a secured or unsecured
/// `Rejoin Request` that is denied (`PAN_AT_CAPACITY` / `PAN_ACCESS_DENIED`), the
/// `Rejoin Response` MUST be queued in `indirect_tx_queue` (not pushed to `immediate_tx`).
#[test]
fn denied_rejoin_response_to_sed_queued_in_indirect_tx() {
    // Part A: Unsecured Rejoin Request from unknown SED with Permit-Join closed -> PAN_ACCESS_DENIED.
    let mut host = new_host(4);
    let unsec_sed_ieee = 0x0015_8D00_CC02_0001u64;
    let unsec_old_short = 0x3201u16;
    let unsec_rx = build_unsecured_rejoin_rx(
        unsec_old_short,
        unsec_old_short,
        unsec_sed_ieee,
        0b1000_0000,
        1,
    );
    assert_eq!(
        host.handle_spinel_rx(&unsec_rx, 10_000).unwrap(),
        HostEvent::RejoinResponded {
            device_ieee: unsec_sed_ieee,
            assigned_short: 0xFFFF,
            status: MAC_ASSOC_STATUS_PAN_ACCESS_DENIED,
        }
    );
    assert_eq!(
        host.indirect_tx_len(unsec_sed_ieee),
        1,
        "denied unsecured Rejoin Response for SED must be queued in indirect_tx_queue"
    );
    let tx_imm_a = host.tick(10_000);
    assert!(
        extract_stream_raw_payloads(&tx_imm_a).is_empty(),
        "denied unsecured Rejoin Response for SED must NOT be pushed to immediate_tx"
    );
    // Polling with old short address retrieves the denied unsecured Rejoin Response.
    assert_eq!(
        host.handle_spinel_rx(&build_data_req_short(unsec_old_short, 2), 20_000)
            .unwrap(),
        HostEvent::IndirectPoll {
            device_ieee: unsec_sed_ieee,
            frame_sent: true,
        }
    );
    let poll_tx_a = host.tick(20_000);
    let raw_a = extract_stream_raw_payloads(&poll_tx_a);
    assert_eq!(raw_a.len(), 1);
    let mac_a = parse_frame(&raw_a[0]).unwrap();
    let dec_a = decrypt_nwk_frame(mac_a.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).unwrap();
    let rsp_a = parse_rejoin_response_cmd(&dec_a.payload).unwrap();
    assert_eq!(rsp_a.status, MAC_ASSOC_STATUS_PAN_ACCESS_DENIED);
    assert_eq!(rsp_a.network_addr, 0xFFFF);

    // Part B: Secured Rejoin Request from SED when max_end_device_children == 0 -> PAN_AT_CAPACITY.
    let mut full_host = new_host(0);
    let sec_sed_ieee = 0x0015_8D00_CC02_0002u64;
    let sec_old_short = 0x3202u16;
    let rejoin_cmd = build_rejoin_request_cmd(&RejoinRequestCmd {
        capability: 0b1000_0000, // RFD, rx_on_when_idle = false
    });
    let sec_rx = build_secured_nwk_rx(
        sec_old_short,
        sec_old_short,
        COORD_SHORT,
        sec_sed_ieee,
        Some(sec_sed_ieee),
        NwkFrameType::Command,
        1,
        &rejoin_cmd,
    );
    assert_eq!(
        full_host.handle_spinel_rx(&sec_rx, 30_000).unwrap(),
        HostEvent::RejoinResponded {
            device_ieee: sec_sed_ieee,
            assigned_short: 0xFFFF,
            status: MAC_ASSOC_STATUS_PAN_AT_CAPACITY,
        }
    );
    assert_eq!(
        full_host.indirect_tx_len(sec_sed_ieee),
        1,
        "denied secured Rejoin Response for SED must be queued in indirect_tx_queue"
    );
    let tx_imm_b = full_host.tick(30_000);
    assert!(
        extract_stream_raw_payloads(&tx_imm_b).is_empty(),
        "denied secured Rejoin Response for SED must NOT be pushed to immediate_tx"
    );
    // Polling retrieves the denied secured Rejoin Response.
    assert_eq!(
        full_host
            .handle_spinel_rx(&build_data_req_short(sec_old_short, 3), 40_000)
            .unwrap(),
        HostEvent::IndirectPoll {
            device_ieee: sec_sed_ieee,
            frame_sent: true,
        }
    );
    let poll_tx_b = full_host.tick(40_000);
    let raw_b = extract_stream_raw_payloads(&poll_tx_b);
    assert_eq!(raw_b.len(), 1);
    let mac_b = parse_frame(&raw_b[0]).unwrap();
    let dec_b = decrypt_nwk_frame(mac_b.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).unwrap();
    let rsp_b = parse_rejoin_response_cmd(&dec_b.payload).unwrap();
    assert_eq!(rsp_b.status, MAC_ASSOC_STATUS_PAN_AT_CAPACITY);
    assert_eq!(rsp_b.network_addr, 0xFFFF);
}

/// 3. Unsecured TC Rejoin SED child-state restore on direct-hop NWK-secured `Device_annce`:
/// When a known SED performs unsecured TC Rejoin and then sends a direct-hop NWK-secured
/// `Device_annce` (e.g., ZHA 1.2 SEDs without `0x0B`), `pending_rejoin_sleepy` is consumed to
/// restore `end_device_children` + `sleepy_neighbors`.
#[test]
fn unsecured_tc_rejoin_sed_restores_child_state_on_device_annce() {
    let mut host = new_host(8);
    let sed_short = 0x3301u16;
    let sed_ieee = 0x0015_8D00_CC03_0001u64;
    // Known SED (has custom TCLK from prior commissioning, e.g. restored from backup without child flag).
    host.import_backup_device(sed_short, sed_ieee, Some(TEST_CUSTOM_TCLK));
    assert!(!host.is_sleepy_direct_neighbor(sed_short));
    assert!(host.neighbors().get(sed_short).is_none());

    // 1. Unsecured TC Rejoin Request with rx_on_when_idle = false (0b1000_0000).
    let rejoin_rx = build_unsecured_rejoin_rx(sed_short, sed_short, sed_ieee, 0b1000_0000, 1);
    assert_eq!(
        host.handle_spinel_rx(&rejoin_rx, 100_000).unwrap(),
        HostEvent::RejoinResponded {
            device_ieee: sed_ieee,
            assigned_short: sed_short,
            status: MAC_ASSOC_STATUS_SUCCESS,
        }
    );
    // Unauthenticated Rejoin Request must NOT prematurely mutate end_device_children/neighbors.
    assert!(!host.is_sleepy_direct_neighbor(sed_short));
    assert!(host.neighbors().get(sed_short).is_none());
    let _ = host.tick(100_000);
    // Poll out Rejoin Response and Transport-Key.
    assert_eq!(
        host.handle_spinel_rx(&build_data_req_short(sed_short, 2), 150_000)
            .unwrap(),
        HostEvent::IndirectPoll {
            device_ieee: sed_ieee,
            frame_sent: true,
        }
    );
    let _ = host.tick(150_000);
    assert_eq!(
        host.handle_spinel_rx(&build_data_req_short(sed_short, 3), 200_000)
            .unwrap(),
        HostEvent::IndirectPoll {
            device_ieee: sed_ieee,
            frame_sent: true,
        }
    );
    let _ = host.tick(200_000);

    // 2. ZHA 1.2 SED sends direct-hop NWK-secured Device_annce (no 0x0B End_Device_Timeout_Req).
    let annce = DeviceAnnce {
        tsn: 1,
        nwk_addr: sed_short,
        ieee_addr: sed_ieee,
        capability: 0b1000_0000, // RFD, rx_on_when_idle = false
    };
    let aps_hdr = ApsHeader::zdo(ApsDeliveryMode::Broadcast, ZDO_DEVICE_ANNCE, 1, false);
    let mut aps_bytes = vec![0u8; 64];
    let hdr_len = aps_hdr.try_encode_into(&mut aps_bytes).unwrap();
    let annce_bytes = annce.encode();
    aps_bytes[hdr_len..hdr_len + annce_bytes.len()].copy_from_slice(&annce_bytes);
    aps_bytes.truncate(hdr_len + annce_bytes.len());

    let annce_rx = build_secured_nwk_rx(
        sed_short,
        sed_short,
        0xFFFD,
        sed_ieee,
        Some(sed_ieee),
        NwkFrameType::Data,
        1,
        &aps_bytes,
    );
    assert_eq!(
        host.handle_spinel_rx(&annce_rx, 300_000).unwrap(),
        HostEvent::DeviceAnnounced(annce)
    );

    // pending_rejoin_sleepy MUST have been consumed to restore end_device_children + sleepy_neighbors.
    assert!(
        host.is_sleepy_direct_neighbor(sed_short),
        "direct-hop Device_annce after unsecured TC Rejoin must restore sleepy_neighbors + neighbor entry"
    );
    let snap = host.export_snapshot();
    let dev = snap
        .devices
        .iter()
        .find(|d| d.ieee_addr == sed_ieee)
        .expect("SED present in snapshot");
    assert!(
        dev.is_end_device,
        "direct-hop Device_annce after unsecured TC Rejoin must restore end_device_children"
    );
}

/// 4. `05-3474-23` R23.1 §3.4.11–§3.4.12, Table 3-61 (pp. 313–316) & §3.6.10.2 (pp. 400–401;
/// R21/R22 §3.6.11 / Table 3-57):
/// Re-admitting an untracked direct SED on `0x0B` inserts it into `sleepy_neighbors` so
/// `End_Device_Timeout_Rsp` and future downlinks go via `indirect_tx_queue`; rejecting `0x0B`
/// for non-children/capacity-full returns `0x02` (`UNSUPPORTED_FEATURE`) instead of `0x01`.
#[test]
fn end_device_timeout_req_readmits_untracked_sed_as_sleepy_and_rejects_with_0x02() {
    let mut host = new_host(1);
    let sed1_short = 0x3401u16;
    let sed1_ieee = 0x0015_8D00_CC04_0001u64;
    let sed2_short = 0x3402u16;
    let sed2_ieee = 0x0015_8D00_CC04_0002u64;
    let router_short = 0x3403u16;
    let router_ieee = 0x0015_8D00_CC04_0003u64;

    // Import untracked SED1 (not in end_device_children / neighbors / sleepy_neighbors).
    host.import_backup_device(sed1_short, sed1_ieee, None);
    assert!(!host.is_sleepy_direct_neighbor(sed1_short));

    // A. Valid 0x0B from untracked direct SED1 -> admitted into end_device_children & sleepy_neighbors,
    //    so End_Device_Timeout_Rsp is queued in indirect_tx_queue.
    let req_ok = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 4,
        end_device_config: 0,
    });
    let rx_ok = build_secured_nwk_rx(
        sed1_short,
        sed1_short,
        COORD_SHORT,
        sed1_ieee,
        Some(sed1_ieee),
        NwkFrameType::Command,
        1,
        &req_ok,
    );
    host.handle_spinel_rx(&rx_ok, 10_000).unwrap();
    assert!(
        host.is_sleepy_direct_neighbor(sed1_short),
        "re-admitting untracked direct SED on 0x0B must insert it into sleepy_neighbors"
    );
    assert_eq!(
        host.indirect_tx_len(sed1_ieee),
        1,
        "End_Device_Timeout_Rsp for re-admitted untracked SED must go via indirect_tx_queue"
    );
    let tx_imm = host.tick(10_000);
    assert!(
        extract_stream_raw_payloads(&tx_imm).is_empty(),
        "End_Device_Timeout_Rsp must not be pushed to immediate_tx"
    );
    // Poll retrieves End_Device_Timeout_Rsp(SUCCESS).
    assert_eq!(
        host.handle_spinel_rx(&build_data_req_short(sed1_short, 2), 20_000)
            .unwrap(),
        HostEvent::IndirectPoll {
            device_ieee: sed1_ieee,
            frame_sent: true,
        }
    );
    let tx_rsp = host.tick(20_000);
    let raw_rsp = extract_stream_raw_payloads(&tx_rsp);
    assert_eq!(raw_rsp.len(), 1);
    let mac = parse_frame(&raw_rsp[0]).unwrap();
    let dec = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).unwrap();
    let rsp = parse_end_device_timeout_rsp_cmd(&dec.payload).unwrap();
    assert_eq!(rsp.status, ED_TIMEOUT_STATUS_SUCCESS);

    // Future downlink to sed1 also goes via indirect_tx_queue.
    assert!(host.command_light_on_off(sed1_short, true, 30_000));
    let tx_dl = host.tick(60_000);
    assert!(
        extract_stream_raw_payloads(&tx_dl).is_empty(),
        "future downlink to re-admitted SED must go via indirect_tx_queue"
    );
    assert_eq!(host.indirect_tx_len(sed1_ieee), 1);

    // B. Capacity full (max_end_device_children == 1): SED2 rejected with 0x02 (UNSUPPORTED_FEATURE).
    let rx_full = build_secured_nwk_rx(
        sed2_short,
        sed2_short,
        COORD_SHORT,
        sed2_ieee,
        Some(sed2_ieee),
        NwkFrameType::Command,
        1,
        &req_ok,
    );
    host.handle_spinel_rx(&rx_full, 70_000).unwrap();
    let tx_full = host.tick(70_000);
    let raw_full = extract_stream_raw_payloads(&tx_full);
    assert_eq!(raw_full.len(), 1);
    let mac_full = parse_frame(&raw_full[0]).unwrap();
    let dec_full = decrypt_nwk_frame(mac_full.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).unwrap();
    let rsp_full = parse_end_device_timeout_rsp_cmd(&dec_full.payload).unwrap();
    assert_eq!(
        rsp_full.status, ED_TIMEOUT_STATUS_UNSUPPORTED_FEATURE,
        "05-3474-23 Table 3-61 (p. 316): capacity-full 0x0B rejection must return 0x02"
    );
    assert_eq!(rsp_full.parent_info, 0);

    // C. Known Router (non-child) sending 0x0B -> dropped silently (no response emitted).
    host.import_backup_device(router_short, router_ieee, None);
    let ls = build_link_status_cmd(&[], true, true);
    let ls_rx = build_secured_nwk_rx(
        router_short,
        router_short,
        0xFFFC,
        router_ieee,
        Some(router_ieee),
        NwkFrameType::Command,
        1,
        &ls,
    );
    host.handle_spinel_rx(&ls_rx, 80_000).unwrap();
    let rx_router = build_secured_nwk_rx(
        router_short,
        router_short,
        COORD_SHORT,
        router_ieee,
        Some(router_ieee),
        NwkFrameType::Command,
        2,
        &req_ok,
    );
    host.handle_spinel_rx(&rx_router, 90_000).unwrap();
    let tx_router = host.tick(90_000);
    let raw_router = extract_stream_raw_payloads(&tx_router);
    assert!(
        raw_router.is_empty(),
        "0x0B from a known Router must be dropped silently without emitting End_Device_Timeout_Rsp"
    );

    // D. Invalid timeout index (> 14) still returns 0x01 (INCORRECT_VALUE).
    let req_bad_idx = build_end_device_timeout_req_cmd(&EndDeviceTimeoutReqCmd {
        requested_timeout: 15,
        end_device_config: 0,
    });
    let rx_bad_idx = build_secured_nwk_rx(
        sed1_short,
        sed1_short,
        COORD_SHORT,
        sed1_ieee,
        Some(sed1_ieee),
        NwkFrameType::Command,
        2,
        &req_bad_idx,
    );
    host.handle_spinel_rx(&rx_bad_idx, 100_000).unwrap();
    let _ = host.tick(100_000);
    // Drain the queued downlink first, then the End_Device_Timeout_Rsp(INCORRECT_VALUE).
    let _ = host
        .handle_spinel_rx(&build_data_req_short(sed1_short, 3), 110_000)
        .unwrap();
    let _ = host.tick(110_000);
    let _ = host
        .handle_spinel_rx(&build_data_req_short(sed1_short, 4), 120_000)
        .unwrap();
    let tx_bad_idx = host.tick(120_000);
    let raw_bad_idx = extract_stream_raw_payloads(&tx_bad_idx);
    assert_eq!(raw_bad_idx.len(), 1);
    let mac_bad_idx = parse_frame(&raw_bad_idx[0]).unwrap();
    let dec_bad_idx =
        decrypt_nwk_frame(mac_bad_idx.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).unwrap();
    let rsp_bad_idx = parse_end_device_timeout_rsp_cmd(&dec_bad_idx.payload).unwrap();
    assert_eq!(rsp_bad_idx.status, ED_TIMEOUT_STATUS_INCORRECT_VALUE);
}

/// 5. `05-3474-23` R23.1 Annex D.6 (p. 562) & §3.2.2.13 (pp. 257–258) / IEEE 802.15.4:
/// Known direct child sending `Orphan Notification` (`0x06`) receives `Coordinator Realignment`
/// (`0x08`, Frame Version 0) with its short addr, PAN ID, and channel;
/// `Disassociation Notification` (`0x03`) removes the direct child.
#[test]
fn annex_d_orphan_notification_realignment_and_disassociation_notification() {
    let mut cfg = ZigbeeHostConfig::new(TEST_PAN_ID, COORD_IEEE, TEST_NWK_KEY, TEST_CHANNEL);
    cfg.max_end_device_children = 8;
    cfg.allow_unauthenticated_mac_disassoc = true;
    let mut host = ZigbeeHost::new(cfg);
    let sed_ieee = 0x0015_8D00_CC05_0001u64;
    let unknown_ieee = 0x0015_8D00_CC05_9999u64;
    let sed_short = join_direct_sed(&mut host, sed_ieee, 1_000_000);
    assert!(host.is_sleepy_direct_neighbor(sed_short));

    // A. Unknown device sending Orphan Notification -> ignored, no Coordinator Realignment emitted.
    let unknown_orphan = build_mac_cmd_rx(
        0xFFFF,
        Addr::Short(0xFFFF),
        None,
        Addr::Extended(unknown_ieee),
        true,
        10,
        &[MAC_CMD_ORPHAN_NOTIFICATION],
    );
    host.handle_spinel_rx(&unknown_orphan, 1_200_000).unwrap();
    assert!(
        extract_stream_raw_payloads(&host.tick(1_200_000)).is_empty(),
        "unknown device Orphan Notification must not emit Coordinator Realignment"
    );

    // B. Known direct child sending Orphan Notification -> receives Coordinator Realignment (0x08).
    let child_orphan = build_mac_cmd_rx(
        0xFFFF,
        Addr::Short(0xFFFF),
        None,
        Addr::Extended(sed_ieee),
        true,
        11,
        &[MAC_CMD_ORPHAN_NOTIFICATION],
    );
    host.handle_spinel_rx(&child_orphan, 1_300_000).unwrap();
    let tx_realign = host.tick(1_300_000);
    let raw_realign = extract_stream_raw_payloads(&tx_realign);
    assert_eq!(
        raw_realign.len(),
        1,
        "known direct child Orphan Notification must emit Coordinator Realignment"
    );
    let mac = parse_frame(&raw_realign[0]).unwrap();
    assert_eq!(mac.prefix.fcf.frame_type, FrameType::MacCommand);
    assert_eq!(
        mac.prefix.fcf.frame_version,
        FrameVersion::Ieee2003,
        "05-3474-23 Annex D.6 (p. 562): Coordinator Realignment SHALL use Frame Version 0"
    );
    assert_eq!(mac.prefix.dst_pan_id, Some(0xFFFF));
    assert_eq!(mac.prefix.dst_addr, Addr::Extended(sed_ieee));
    assert_eq!(mac.prefix.src_pan_id, Some(TEST_PAN_ID));
    assert_eq!(mac.prefix.src_addr, Addr::Extended(COORD_IEEE));
    let pan_le = TEST_PAN_ID.to_le_bytes();
    let short_le = sed_short.to_le_bytes();
    assert_eq!(
        mac.payload,
        &[
            MAC_CMD_COORDINATOR_REALIGNMENT,
            pan_le[0],
            pan_le[1],
            0x00,
            0x00,
            TEST_CHANNEL,
            short_le[0],
            short_le[1],
        ],
        "Coordinator Realignment payload must contain PAN ID, coord short 0x0000, channel, and child short addr"
    );

    // C. Known direct child sending Disassociation Notification (0x03, reason = 0x02 device-initiated)
    //    removes the direct child from neighbors, sleepy_neighbors, and end_device_children.
    let disassoc = build_mac_cmd_rx(
        TEST_PAN_ID,
        Addr::Short(COORD_SHORT),
        None,
        Addr::Extended(sed_ieee),
        true,
        12,
        &[MAC_CMD_DISASSOCIATION_NOTIFICATION, 0x02],
    );
    host.handle_spinel_rx(&disassoc, 1_400_000).unwrap();
    let _ = host.tick(1_400_000);
    assert!(
        host.neighbors().get(sed_short).is_none(),
        "Disassociation Notification must remove direct child from neighbor table"
    );
    assert!(
        !host.is_sleepy_direct_neighbor(sed_short),
        "Disassociation Notification must remove direct child from sleepy_neighbors"
    );
    assert_eq!(host.indirect_tx_len(sed_ieee), 0);
    let snap = host.export_snapshot();
    if let Some(dev) = snap.devices.iter().find(|d| d.ieee_addr == sed_ieee) {
        assert!(
            !dev.is_end_device,
            "Disassociation Notification must remove direct child from end_device_children"
        );
    }
}

/// 6. S10 #2: Unauthenticated MAC `Disassociation Notification` (`0x03`) is ignored by default
/// (`allow_unauthenticated_mac_disassoc == false`) so zero-key attackers cannot wipe child state.
#[test]
fn mac_disassociation_notification_ignored_by_default() {
    let mut host = new_host(8);
    assert!(!host.config().allow_unauthenticated_mac_disassoc);
    let sed_ieee = 0x0015_8D00_CC06_0001u64;
    let sed_short = join_direct_sed(&mut host, sed_ieee, 1_000_000);
    assert!(host.is_sleepy_direct_neighbor(sed_short));

    let disassoc = build_mac_cmd_rx(
        TEST_PAN_ID,
        Addr::Short(COORD_SHORT),
        None,
        Addr::Extended(sed_ieee),
        true,
        12,
        &[MAC_CMD_DISASSOCIATION_NOTIFICATION, 0x02],
    );
    let ev = host.handle_spinel_rx(&disassoc, 1_400_000).unwrap();
    assert_eq!(ev, HostEvent::IgnoredMacFrame(FrameType::MacCommand));
    assert!(
        host.neighbors().get(sed_short).is_some(),
        "default config must ignore unauthenticated MAC Disassociation and keep neighbor"
    );
    assert!(
        host.is_sleepy_direct_neighbor(sed_short),
        "default config must preserve sleepy child state on unauthenticated MAC Disassociation"
    );
}
