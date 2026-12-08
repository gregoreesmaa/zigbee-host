//! Round 6 regression tests for `zigbee-ncp`:
//! 1. `EX_TCLK_TABLE` live NV overlay (`NV_READ` + `NV_LENGTH`) & dynamic >64 link-key
//!    export in `NV_APS_LINK_KEY_TABLE` and `EX_APS_KEY_DATA_TABLE`.
//! 2. `fc_persist_blocked` gating on `PermitJoin`, `StartNetworkSteering`, and `tick()`.
//! 3. `GpReplayTable` `last_fc` persistence across cold reboot.
//! 4. `ZDO_LEAVE_IND` `rejoin=1` preserves StormShaper groups while `rejoin=0` removes them.
//! 5. Touchlink Inter-PAN TX forces `PROFILE_ZLL` (`0xC05E`) even when registered with `PROFILE_HA`.

use std::cell::Cell;
use std::rc::Rc;

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame, SpinelHeader, SpinelProp,
};
use zigbee_host::green_power::{encrypt_gp_frame_into, GpDirection, GpFrame};
use zigbee_host::{
    build_leave_cmd, encrypt_nwk_frame, ApsHeader, GpAppId, GpFrameType, GpSecurityLevel,
    HostEvent, LeaveCmd, NwkAuxSecHeader, NwkDiscoverRoute, NwkFrameControl, NwkFrameType,
    NwkHeader, CLUSTER_TOUCHLINK, PROFILE_HA, PROFILE_ZLL, SNAPSHOT_FC_SAFETY_JUMP,
};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::nv::{
    EX_APS_KEY_DATA_TABLE, EX_TCLK_TABLE, NV_APS_LINK_KEY_TABLE, NV_EXTENDED_PAN_ID, NV_PANID,
    NV_PRECFGKEY, NV_SYS_ID_ZSTACK,
};
use zigbee_znp::{
    af_cmd, bdb_mode, gp_cmd, sys_cmd, zdo_cmd, AfDataRequestExt, AfRegisterReq,
    AppCnfBdbSetChannelReq, AppCnfBdbStartCommissioningReq, InMemoryNvStore, MtFrame,
    MtFrameDecoder, MtSubsys, NvStore, SysNvKeyReq, SysNvReadReq, SysOsalNvLengthReq,
    SysOsalNvWriteReq, ZdoLeaveInd, ZdoMgmtPermitJoinReq, ZnpStatus,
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

fn wrap_device_nwk_spinel(
    pan_id: u16,
    src_short: u16,
    src_ieee: u64,
    nwk_key: &[u8; 16],
    nwk_fc: u32,
    frame_type: NwkFrameType,
    payload: &[u8],
) -> Vec<u8> {
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl {
            frame_type,
            protocol_version: 2,
            discover_route: NwkDiscoverRoute::Suppress,
            multicast: false,
            security: true,
            source_route: false,
            dst_ieee: false,
            src_ieee: true,
            end_device_initiator: false,
        },
        dst_addr: 0x0000,
        src_addr: src_short,
        radius: 30,
        seq_num: (nwk_fc & 0xFF) as u8,
        dst_ieee: None,
        src_ieee: Some(src_ieee),
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(nwk_fc, src_ieee, 0);
    let nwk_bytes = encrypt_nwk_frame(&nwk_hdr, &aux, payload, nwk_key).unwrap();

    let builder = FrameBuilder {
        fcf: FrameControl {
            frame_type: FrameType::Data,
            security_enabled: false,
            frame_pending: false,
            ack_request: false,
            pan_id_compression: true,
            seq_num_suppression: false,
            ie_present: false,
            dst_addr_mode: AddrMode::Short,
            frame_version: FrameVersion::Ieee2006,
            src_addr_mode: AddrMode::Short,
        },
        seq_num: Some((nwk_fc & 0xFF) as u8),
        dst_pan_id: Some(pan_id),
        dst_addr: Addr::Short(0x0000),
        src_pan_id: None,
        src_addr: Addr::Short(src_short),
        aux_security: None,
        header_ies: &[],
        payload: &nwk_bytes,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let len = build_frame(&builder, &mut psdu).unwrap();
    wrap_spinel_rx_psdu(&psdu[..len])
}

fn form_network<N: NvStore>(ncp: &mut ZigbeeNcp<N>, pan_id: u16, now_us: u64) {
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
        &SysOsalNvWriteReq {
            id: NV_EXTENDED_PAN_ID,
            offset: 0,
            value: COORD_IEEE.to_le_bytes().to_vec(),
        }
        .to_frame()
        .encode(),
        now_us + 50,
    );
    ncp.feed_znp_bytes(
        &SysOsalNvWriteReq {
            id: NV_PRECFGKEY,
            offset: 0,
            value: TEST_NWK_KEY.to_vec(),
        }
        .to_frame()
        .encode(),
        now_us + 75,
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

#[test]
fn ex_tclk_table_live_overlay_and_dynamic_over_64_link_key_export() {
    let mut nv = InMemoryNvStore::new();
    // Seed a stale raw EX_TCLK_TABLE entry at sub_id = 0 that must be masked by the live overlay.
    nv.set(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 0, &[0xAB; 19]);

    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some([0x33; 32]));
    form_network(&mut ncp, 0x1A62, 1_000);

    // 1. EX_TCLK_TABLE live overlay: sub_id < 64 returns 19 zeroed bytes; >= 64 returns NotFound / len 0.
    ncp.feed_znp_bytes(
        &SysNvKeyReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_TCLK_TABLE,
            sub_id: 0,
        }
        .to_frame(sys_cmd::NV_LENGTH)
        .encode(),
        2_000,
    );
    let len0 = decode_znp(&ncp.drain_znp_tx());
    assert_eq!(len0[0].cmd1, sys_cmd::NV_LENGTH);
    assert_eq!(
        u32::from_le_bytes(len0[0].payload[..4].try_into().unwrap()),
        19
    );

    ncp.feed_znp_bytes(
        &SysNvReadReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_TCLK_TABLE,
            sub_id: 0,
            offset: 0,
            len: 19,
        }
        .to_frame()
        .encode(),
        2_100,
    );
    let read0 = decode_znp(&ncp.drain_znp_tx());
    assert_eq!(read0[0].payload[0], ZnpStatus::Success.as_u8());
    assert_eq!(read0[0].payload[1], 19);
    assert_eq!(&read0[0].payload[2..], &[0u8; 19]);

    ncp.feed_znp_bytes(
        &SysNvKeyReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_TCLK_TABLE,
            sub_id: 64,
        }
        .to_frame(sys_cmd::NV_LENGTH)
        .encode(),
        2_200,
    );
    let len64 = decode_znp(&ncp.drain_znp_tx());
    assert_eq!(
        u32::from_le_bytes(len64[0].payload[..4].try_into().unwrap()),
        0
    );

    ncp.feed_znp_bytes(
        &SysNvReadReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_TCLK_TABLE,
            sub_id: 64,
            offset: 0,
            len: 19,
        }
        .to_frame()
        .encode(),
        2_300,
    );
    let read64 = decode_znp(&ncp.drain_znp_tx());
    assert_eq!(read64[0].payload[0], ZnpStatus::NvOperFailed.as_u8());

    // 2. Dynamic >64 link-key export: import 70 devices with custom link keys.
    {
        let host = ncp.host_mut().unwrap();
        for i in 0u16..70 {
            let mut lk = [0u8; 16];
            lk[0] = (i + 1) as u8;
            lk[15] = 0xEE;
            host.import_backup_device(0x2000 + i, 0x0015_8D00_0000_0100 + u64::from(i), Some(lk));
        }
    }

    // OSAL_NV_LENGTH(NV_APS_LINK_KEY_TABLE) must grow dynamically to 2 + 70 * 5 = 352 bytes.
    ncp.feed_znp_bytes(
        &SysOsalNvLengthReq {
            id: NV_APS_LINK_KEY_TABLE,
        }
        .to_frame()
        .encode(),
        3_000,
    );
    let tbl_len = decode_znp(&ncp.drain_znp_tx());
    assert_eq!(
        u16::from_le_bytes(tbl_len[0].payload[..2].try_into().unwrap()),
        352
    );

    // EX_APS_KEY_DATA_TABLE[69] must be readable (24 bytes, non-zero key) and [70] NotFound.
    ncp.feed_znp_bytes(
        &SysNvReadReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_APS_KEY_DATA_TABLE,
            sub_id: 69,
            offset: 0,
            len: 24,
        }
        .to_frame()
        .encode(),
        3_100,
    );
    let key69 = decode_znp(&ncp.drain_znp_tx());
    assert_eq!(key69[0].payload[0], ZnpStatus::Success.as_u8());
    assert_eq!(key69[0].payload[1], 24);
    assert_eq!(key69[0].payload[2 + 15], 0xEE);

    ncp.feed_znp_bytes(
        &SysNvReadReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_APS_KEY_DATA_TABLE,
            sub_id: 70,
            offset: 0,
            len: 24,
        }
        .to_frame()
        .encode(),
        3_200,
    );
    let key70 = decode_znp(&ncp.drain_znp_tx());
    assert_eq!(key70[0].payload[0], ZnpStatus::NvOperFailed.as_u8());
}

#[derive(Clone)]
struct ToggleFailNv {
    inner: InMemoryNvStore,
    fail_writes: Rc<Cell<bool>>,
}

impl NvStore for ToggleFailNv {
    fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
        self.inner.get(sys_id, item_id, sub_id)
    }
    fn get_into(&self, sys_id: u8, item_id: u16, sub_id: u16, out: &mut [u8]) -> Option<usize> {
        self.inner.get_into(sys_id, item_id, sub_id, out)
    }
    fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
        if !self.fail_writes.get() {
            self.inner.set(sys_id, item_id, sub_id, value);
        }
    }
    fn try_set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) -> bool {
        if self.fail_writes.get() {
            false
        } else {
            self.inner.try_set(sys_id, item_id, sub_id, value)
        }
    }
    fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        if self.fail_writes.get() {
            false
        } else {
            self.inner.delete(sys_id, item_id, sub_id)
        }
    }
    fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
        self.inner.len(sys_id, item_id, sub_id)
    }
}

#[test]
fn fc_persist_blocked_gates_permit_join_network_steering_and_tick() {
    let fail_writes = Rc::new(Cell::new(false));
    let nv = ToggleFailNv {
        inner: InMemoryNvStore::new(),
        fail_writes: fail_writes.clone(),
    };
    let mut ncp = ZigbeeNcp::new(nv, COORD_IEEE, Some([0x44; 32]));
    form_network(&mut ncp, 0x1A62, 1_000);

    // Block NV writes and advance host APS FC beyond SNAPSHOT_FC_SAFETY_JUMP.
    fail_writes.set(true);
    let cur_aps = ncp.host().unwrap().aps_frame_counter();
    ncp.host_mut()
        .unwrap()
        .raise_aps_frame_counter(cur_aps + SNAPSHOT_FC_SAFETY_JUMP + 10);

    // 1. PermitJoin must return Failure and emit zero Spinel TX frames.
    ncp.feed_znp_bytes(
        &ZdoMgmtPermitJoinReq {
            addr_mode: 0x0F,
            dst_addr: 0xFFFC,
            duration: 60,
            tc_significance: 1,
        }
        .to_frame()
        .encode(),
        10_000,
    );
    let znp = decode_znp(&ncp.drain_znp_tx());
    let pj_rsp = znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::MGMT_PERMIT_JOIN_RSP)
        .expect("missing ZDO_MGMT_PERMIT_JOIN_RSP");
    assert_eq!(pj_rsp.payload[2], ZnpStatus::Failure.as_u8());
    assert!(
        ncp.drain_spinel_tx().is_empty(),
        "blocked PermitJoin must not transmit secured OTA frames"
    );

    // 2. StartNetworkSteering must emit Failure notification and zero Spinel TX frames.
    ncp.feed_znp_bytes(
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_STEERING,
        }
        .to_frame()
        .encode(),
        20_000,
    );
    let _ = ncp.drain_znp_tx();
    assert!(
        ncp.drain_spinel_tx().is_empty(),
        "blocked StartNetworkSteering must not transmit secured OTA frames"
    );

    // 3. tick() across the 15 s Link Status interval must NOT flush any secured Spinel TX.
    ncp.tick(20_000_000);
    assert!(
        ncp.drain_spinel_tx().is_empty(),
        "blocked tick() must not flush secured Link Status / queued TX"
    );
}

#[test]
fn gp_replay_last_fc_persists_across_reboot() {
    let mut nv = InMemoryNvStore::new();
    let gpd_src_id: u32 = 0x0102_0304;
    let gpd_key: [u8; 16] = [0x5A; 16];

    // Provision GP key via GP_SEC_RSP, accept GP frame with FC=42, then flush persistence.
    {
        let mut ncp = ZigbeeNcp::new(nv.clone(), COORD_IEEE, Some([0x55; 32]));
        form_network(&mut ncp, 0x1A62, 1_000);

        // GP_SEC_RSP (38 B): status(1)=0, dgp_handle(1)=0, app_id(1)=0, src_id(4),
        // ieee(8), ep(1), sec_lvl(1), key_type(1), key(16), fc(4).
        let mut sec_rsp = vec![0u8; 38];
        sec_rsp[0] = 0x00; // GP_SEC_RSP_MATCH
        sec_rsp[2] = 0x00; // AppId::SrcId
        sec_rsp[3..7].copy_from_slice(&gpd_src_id.to_le_bytes());
        sec_rsp[18..34].copy_from_slice(&gpd_key);
        ncp.feed_znp_bytes(
            &MtFrame::sreq(MtSubsys::Gp, gp_cmd::SEC_RSP, sec_rsp).encode(),
            2_000,
        );
        let _ = ncp.drain_znp_tx();

        let make_gp_frame = |fc: u32, seq: u8| {
            let gp = GpFrame {
                nwk_fcf: 0x8C,
                frame_type: GpFrameType::Data,
                auto_commissioning: false,
                ext_nwk_fcf_present: true,
                app_id: GpAppId::SrcId,
                security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
                security_key: true,
                rx_after_tx: false,
                direction: GpDirection::FromZgpd,
                src_id: Some(gpd_src_id),
                src_ieee: None,
                endpoint: None,
                sec_frame_counter: Some(fc),
                command_id: 0x20, // Toggle
                command_payload: &[],
                mic: None,
                payload_offset: 0,
            };
            let mut mpdu = [0u8; 64];
            let n = encrypt_gp_frame_into(&gp, &gpd_key, &mut mpdu).unwrap();
            wrap_gp_mac_spinel(&mpdu[..n], seq)
        };

        // FC=42 accepted and emits AF_INCOMING_MSG on EP 242.
        let _ = ncp.feed_spinel_frame(&make_gp_frame(42, 1), 3_000);
        let znp = decode_znp(&ncp.drain_znp_tx());
        assert!(
            znp.iter()
                .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG),
            "initial GP frame FC=42 must be accepted"
        );

        ncp.flush_persistence(4_000);
        nv = ncp.server().nv().clone();
    }

    // Reboot with persisted NV: replay of FC=42 must be rejected, FC=43 must be accepted.
    let mut ncp2 = ZigbeeNcp::new(nv, COORD_IEEE, Some([0x55; 32]));
    form_network(&mut ncp2, 0x1A62, 10_000);

    let make_gp_frame = |fc: u32, seq: u8| {
        let gp = GpFrame {
            nwk_fcf: 0x8C,
            frame_type: GpFrameType::Data,
            auto_commissioning: false,
            ext_nwk_fcf_present: true,
            app_id: GpAppId::SrcId,
            security_level: GpSecurityLevel::Encrypted4ByteFc4ByteMic,
            security_key: true,
            rx_after_tx: false,
            direction: GpDirection::FromZgpd,
            src_id: Some(gpd_src_id),
            src_ieee: None,
            endpoint: None,
            sec_frame_counter: Some(fc),
            command_id: 0x20,
            command_payload: &[],
            mic: None,
            payload_offset: 0,
        };
        let mut mpdu = [0u8; 64];
        let n = encrypt_gp_frame_into(&gp, &gpd_key, &mut mpdu).unwrap();
        wrap_gp_mac_spinel(&mpdu[..n], seq)
    };

    let _ = ncp2.feed_spinel_frame(&make_gp_frame(42, 2), 11_000);
    let znp_replay = decode_znp(&ncp2.drain_znp_tx());
    assert!(
        !znp_replay
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG),
        "replayed GP frame FC=42 after reboot must be rejected"
    );

    let _ = ncp2.feed_spinel_frame(&make_gp_frame(43, 3), 12_000);
    let znp_fresh = decode_znp(&ncp2.drain_znp_tx());
    assert!(
        znp_fresh
            .iter()
            .any(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::INCOMING_MSG),
        "fresh GP frame FC=43 after reboot must be accepted"
    );
}

#[test]
fn zdo_leave_ind_rejoin_preserves_groups_and_non_rejoin_removes_them() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0x66; 32]));
    form_network(&mut ncp, 0x1A62, 1_000);

    let dev_short: u16 = 0x3456;
    let dev_ieee: u64 = 0x0015_8D00_1234_5678;
    ncp.host_mut()
        .unwrap()
        .import_backup_device(dev_short, dev_ieee, None);
    ncp.host_mut()
        .unwrap()
        .import_backup_device(0x3457, 0x0015_8D00_1234_5679, None);
    ncp.register_group(0x0004, [dev_short, 0x3457]);

    // 1. Leave with rejoin=true -> ZDO_LEAVE_IND has rejoin=1 and group membership is preserved.
    let leave_rejoin = build_leave_cmd(&LeaveCmd {
        remove_children: false,
        request: false,
        rejoin: true,
    });
    let rx_rejoin = wrap_device_nwk_spinel(
        0x1A62,
        dev_short,
        dev_ieee,
        &TEST_NWK_KEY,
        10,
        NwkFrameType::Command,
        &leave_rejoin,
    );
    let ev = ncp.feed_spinel_frame(&rx_rejoin, 5_000).unwrap();
    assert_eq!(
        ev,
        Some(HostEvent::DeviceLeft {
            short_addr: dev_short,
            ieee: dev_ieee,
            rejoin: true,
        })
    );
    let znp = decode_znp(&ncp.drain_znp_tx());
    let ind_frame = znp
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::LEAVE_IND)
        .expect("missing ZDO_LEAVE_IND");
    let ind = ZdoLeaveInd::decode(&ind_frame.payload).unwrap();
    assert_eq!(ind.rejoin, 1);

    // Verify group 0x0004 still coalesces commands to [dev_short, 0x3457].
    ncp.host_mut()
        .unwrap()
        .command_light_on_off(dev_short, true, 10_000);
    ncp.host_mut()
        .unwrap()
        .command_light_on_off(0x3457, true, 10_000);
    ncp.tick(200_000);
    let _ = ncp.drain_spinel_tx();
    assert_eq!(
        ncp.host().unwrap().shaper_stats().coalesced_groupcasts,
        1,
        "rejoin=1 leave must preserve StormShaper group membership"
    );

    // 2. Leave with rejoin=false -> ZDO_LEAVE_IND has rejoin=0 and device is removed from groups.
    let leave_perm = build_leave_cmd(&LeaveCmd {
        remove_children: false,
        request: false,
        rejoin: false,
    });
    let rx_perm = wrap_device_nwk_spinel(
        0x1A62,
        dev_short,
        dev_ieee,
        &TEST_NWK_KEY,
        11,
        NwkFrameType::Command,
        &leave_perm,
    );
    let ev2 = ncp.feed_spinel_frame(&rx_perm, 300_000).unwrap();
    assert_eq!(
        ev2,
        Some(HostEvent::DeviceLeft {
            short_addr: dev_short,
            ieee: dev_ieee,
            rejoin: false,
        })
    );
    let znp2 = decode_znp(&ncp.drain_znp_tx());
    let ind2_frame = znp2
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::LEAVE_IND)
        .expect("missing ZDO_LEAVE_IND");
    let ind2 = ZdoLeaveInd::decode(&ind2_frame.payload).unwrap();
    assert_eq!(ind2.rejoin, 0);

    // Group 0x0004 now has only 0x3457 (dev_short removed), so Off to both cannot coalesce.
    ncp.host_mut()
        .unwrap()
        .command_light_on_off(dev_short, false, 400_000);
    ncp.host_mut()
        .unwrap()
        .command_light_on_off(0x3457, false, 400_000);
    ncp.tick(600_000);
    let _ = ncp.drain_spinel_tx();
    assert_eq!(
        ncp.host().unwrap().shaper_stats().coalesced_groupcasts,
        1,
        "rejoin=0 leave must remove device from StormShaper groups"
    );
}

#[test]
fn touchlink_interpan_tx_forces_profile_zll_over_ha_endpoint() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some([0x77; 32]));
    form_network(&mut ncp, 0x1A62, 1_000);

    // Register endpoint 1 with PROFILE_HA (0x0104).
    ncp.feed_znp_bytes(
        &AfRegisterReq {
            endpoint: 1,
            app_prof_id: PROFILE_HA,
            app_device_id: 0x0005,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![CLUSTER_TOUCHLINK],
            out_clusters: vec![CLUSTER_TOUCHLINK],
        }
        .to_frame()
        .encode(),
        2_000,
    );
    let _ = ncp.drain_znp_tx();

    // Send Touchlink Inter-PAN scan request from EP 1 (registered as HA) to dst_ep 0xFE.
    let mut bcast_addr = [0u8; 8];
    bcast_addr[0..2].copy_from_slice(&0xFFFFu16.to_le_bytes());
    ncp.feed_znp_bytes(
        &AfDataRequestExt {
            dst_addr_mode: 0x02,
            dst_addr: bcast_addr,
            dst_endpoint: 0xFE,
            dst_pan_id: 0xFFFF,
            src_endpoint: 1,
            cluster_id: CLUSTER_TOUCHLINK,
            trans_id: 1,
            options: 0,
            radius: 1,
            data: vec![0x11, 0x01, 0x00, 0x12, 0x34, 0x56, 0x78, 0x02, 0x00],
        }
        .to_frame()
        .encode(),
        3_000,
    );

    let spinel = ncp.drain_spinel_tx();
    assert_eq!(spinel.len(), 1, "expected 1 Inter-PAN Spinel frame");
    let sp = decode_spinel_frame(&spinel[0]).unwrap();
    let mac = parse_frame(sp.payload).unwrap();
    // Inter-PAN stub NWK header is 2 bytes ([0x0B, 0x00]), followed by Inter-PAN APS header.
    let (aps, _) = ApsHeader::parse(&mac.payload[2..]).unwrap();
    assert_eq!(aps.cluster_id, Some(CLUSTER_TOUCHLINK));
    assert_eq!(
        aps.profile_id,
        Some(PROFILE_ZLL),
        "Touchlink Inter-PAN TX must force PROFILE_ZLL (0xC05E) even from an HA endpoint"
    );
}
