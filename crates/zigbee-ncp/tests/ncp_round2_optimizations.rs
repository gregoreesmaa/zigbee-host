//! Integration tests for Round-2 Track 6 optimizations in `zigbee-ncp`:
//! 1. Flat `FrameQueue` arenas + zero-alloc ZNP RX + external `addr_mgr` delegation.
//! 2. `StormShaper` full-group Level (`0x0008`) & Color (`0x0300`) coalescing.
//! 3. `StormShaper` broadcast rate-limiting + `ZnpStatus::BufferFull` backpressure.
//! 4. Halved steady-state NVS wear + live `SYS_NV_READ` FC overlay on `EX_NWK_SEC_MATERIAL_TABLE`.
//! 5. MultiPAN `compact_unicast_nonce` + trimmed `StreamRawTxMeta` with `TID = 0`.
//! 6. `FfiNvStore` RAM read-through / write-through / negative cache semantics.

use std::collections::BTreeMap;
use std::ffi::c_void;

use ieee802154_core::frame::{
    build_frame, parse_frame, Addr, AddrMode, FrameBuilder, FrameControl, FrameType, FrameVersion,
    MAX_PSDU_LEN,
};
use ieee802154_core::spinel::{
    decode_spinel_frame, decode_stream_raw_tx, encode_spinel_frame, Iid, SpinelCmd, SpinelFrame,
    SpinelHeader, SpinelProp,
};
use zigbee_host::aps_zcl::build_zcl_on_off;
use zigbee_host::{
    decrypt_nwk_frame, encrypt_nwk_frame, ApsDeliveryMode, ApsHeader, DeviceAnnce, NwkAuxSecHeader,
    NwkFrameControl, NwkHeader, OnOffCmd, CLUSTER_COLOR_CONTROL, CLUSTER_LEVEL_CONTROL,
    CLUSTER_ON_OFF, ZCL_CMD_COLOR_MOVE_TO_COLOR, ZCL_CMD_COLOR_MOVE_TO_COLOR_TEMPERATURE,
    ZCL_CMD_COLOR_MOVE_TO_HUE_AND_SATURATION, ZCL_CMD_LEVEL_MOVE_TO_LEVEL,
    ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF,
};
use zigbee_ncp::ffi::{
    zigbee_ncp_create, zigbee_ncp_destroy, zigbee_ncp_feed_znp_bytes, ZigbeeNcpNvVtable,
};
use zigbee_ncp::ncp::NV_ITEM_HOST_FC;
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::nv::{EX_NWK_SEC_MATERIAL_TABLE, NV_SYS_ID_ZSTACK};
use zigbee_znp::{
    af_cmd, bdb_mode, sys_cmd, util_cmd, AfDataConfirm, AfDataRequest, AfDataRequestExt,
    AfRegisterReq, AppCnfBdbSetChannelReq, AppCnfBdbStartCommissioningReq, InMemoryNvStore,
    MtCmdType, MtFrame, MtFrameDecoder, MtSubsys, NvStore, SysNvReadReq, SysNvReadRsp,
    SysOsalNvWriteReq, SysResetReq, UtilAddrMgrExtAddrLookupReq, ZnpStatus, NV_PRECFGKEY,
};

const COORD_IEEE: u64 = 0x0012_4B00_14A5_0001;
const TEST_NWK_KEY: [u8; 16] = [
    0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01,
];
const TEST_TCLK_SEED: [u8; 32] = [0x5A; 32];

fn decode_znp_frames(raw_frames: &[Vec<u8>]) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in raw_frames {
        out.extend(dec.feed(raw));
    }
    out
}

fn boot_and_form<N: NvStore>(ncp: &mut ZigbeeNcp<N>) {
    ncp.feed_znp_bytes(
        &SysOsalNvWriteReq {
            id: NV_PRECFGKEY,
            offset: 0,
            value: TEST_NWK_KEY.to_vec(),
        }
        .to_frame()
        .encode(),
        1_000,
    );
    ncp.feed_znp_bytes(
        &AfRegisterReq {
            endpoint: 1,
            app_prof_id: 0x0104,
            app_device_id: 0x0005,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![0x0000, 0x0004, 0x0006, 0x0008, 0x0300],
            out_clusters: vec![0x0019],
        }
        .to_frame()
        .encode(),
        2_000,
    );
    ncp.feed_znp_bytes(
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << 15,
        }
        .to_frame()
        .encode(),
        3_000,
    );
    ncp.feed_znp_bytes(
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame()
        .encode(),
        4_000,
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
}

#[test]
fn external_addr_mgr_lookup_delegates_to_host_without_duplicate_map() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    boot_and_form(&mut ncp);
    let pan_id = ncp.server().pan_id();

    let dev_short = 0x4444u16;
    let dev_ieee = 0x0015_8D00_0000_4444u64;

    // Open Permit-Join so incoming Device_annce binds the new device (S11-1).
    ncp.feed_znp_bytes(
        &zigbee_znp::ZdoMgmtPermitJoinReq {
            addr_mode: 0x0F,
            dst_addr: 0xFFFC,
            duration: 60,
            tc_significance: 0x01,
        }
        .to_frame()
        .encode(),
        40_000,
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // Simulate incoming encrypted ZDO Device_annce (0x0013) from 0x4444.
    let annce = DeviceAnnce {
        tsn: 1,
        nwk_addr: dev_short,
        ieee_addr: dev_ieee,
        capability: 0x8E,
    };
    let mut aps = ApsHeader::zdo(ApsDeliveryMode::Broadcast, 0x0013, 1, false).encode();
    aps.extend_from_slice(&annce.encode());
    let nwk_hdr = NwkHeader {
        frame_ctrl: NwkFrameControl::data_secured(),
        dst_addr: 0xFFFD,
        src_addr: dev_short,
        radius: 10,
        seq_num: 1,
        dst_ieee: None,
        src_ieee: None,
        multicast_ctrl: None,
        source_route: None,
    };
    let aux = NwkAuxSecHeader::network_key(1, dev_ieee, 0);
    let enc_nwk = encrypt_nwk_frame(&nwk_hdr, &aux, &aps, &TEST_NWK_KEY).unwrap();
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
        seq_num: Some(1),
        dst_pan_id: Some(pan_id),
        dst_addr: Addr::Short(0xFFFF),
        src_pan_id: None,
        src_addr: Addr::Short(dev_short),
        aux_security: None,
        header_ies: &[],
        payload: &enc_nwk,
    };
    let mut psdu = [0u8; MAX_PSDU_LEN];
    let psdu_len = build_frame(&mac, &mut psdu).unwrap();
    let sp = SpinelFrame {
        header: SpinelHeader::new(Iid::Zigbee, 0),
        cmd: SpinelCmd::PropValueIs,
        prop: Some(SpinelProp::StreamRaw),
        payload: &psdu[..psdu_len],
    };
    let mut raw_sp = [0u8; MAX_PSDU_LEN + 16];
    let sp_len = encode_spinel_frame(&sp, &mut raw_sp).unwrap();
    ncp.feed_spinel_frame(&raw_sp[..sp_len], 50_000).unwrap();
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // Verify short_for_ieee delegates to host.
    assert_eq!(ncp.short_for_ieee(dev_ieee), Some(dev_short));

    // Verify UTIL_ADDRMGR_EXT_ADDR_LOOKUP resolves through handle_frame_ref_with_addr_lookup.
    let lookup_req = UtilAddrMgrExtAddrLookupReq {
        ext_addr: dev_ieee.to_le_bytes(),
    }
    .to_frame()
    .encode();
    ncp.feed_znp_bytes(&lookup_req, 60_000);
    let rsp_frames = decode_znp_frames(&ncp.drain_znp_tx());
    let lookup_rsp = rsp_frames
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Srsp
                && f.subsys == MtSubsys::Util
                && f.cmd1 == util_cmd::ADDRMGR_EXT_ADDR_LOOKUP
        })
        .expect("missing UTIL_ADDRMGR_EXT_ADDR_LOOKUP SRSP");
    assert_eq!(lookup_rsp.payload.len(), 2);
    assert_eq!(
        u16::from_le_bytes([lookup_rsp.payload[0], lookup_rsp.payload[1]]),
        dev_short
    );
}

#[test]
fn storm_shaper_coalesces_level_and_color_group_commands() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    boot_and_form(&mut ncp);
    ncp.host_mut().unwrap().set_periodic_link_status(false);

    let group_id = 0x1010u16;
    let bulbs = [0x2001u16, 0x2002, 0x2003];
    for (i, &bulb) in bulbs.iter().enumerate() {
        ncp.host_mut()
            .unwrap()
            .import_backup_device(bulb, 0x0015_8D00_1010_0001 + i as u64, None);
    }
    ncp.register_group(group_id, bulbs);

    // Test all 5 coalesced Level/Color command shapes:
    // (cluster_id, zcl_payload)
    let commands: &[(u16, &[u8])] = &[
        // Level::MoveToLevelWithOnOff (0x04, len 6)
        (
            CLUSTER_LEVEL_CONTROL,
            &[0x11, 1, ZCL_CMD_LEVEL_MOVE_TO_LEVEL_WITH_ON_OFF, 128, 10, 0],
        ),
        // Level::MoveToLevel (0x00, len 8 with optionsMask/optionsOverride)
        (
            CLUSTER_LEVEL_CONTROL,
            &[0x11, 2, ZCL_CMD_LEVEL_MOVE_TO_LEVEL, 200, 5, 0, 0, 0],
        ),
        // Color::MoveToColorTemperature (0x0A, len 7)
        (
            CLUSTER_COLOR_CONTROL,
            &[
                0x11,
                3,
                ZCL_CMD_COLOR_MOVE_TO_COLOR_TEMPERATURE,
                0xFA,
                0x00,
                10,
                0,
            ],
        ),
        // Color::MoveToHueAndSaturation (0x06, len 7)
        (
            CLUSTER_COLOR_CONTROL,
            &[
                0x11,
                4,
                ZCL_CMD_COLOR_MOVE_TO_HUE_AND_SATURATION,
                100,
                200,
                10,
                0,
            ],
        ),
        // Color::MoveToColor (0x07, len 9)
        (
            CLUSTER_COLOR_CONTROL,
            &[
                0x11,
                5,
                ZCL_CMD_COLOR_MOVE_TO_COLOR,
                0x00,
                0x50,
                0x00,
                0x60,
                10,
                0,
            ],
        ),
    ];

    // Drain the one-shot post-boot MTORR (fires at +2 s) and refill broadcast tokens
    // before measuring groupcast coalescing.
    ncp.tick(2_500_000);
    let _ = ncp.drain_spinel_tx();
    let _ = ncp.drain_znp_tx();

    let mut now_us = 5_000_000u64;
    for (cmd_idx, &(cluster_id, zcl_bytes)) in commands.iter().enumerate() {
        for (i, &bulb) in bulbs.iter().enumerate() {
            let req = AfDataRequest {
                dst_addr: bulb,
                dst_endpoint: 1,
                src_endpoint: 1,
                cluster_id,
                trans_id: (cmd_idx * 10 + i + 1) as u8,
                options: 0x20,
                radius: 30,
                data: zcl_bytes.to_vec(),
            };
            ncp.feed_znp_bytes(&req.to_frame().encode(), now_us);
            now_us += 10_000;
        }
        // Advance past the 100 ms coalescing window.
        now_us += 120_000;
        ncp.tick(now_us);
        let _ = ncp.drain_znp_tx();
        let spinel = ncp.drain_spinel_tx();

        let mut groupcast_count = 0usize;
        let mut unicast_count = 0usize;
        for raw in &spinel {
            let sp = decode_spinel_frame(raw).unwrap();
            if sp.prop != Some(SpinelProp::StreamRaw) {
                continue;
            }
            let mac = parse_frame(sp.payload).unwrap();
            let nwk = decrypt_nwk_frame(mac.payload, &TEST_NWK_KEY, Some(COORD_IEEE)).unwrap();
            if nwk.header.frame_ctrl.frame_type != zigbee_host::NwkFrameType::Data {
                continue;
            }
            let (aps, _) = ApsHeader::parse(&nwk.payload).unwrap();
            if aps.delivery_mode == ApsDeliveryMode::Group && aps.group_id == Some(group_id) {
                assert_eq!(aps.cluster_id, Some(cluster_id));
                groupcast_count += 1;
            } else if aps.delivery_mode == ApsDeliveryMode::Unicast {
                unicast_count += 1;
            }
        }
        assert_eq!(
            groupcast_count, 1,
            "cmd_idx={cmd_idx} (cluster 0x{cluster_id:04X}) must coalesce 3 bulbs into 1 groupcast"
        );
        assert_eq!(
            unicast_count, 0,
            "cmd_idx={cmd_idx} (cluster 0x{cluster_id:04X}) must not emit individual unicasts"
        );

        // Refill broadcast token bucket before next command.
        now_us += 2_500_000;
    }
}

#[test]
fn storm_shaper_broadcast_backpressure_returns_buffer_full() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    boot_and_form(&mut ncp);

    let mut saw_success = false;
    let mut saw_buffer_full = false;
    // Burst 40 distinct-group groupcasts at the exact same timestamp (distinct group_ids do not
    // coalesce, so queue capacity is saturated -> later requests must return BufferFull).
    for i in 0..40u8 {
        let mut dst = [0u8; 8];
        dst[0..2].copy_from_slice(&(0x1001u16 + u16::from(i)).to_le_bytes());
        let req = AfDataRequestExt {
            dst_addr_mode: 0x01,
            dst_addr: dst,
            dst_endpoint: 0xFF,
            dst_pan_id: 0,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: i,
            options: 0,
            radius: 30,
            data: build_zcl_on_off(i, OnOffCmd::On),
        };
        ncp.feed_znp_bytes(&req.to_frame().encode(), 50_000);
        let znp = decode_znp_frames(&ncp.drain_znp_tx());
        if let Some(cnf_f) = znp
            .iter()
            .find(|f| f.subsys == MtSubsys::Af && f.cmd1 == af_cmd::DATA_CONFIRM)
        {
            let cnf = AfDataConfirm::decode(&cnf_f.payload).unwrap();
            if cnf.status == ZnpStatus::Success.as_u8() {
                saw_success = true;
            } else if cnf.status == ZnpStatus::BufferFull.as_u8() {
                saw_buffer_full = true;
            }
        }
    }
    assert!(saw_success, "initial groupcasts must succeed");
    assert!(
        saw_buffer_full,
        "saturating StormShaper broadcast queue must surface ZnpStatus::BufferFull"
    );
}

#[derive(Clone, Default)]
struct DetailedCountingNvStore {
    inner: InMemoryNvStore,
    host_fc_writes: usize,
    sec_mat_writes: usize,
}

impl NvStore for DetailedCountingNvStore {
    fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
        self.inner.get(sys_id, item_id, sub_id)
    }
    fn get_into(&self, sys_id: u8, item_id: u16, sub_id: u16, out: &mut [u8]) -> Option<usize> {
        self.inner.get_into(sys_id, item_id, sub_id, out)
    }
    fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
        if sys_id == 0xFE && item_id == NV_ITEM_HOST_FC && sub_id == 0 {
            self.host_fc_writes += 1;
        } else if sys_id == NV_SYS_ID_ZSTACK && item_id == EX_NWK_SEC_MATERIAL_TABLE && sub_id == 0
        {
            self.sec_mat_writes += 1;
        }
        self.inner.set(sys_id, item_id, sub_id, value);
    }
    fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
        self.inner.delete(sys_id, item_id, sub_id)
    }
    fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
        self.inner.len(sys_id, item_id, sub_id)
    }
}

#[test]
fn halved_nvs_wear_and_live_sys_nv_read_fc_overlay() {
    let mut ncp = ZigbeeNcp::new(
        DetailedCountingNvStore::default(),
        COORD_IEEE,
        Some(TEST_TCLK_SEED),
    );
    boot_and_form(&mut ncp);
    ncp.host_mut().unwrap().set_periodic_link_status(false);

    let fc_writes_after_form = ncp.server().nv().host_fc_writes;
    let sec_mat_writes_after_form = ncp.server().nv().sec_mat_writes;

    // Advance NWK FC past 512 via groupcasts.
    let mut dst = [0u8; 8];
    dst[0..2].copy_from_slice(&0x1001u16.to_le_bytes());
    let mut now_us = 10_000u64;
    for i in 0..515u32 {
        let req = AfDataRequestExt {
            dst_addr_mode: 0x01,
            dst_addr: dst,
            dst_endpoint: 0xFF,
            dst_pan_id: 0,
            src_endpoint: 1,
            cluster_id: CLUSTER_ON_OFF,
            trans_id: (i & 0xFF) as u8,
            options: 0,
            radius: 30,
            data: build_zcl_on_off((i & 0xFF) as u8, OnOffCmd::On),
        };
        ncp.feed_znp_bytes(&req.to_frame().encode(), now_us);
        let _ = ncp.drain_znp_tx();
        let _ = ncp.drain_spinel_tx();
        now_us += 2_100_000;
    }

    assert!(
        ncp.server().nv().host_fc_writes > fc_writes_after_form,
        "NV_ITEM_HOST_FC must persist on 512-frame step"
    );
    assert_eq!(
        ncp.server().nv().sec_mat_writes,
        sec_mat_writes_after_form,
        "EX_NWK_SEC_MATERIAL_TABLE must NOT be rewritten on hot 512-frame steps"
    );

    // Live SYS_NV_READ on EX_NWK_SEC_MATERIAL_TABLE[0..4] must overlay current host NWK FC.
    let live_fc = ncp.host().unwrap().nwk_frame_counter();
    assert!(live_fc >= 515);

    let read_req = SysNvReadReq {
        sys_id: NV_SYS_ID_ZSTACK,
        item_id: EX_NWK_SEC_MATERIAL_TABLE,
        sub_id: 0,
        offset: 0,
        len: 12,
    }
    .to_frame()
    .encode();
    ncp.feed_znp_bytes(&read_req, now_us);
    let rsp_frames = decode_znp_frames(&ncp.drain_znp_tx());
    let nv_rsp = rsp_frames
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Srsp && f.subsys == MtSubsys::Sys && f.cmd1 == sys_cmd::NV_READ
        })
        .expect("missing SYS_NV_READ SRSP");
    let decoded = SysNvReadRsp::decode(&nv_rsp.payload).unwrap();
    assert_eq!(decoded.status, ZnpStatus::Success.as_u8());
    assert!(decoded.value.len() >= 4);
    let overlaid_fc = u32::from_le_bytes([
        decoded.value[0],
        decoded.value[1],
        decoded.value[2],
        decoded.value[3],
    ]);
    assert_eq!(
        overlaid_fc, live_fc,
        "SYS_NV_READ must overlay live host NWK FC"
    );

    // SoftReset MUST mirror EX_NWK_SEC_MATERIAL_TABLE[0..4] to NV.
    ncp.feed_znp_bytes(
        &SysResetReq { reset_type: 1 }.to_frame().encode(),
        now_us + 10_000,
    );
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
    assert!(
        ncp.server().nv().sec_mat_writes > sec_mat_writes_after_form,
        "SoftReset must mirror live NWK FC into EX_NWK_SEC_MATERIAL_TABLE"
    );
    let mut stored_sec = [0u8; 12];
    assert_eq!(
        ncp.server().nv().get_into(
            NV_SYS_ID_ZSTACK,
            EX_NWK_SEC_MATERIAL_TABLE,
            0,
            &mut stored_sec
        ),
        Some(12)
    );
    let mirrored_fc =
        u32::from_le_bytes([stored_sec[0], stored_sec[1], stored_sec[2], stored_sec[3]]);
    assert_eq!(mirrored_fc, live_fc);
}

#[test]
fn multipan_compact_unicast_nonce_and_trimmed_stream_raw_tx_meta() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    ncp.set_ot_stream_raw_meta(true);
    boot_and_form(&mut ncp);

    assert!(
        !ncp.host().unwrap().config().compact_unicast_nonce,
        "Zigbee PRO §4.3.1.1 requires ExtendedNonce = 1 on NWK-layer secured frames"
    );

    // Send a broadcast (ack_req == false) and check 3-byte trimmed trailer `[0, 4, 0]` + TID=0.
    let mut dst = [0u8; 8];
    dst[0..2].copy_from_slice(&0xFFFDu16.to_le_bytes());
    let bcast_req = AfDataRequestExt {
        dst_addr_mode: 0x0F,
        dst_addr: dst,
        dst_endpoint: 0xFF,
        dst_pan_id: 0,
        src_endpoint: 1,
        cluster_id: CLUSTER_ON_OFF,
        trans_id: 7,
        options: 0,
        radius: 30,
        data: build_zcl_on_off(7, OnOffCmd::Off),
    };
    ncp.feed_znp_bytes(&bcast_req.to_frame().encode(), 50_000);
    let spinel = ncp.drain_spinel_tx();
    let sp = spinel
        .iter()
        .filter_map(|raw| decode_spinel_frame(raw).ok())
        .find(|s| s.prop == Some(SpinelProp::StreamRaw))
        .expect("missing broadcast StreamRaw frame");
    assert_eq!(sp.header.tid, 0, "StreamRaw TX must use TID = 0");
    let (psdu, meta) = decode_stream_raw_tx(sp.payload).expect("valid trimmed StreamRaw TX");
    assert_eq!(
        sp.payload.len(),
        5 + psdu.len(),
        "ack_req=false must use 3-byte trimmed trailer [0, 4, 0]"
    );
    assert_eq!(&sp.payload[2 + psdu.len()..], &[0, 4, 0]);
    assert_eq!(meta.channel, 0);
    assert_eq!(meta.max_csma_backoffs, 4);
    assert_eq!(meta.max_frame_retries, 0);
    assert!(meta.csma_ca_enabled);
}

struct MockFfiNv {
    items: BTreeMap<(u8, u16, u16), Vec<u8>>,
    io_error_item: Option<(u8, u16, u16)>,
    get_calls: usize,
    set_calls: usize,
    del_calls: usize,
    len_calls: usize,
}

impl MockFfiNv {
    fn new() -> Self {
        Self {
            items: BTreeMap::new(),
            io_error_item: None,
            get_calls: 0,
            set_calls: 0,
            del_calls: 0,
            len_calls: 0,
        }
    }
}

unsafe extern "C" fn mock_get(
    ctx: *mut c_void,
    sys_id: u8,
    item_id: u16,
    sub_id: u16,
    out_buf: *mut u8,
    buf_cap: usize,
) -> i32 {
    let nv = unsafe { &mut *(ctx as *mut MockFfiNv) };
    nv.get_calls += 1;
    let key = (sys_id, item_id, sub_id);
    if nv.io_error_item == Some(key) {
        return -2;
    }
    match nv.items.get(&key) {
        Some(v) => {
            let n = v.len().min(buf_cap);
            unsafe {
                std::ptr::copy_nonoverlapping(v.as_ptr(), out_buf, n);
            }
            n as i32
        }
        None => -1,
    }
}

unsafe extern "C" fn mock_set(
    ctx: *mut c_void,
    sys_id: u8,
    item_id: u16,
    sub_id: u16,
    data: *const u8,
    len: usize,
) -> i32 {
    let nv = unsafe { &mut *(ctx as *mut MockFfiNv) };
    nv.set_calls += 1;
    let slice = unsafe { std::slice::from_raw_parts(data, len) };
    nv.items.insert((sys_id, item_id, sub_id), slice.to_vec());
    0
}

unsafe extern "C" fn mock_del(ctx: *mut c_void, sys_id: u8, item_id: u16, sub_id: u16) -> i32 {
    let nv = unsafe { &mut *(ctx as *mut MockFfiNv) };
    nv.del_calls += 1;
    if nv.items.remove(&(sys_id, item_id, sub_id)).is_some() {
        1
    } else {
        0
    }
}

unsafe extern "C" fn mock_len(ctx: *mut c_void, sys_id: u8, item_id: u16, sub_id: u16) -> i32 {
    let nv = unsafe { &mut *(ctx as *mut MockFfiNv) };
    nv.len_calls += 1;
    let key = (sys_id, item_id, sub_id);
    if nv.io_error_item == Some(key) {
        return -2;
    }
    match nv.items.get(&key) {
        Some(v) => v.len() as i32,
        None => -1,
    }
}

#[test]
fn ffi_nv_store_cache_read_through_write_dedup_and_negative_cache() {
    let mut mock = Box::new(MockFfiNv::new());
    let io_err_key = (0x01u8, 0x00AAu16, 0x0000u16);
    mock.io_error_item = Some(io_err_key);

    let vtable = ZigbeeNcpNvVtable {
        ctx: (&mut *mock as *mut MockFfiNv).cast::<c_void>(),
        get: Some(mock_get),
        set: Some(mock_set),
        del: Some(mock_del),
        len: Some(mock_len),
    };

    let handle = unsafe {
        zigbee_ncp_create(
            COORD_IEEE,
            TEST_TCLK_SEED.as_ptr(),
            vtable,
            None,
            std::ptr::null_mut(),
            None,
            std::ptr::null_mut(),
        )
    };
    assert!(!handle.is_null());

    // 1. Write NV_PRECFGKEY twice with identical bytes -> second write must hit cache & skip FFI set!
    let write_key_frame = SysOsalNvWriteReq {
        id: NV_PRECFGKEY,
        offset: 0,
        value: TEST_NWK_KEY.to_vec(),
    }
    .to_frame()
    .encode();
    let sets_before = mock.set_calls;
    unsafe {
        zigbee_ncp_feed_znp_bytes(
            handle,
            write_key_frame.as_ptr(),
            write_key_frame.len(),
            1_000,
        );
    }
    let sets_after_first = mock.set_calls;
    assert_eq!(sets_after_first, sets_before + 1);

    unsafe {
        zigbee_ncp_feed_znp_bytes(
            handle,
            write_key_frame.as_ptr(),
            write_key_frame.len(),
            2_000,
        );
    }
    assert_eq!(
        mock.set_calls, sets_after_first,
        "identical NV write must be deduplicated by RAM write-through cache"
    );

    // 2. Read a missing item twice -> second read must hit negative cache (-1) & skip FFI!
    let read_missing = SysNvReadReq {
        sys_id: NV_SYS_ID_ZSTACK,
        item_id: 0x0099,
        sub_id: 0,
        offset: 0,
        len: 4,
    }
    .to_frame()
    .encode();
    let len_before = mock.len_calls;
    let get_before = mock.get_calls;
    unsafe {
        zigbee_ncp_feed_znp_bytes(handle, read_missing.as_ptr(), read_missing.len(), 3_000);
    }
    let calls_after_first = (mock.len_calls - len_before) + (mock.get_calls - get_before);
    assert!(calls_after_first >= 1);

    let len_mid = mock.len_calls;
    let get_mid = mock.get_calls;
    unsafe {
        zigbee_ncp_feed_znp_bytes(handle, read_missing.as_ptr(), read_missing.len(), 4_000);
    }
    assert_eq!(
        (mock.len_calls - len_mid) + (mock.get_calls - get_mid),
        0,
        "NOT_FOUND (-1) must be negative-cached"
    );

    // 3. Read an item returning -2 (transient I/O error) twice -> must NOT be negative-cached!
    let read_io_err = SysNvReadReq {
        sys_id: io_err_key.0,
        item_id: io_err_key.1,
        sub_id: io_err_key.2,
        offset: 0,
        len: 4,
    }
    .to_frame()
    .encode();
    let err_len_before = mock.len_calls;
    let err_get_before = mock.get_calls;
    unsafe {
        zigbee_ncp_feed_znp_bytes(handle, read_io_err.as_ptr(), read_io_err.len(), 5_000);
    }
    let err_calls_first = (mock.len_calls - err_len_before) + (mock.get_calls - err_get_before);
    assert!(err_calls_first >= 1);

    let err_len_mid = mock.len_calls;
    let err_get_mid = mock.get_calls;
    unsafe {
        zigbee_ncp_feed_znp_bytes(handle, read_io_err.as_ptr(), read_io_err.len(), 6_000);
    }
    assert!(
        (mock.len_calls - err_len_mid) + (mock.get_calls - err_get_mid) >= 1,
        "error codes < -1 must NEVER be negative-cached"
    );

    unsafe {
        zigbee_ncp_destroy(handle);
    }
}
