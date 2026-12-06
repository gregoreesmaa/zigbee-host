//! Regression tests for Review-1 fixes and Residual Opt #1 in `zigbee-ncp`:
//!
//! 1. `handle_form_network` always applies `+SNAPSHOT_FC_SAFETY_JUMP` (+1024)
//!    to `NV_ITEM_HOST_FC` (and `EX_NWK_SEC_MATERIAL_TABLE`) even when
//!    `NV_ITEM_HOST_SNAPSHOT` is absent or corrupted.
//! 2. `handle_send_zdo` parses `dst_short` from `payload[0..2]` and prepends a
//!    monotonic ZDO TSN to `payload[2..]` for both unicast and broadcast ZDO
//!    requests.
//! 3. `FfiNvStore::get_into` returns the full stored length `Some(v.len())` on
//!    a RAM cache hit even when `out.len() < v.len()`.

use std::collections::BTreeMap;
use std::ffi::c_void;

use ieee802154_core::frame::parse_frame;
use ieee802154_core::spinel::{decode_spinel_frame, SpinelProp};
use zigbee_host::{decrypt_nwk_frame, ApsHeader, PROFILE_ZDO, SNAPSHOT_FC_SAFETY_JUMP};
#[cfg(feature = "ffi")]
use zigbee_ncp::ffi::{FfiNvStore, ZigbeeNcpNvVtable};
use zigbee_ncp::ncp::NV_ITEM_HOST_FC;
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::nv::{NV_PANID, NV_PRECFGKEY};
use zigbee_znp::{
    bdb_mode, zdo_cmd, AppCnfBdbSetChannelReq, AppCnfBdbStartCommissioningReq, InMemoryNvStore,
    MtFrame, MtSubsys, NvStore, SysOsalNvWriteReq,
};

const COORD_IEEE: u64 = 0x0012_4B00_24A0_1122;
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 15;
const TEST_NWK_KEY: [u8; 16] = [
    0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18, 0x29, 0x3A, 0x4B, 0x5C, 0x6D, 0x7E, 0x8F, 0x90,
];
const TEST_TCLK_SEED: [u8; 32] = [0x5A; 32];

const NV_SYS_ID_INTERNAL: u8 = 0xFE;
const NV_ITEM_HOST_SNAPSHOT: u16 = 0x0001;
const NV_SUB_HOST_SNAPSHOT: u16 = 0x0000;
const NV_SUB_HOST_FC: u16 = 0x0000;

fn form_network(ncp: &mut ZigbeeNcp<InMemoryNvStore>, now_us: u64) {
    let mut seq = Vec::new();
    seq.extend_from_slice(
        &SysOsalNvWriteReq {
            id: NV_PANID,
            offset: 0,
            value: TEST_PAN_ID.to_le_bytes().to_vec(),
        }
        .to_frame()
        .encode(),
    );
    seq.extend_from_slice(
        &SysOsalNvWriteReq {
            id: NV_PRECFGKEY,
            offset: 0,
            value: TEST_NWK_KEY.to_vec(),
        }
        .to_frame()
        .encode(),
    );
    seq.extend_from_slice(
        &AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: 1u32 << TEST_CHANNEL,
        }
        .to_frame()
        .encode(),
    );
    seq.extend_from_slice(
        &AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION,
        }
        .to_frame()
        .encode(),
    );
    ncp.feed_znp_bytes(&seq, now_us);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
}

#[test]
fn form_network_applies_safety_jump_to_host_fc_when_snapshot_absent_or_corrupt() {
    let persisted_nwk_fc: u32 = 12_345;
    let persisted_aps_fc: u32 = 6_789;
    let mut fc_bytes = [0u8; 8];
    fc_bytes[0..4].copy_from_slice(&persisted_nwk_fc.to_le_bytes());
    fc_bytes[4..8].copy_from_slice(&persisted_aps_fc.to_le_bytes());

    // Case 1: NV_ITEM_HOST_SNAPSHOT is completely absent, NV_ITEM_HOST_FC is present.
    let mut nv_absent = InMemoryNvStore::new();
    nv_absent.set(
        NV_SYS_ID_INTERNAL,
        NV_ITEM_HOST_FC,
        NV_SUB_HOST_FC,
        &fc_bytes,
    );
    let mut ncp_absent = ZigbeeNcp::new(nv_absent, COORD_IEEE, Some(TEST_TCLK_SEED));
    form_network(&mut ncp_absent, 1_000);

    let host_absent = ncp_absent.host().expect("network formed");
    assert_eq!(
        host_absent.nwk_frame_counter(),
        persisted_nwk_fc + SNAPSHOT_FC_SAFETY_JUMP,
        "NWK FC must apply +1024 safety jump when snapshot is absent"
    );
    assert_eq!(
        host_absent.aps_frame_counter(),
        persisted_aps_fc + SNAPSHOT_FC_SAFETY_JUMP,
        "APS FC must apply +1024 safety jump when snapshot is absent"
    );

    // Case 2: NV_ITEM_HOST_SNAPSHOT is corrupted garbage, NV_ITEM_HOST_FC is present.
    let mut nv_corrupt = InMemoryNvStore::new();
    nv_corrupt.set(
        NV_SYS_ID_INTERNAL,
        NV_ITEM_HOST_SNAPSHOT,
        NV_SUB_HOST_SNAPSHOT,
        b"CORRUPT_SNAPSHOT_BYTES",
    );
    nv_corrupt.set(
        NV_SYS_ID_INTERNAL,
        NV_ITEM_HOST_FC,
        NV_SUB_HOST_FC,
        &fc_bytes,
    );
    let mut ncp_corrupt = ZigbeeNcp::new(nv_corrupt, COORD_IEEE, Some(TEST_TCLK_SEED));
    form_network(&mut ncp_corrupt, 2_000);

    let host_corrupt = ncp_corrupt.host().expect("network formed");
    assert_eq!(
        host_corrupt.nwk_frame_counter(),
        persisted_nwk_fc + SNAPSHOT_FC_SAFETY_JUMP,
        "NWK FC must apply +1024 safety jump when snapshot is corrupt"
    );
    assert_eq!(
        host_corrupt.aps_frame_counter(),
        persisted_aps_fc + SNAPSHOT_FC_SAFETY_JUMP,
        "APS FC must apply +1024 safety jump when snapshot is corrupt"
    );
}

#[test]
fn send_zdo_routes_to_payload_0_2_and_prepends_monotonic_zdo_tsn() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    form_network(&mut ncp, 1_000);
    // Flush initial periodic Link Status broadcast before testing ZDO TX.
    ncp.tick(1_000);
    let _ = ncp.drain_spinel_tx();

    // 1. Unicast ZDO_ACTIVE_EP_REQ to dst_short = 0x1234 with body [0x34, 0x12] (NwkAddrOfInterest).
    let dst_unicast: u16 = 0x1234;
    let body_unicast = [0x34u8, 0x12u8];
    let mut mt_payload = Vec::new();
    mt_payload.extend_from_slice(&dst_unicast.to_le_bytes());
    mt_payload.extend_from_slice(&body_unicast);
    let req1 = MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::ACTIVE_EP_REQ, mt_payload);
    ncp.feed_znp_bytes(&req1.encode(), 50_000);
    let _ = ncp.drain_znp_tx();

    let spinel1 = ncp.drain_spinel_tx();
    let sp1 = spinel1
        .iter()
        .filter_map(|raw| decode_spinel_frame(raw).ok())
        .find(|s| s.prop == Some(SpinelProp::StreamRaw))
        .expect("missing unicast ZDO StreamRaw frame");
    let mac1 = parse_frame(sp1.payload).expect("valid MAC frame");
    let nwk1 = decrypt_nwk_frame(mac1.payload, &TEST_NWK_KEY, Some(COORD_IEEE))
        .expect("valid encrypted NWK frame");
    assert_eq!(
        nwk1.header.dst_addr, dst_unicast,
        "unicast ZDO must route to dst_short at payload[0..2]"
    );
    let (aps1, aps1_len) = ApsHeader::parse(&nwk1.payload).expect("valid APS header");
    let zdo1 = &nwk1.payload[aps1_len..];
    assert_eq!(aps1.profile_id, Some(PROFILE_ZDO));
    assert_eq!(aps1.cluster_id, Some(u16::from(zdo_cmd::ACTIVE_EP_REQ)));
    assert_eq!(aps1.src_endpoint, Some(0));
    assert_eq!(aps1.dst_endpoint, Some(0));
    assert_eq!(zdo1.len(), 1 + body_unicast.len());
    let tsn1 = zdo1[0];
    assert_eq!(&zdo1[1..], &body_unicast);

    // 2. Broadcast ZDO_MGMT_LQI_REQ to dst_short = 0xFFFC with body [0x00] (StartIndex).
    let dst_bcast: u16 = 0xFFFC;
    let body_bcast = [0x00u8];
    let mut mt_payload2 = Vec::new();
    mt_payload2.extend_from_slice(&dst_bcast.to_le_bytes());
    mt_payload2.extend_from_slice(&body_bcast);
    let req2 = MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::MGMT_LQI_REQ, mt_payload2);
    ncp.feed_znp_bytes(&req2.encode(), 600_000);
    let _ = ncp.drain_znp_tx();

    let spinel2 = ncp.drain_spinel_tx();
    let sp2 = spinel2
        .iter()
        .filter_map(|raw| decode_spinel_frame(raw).ok())
        .find(|s| s.prop == Some(SpinelProp::StreamRaw))
        .expect("missing broadcast ZDO StreamRaw frame");
    let mac2 = parse_frame(sp2.payload).expect("valid MAC frame");
    let nwk2 = decrypt_nwk_frame(mac2.payload, &TEST_NWK_KEY, Some(COORD_IEEE))
        .expect("valid encrypted NWK frame");
    assert_eq!(
        nwk2.header.dst_addr, dst_bcast,
        "broadcast ZDO must route to dst_short at payload[0..2]"
    );
    let (aps2, aps2_len) = ApsHeader::parse(&nwk2.payload).expect("valid APS header");
    let zdo2 = &nwk2.payload[aps2_len..];
    assert_eq!(aps2.profile_id, Some(PROFILE_ZDO));
    assert_eq!(aps2.cluster_id, Some(u16::from(zdo_cmd::MGMT_LQI_REQ)));
    assert_eq!(zdo2.len(), 1 + body_bcast.len());
    assert_eq!(
        zdo2[0],
        tsn1.wrapping_add(1),
        "ZDO TSN must increment monotonically across requests"
    );
    assert_eq!(&zdo2[1..], &body_bcast);
}

#[cfg(feature = "ffi")]
#[test]
fn ffi_nv_store_get_into_cache_hit_returns_full_stored_len() {
    struct MockNv {
        items: BTreeMap<(u8, u16, u16), Vec<u8>>,
        get_calls: usize,
    }

    unsafe extern "C" fn mock_get(
        ctx: *mut c_void,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
        out_buf: *mut u8,
        buf_cap: usize,
    ) -> i32 {
        let nv = unsafe { &mut *(ctx as *mut MockNv) };
        nv.get_calls += 1;
        match nv.items.get(&(sys_id, item_id, sub_id)) {
            Some(v) => {
                let n = v.len().min(buf_cap);
                unsafe {
                    std::ptr::copy_nonoverlapping(v.as_ptr(), out_buf, n);
                }
                v.len() as i32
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
        let nv = unsafe { &mut *(ctx as *mut MockNv) };
        let slice = unsafe { std::slice::from_raw_parts(data, len) };
        nv.items.insert((sys_id, item_id, sub_id), slice.to_vec());
        0
    }

    let mut mock = Box::new(MockNv {
        items: BTreeMap::new(),
        get_calls: 0,
    });
    let vtable = ZigbeeNcpNvVtable {
        ctx: (&mut *mock as *mut MockNv).cast::<c_void>(),
        get: Some(mock_get),
        set: Some(mock_set),
        del: None,
        len: None,
    };

    let mut store = unsafe { FfiNvStore::new(vtable) };
    let payload = [0x11u8, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    // Populate RAM write-through cache.
    store.set(0x01, 0x0042, 0x0000, &payload);
    let gets_before = mock.get_calls;

    // Cache hit with smaller destination buffer must copy prefix and return FULL stored len (8).
    let mut small = [0u8; 3];
    let res = store.get_into(0x01, 0x0042, 0x0000, &mut small);
    assert_eq!(res, Some(payload.len()));
    assert_eq!(small, [0x11, 0x22, 0x33]);
    assert_eq!(
        mock.get_calls, gets_before,
        "get_into must be served from RAM cache"
    );
}
