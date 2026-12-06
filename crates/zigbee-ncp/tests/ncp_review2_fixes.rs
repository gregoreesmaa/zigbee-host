//! Regression tests for Review-2 fixes in `zigbee-ncp`:
//!
//! 1. `handle_send_zdo` special-cases:
//!    - `ZDO_NWK_ADDR_REQ` (`0x0000`) broadcasts to `0xFFFD` and preserves all
//!      10 MT payload bytes (`[IEEE(8), ReqType(1), StartIndex(1)]`) after `tsn`.
//!    - `ZDO_IEEE_ADDR_REQ` (`0x0001`) routes to `payload[0..2]` and keeps
//!      `ShortAddr` in the OTA ZDO body.
//!    - `ZDO_BIND_REQ` (`0x0021`) / `ZDO_UNBIND_REQ` (`0x0022`) truncate group-mode
//!      (`DstAddrMode == 0x01`) OTA body to 14 bytes (2-byte GroupId, no DstEndpoint),
//!      while preserving 21-byte IEEE-mode (`DstAddrMode == 0x03`) payloads.
//! 2. Reboot with no `NV_PRECFGKEY` persists the derived non-zero active key into
//!    `NV_NWK_ACTIVE_KEY_INFO` and preserves both the derived key and paired devices
//!    across reboots (never downgrading to `[0u8; 16]`).
//! 3. `FfiNvStore::get_into` on a cache miss with a `>256 B` item returns the full
//!    stored length via `vtable.len` even when the C `get` callback returns only
//!    `out.len()`.

use std::collections::BTreeMap;
use std::ffi::c_void;

use ieee802154_core::frame::parse_frame;
use ieee802154_core::spinel::{decode_spinel_frame, SpinelProp};
use zigbee_host::{
    decrypt_nwk_frame, encode_snapshot, ApsHeader, DeviceSnapshotEntry, PROFILE_ZDO,
};
#[cfg(feature = "ffi")]
use zigbee_ncp::ffi::{FfiNvStore, ZigbeeNcpNvVtable};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::nv::{NV_NWK_ACTIVE_KEY_INFO, NV_PANID, NV_PRECFGKEY};
use zigbee_znp::{
    bdb_mode, zdo_cmd, AppCnfBdbSetChannelReq, AppCnfBdbStartCommissioningReq, InMemoryNvStore,
    MtFrame, MtSubsys, NvStore, SysOsalNvWriteReq, SysResetReq,
};

const COORD_IEEE: u64 = 0x0012_4B00_24A0_3344;
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 15;
const TEST_NWK_KEY: [u8; 16] = [
    0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18, 0x29, 0x3A, 0x4B, 0x5C, 0x6D, 0x7E, 0x8F, 0x90,
];
const TEST_TCLK_SEED: [u8; 32] = [0x5A; 32];

fn form_network_with_key(ncp: &mut ZigbeeNcp<InMemoryNvStore>, key: Option<[u8; 16]>, now_us: u64) {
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
    if let Some(k) = key {
        seq.extend_from_slice(
            &SysOsalNvWriteReq {
                id: NV_PRECFGKEY,
                offset: 0,
                value: k.to_vec(),
            }
            .to_frame()
            .encode(),
        );
    }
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

fn extract_zdo_tx(
    ncp: &mut ZigbeeNcp<InMemoryNvStore>,
    nwk_key: &[u8; 16],
) -> (u16, ApsHeader, Vec<u8>) {
    let spinel = ncp.drain_spinel_tx();
    let sp = spinel
        .iter()
        .filter_map(|raw| decode_spinel_frame(raw).ok())
        .find(|s| s.prop == Some(SpinelProp::StreamRaw))
        .expect("missing ZDO StreamRaw frame");
    let mac = parse_frame(sp.payload).expect("valid MAC frame");
    let nwk =
        decrypt_nwk_frame(mac.payload, nwk_key, Some(COORD_IEEE)).expect("valid encrypted NWK");
    let (aps, aps_len) = ApsHeader::parse(&nwk.payload).expect("valid APS header");
    let zdo = nwk.payload[aps_len..].to_vec();
    (nwk.header.dst_addr, aps, zdo)
}

#[test]
fn send_zdo_nwk_addr_ieee_addr_and_bind_group_truncation() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    form_network_with_key(&mut ncp, Some(TEST_NWK_KEY), 1_000);
    // Flush initial Link Status broadcast.
    ncp.tick(1_000);
    let _ = ncp.drain_spinel_tx();

    // 1. ZDO_NWK_ADDR_REQ (0x0000): [IEEE(8), ReqType(1), StartIndex(1)] -> dst=0xFFFD, full 10 B body.
    let target_ieee: u64 = 0x0015_8D00_0123_4567;
    let mut nwk_addr_payload = Vec::with_capacity(10);
    nwk_addr_payload.extend_from_slice(&target_ieee.to_le_bytes());
    nwk_addr_payload.push(0x01); // extended response
    nwk_addr_payload.push(0x00); // start index
    let req_nwk = MtFrame::sreq(
        MtSubsys::Zdo,
        zdo_cmd::NWK_ADDR_REQ,
        nwk_addr_payload.clone(),
    );
    ncp.feed_znp_bytes(&req_nwk.encode(), 2_500_000);
    let _ = ncp.drain_znp_tx();

    let (dst1, aps1, zdo1) = extract_zdo_tx(&mut ncp, &TEST_NWK_KEY);
    assert_eq!(dst1, 0xFFFD, "ZDO_NWK_ADDR_REQ must broadcast to 0xFFFD");
    assert_eq!(aps1.profile_id, Some(PROFILE_ZDO));
    assert_eq!(aps1.cluster_id, Some(0x0000));
    assert_eq!(zdo1.len(), 1 + nwk_addr_payload.len());
    assert_eq!(
        &zdo1[1..],
        nwk_addr_payload.as_slice(),
        "ZDO_NWK_ADDR_REQ must preserve all 10 MT payload bytes after TSN"
    );

    // 2. ZDO_IEEE_ADDR_REQ (0x0001): [ShortAddr(2), ReqType(1), StartIndex(1)] -> dst=ShortAddr,
    //    AND ShortAddr preserved at start of OTA body.
    let target_short: u16 = 0x2345;
    let mut ieee_addr_payload = Vec::with_capacity(4);
    ieee_addr_payload.extend_from_slice(&target_short.to_le_bytes());
    ieee_addr_payload.push(0x00); // single response
    ieee_addr_payload.push(0x00); // start index
    let req_ieee = MtFrame::sreq(
        MtSubsys::Zdo,
        zdo_cmd::IEEE_ADDR_REQ,
        ieee_addr_payload.clone(),
    );
    ncp.feed_znp_bytes(&req_ieee.encode(), 2_600_000);
    let _ = ncp.drain_znp_tx();

    let (dst2, aps2, zdo2) = extract_zdo_tx(&mut ncp, &TEST_NWK_KEY);
    assert_eq!(dst2, target_short);
    assert_eq!(aps2.profile_id, Some(PROFILE_ZDO));
    assert_eq!(aps2.cluster_id, Some(0x0001));
    assert_eq!(zdo2.len(), 1 + ieee_addr_payload.len());
    assert_eq!(
        &zdo2[1..],
        ieee_addr_payload.as_slice(),
        "ZDO_IEEE_ADDR_REQ must keep ShortAddr in OTA payload"
    );

    // 3. ZDO_BIND_REQ (0x0021) group mode (DstAddrMode == 0x01):
    //    MT payload = DstAddr(2) + SrcIEEE(8) + SrcEp(1) + Cluster(2) + Mode(1=0x01)
    //                 + PaddedGroupAddr(8) + UnusedDstEp(1) = 23 bytes.
    //    OTA body after TSN must be truncated to 14 bytes (no padding, no DstEndpoint).
    let bind_dst: u16 = 0x3456;
    let src_ieee: u64 = 0x0015_8D00_AAAA_BBBB;
    let group_id: u16 = 0x1234;
    let mut bind_group_mt = Vec::with_capacity(23);
    bind_group_mt.extend_from_slice(&bind_dst.to_le_bytes());
    bind_group_mt.extend_from_slice(&src_ieee.to_le_bytes());
    bind_group_mt.push(0x01); // SrcEndpoint
    bind_group_mt.extend_from_slice(&0x0006u16.to_le_bytes()); // On/Off cluster
    bind_group_mt.push(0x01); // DstAddrMode = Group
    bind_group_mt.extend_from_slice(&group_id.to_le_bytes());
    bind_group_mt.extend_from_slice(&[0u8; 6]); // ZNP 8-byte padding
    bind_group_mt.push(0x00); // ZNP trailing DstEndpoint byte

    let req_bind_grp = MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::BIND_REQ, bind_group_mt.clone());
    ncp.feed_znp_bytes(&req_bind_grp.encode(), 2_700_000);
    let _ = ncp.drain_znp_tx();

    let (dst3, aps3, zdo3) = extract_zdo_tx(&mut ncp, &TEST_NWK_KEY);
    assert_eq!(dst3, bind_dst);
    assert_eq!(aps3.profile_id, Some(PROFILE_ZDO));
    assert_eq!(aps3.cluster_id, Some(0x0021));
    assert_eq!(
        zdo3.len(),
        1 + 14,
        "group-mode ZDO_BIND_REQ must truncate OTA body to 14 bytes (2-byte GroupId, no DstEp)"
    );
    assert_eq!(&zdo3[1..], &bind_group_mt[2..16]);

    // 4. ZDO_BIND_REQ (0x0021) IEEE mode (DstAddrMode == 0x03) keeps all 21 bytes.
    let mut bind_ieee_mt = Vec::with_capacity(23);
    bind_ieee_mt.extend_from_slice(&bind_dst.to_le_bytes());
    bind_ieee_mt.extend_from_slice(&src_ieee.to_le_bytes());
    bind_ieee_mt.push(0x01); // SrcEndpoint
    bind_ieee_mt.extend_from_slice(&0x0006u16.to_le_bytes()); // On/Off cluster
    bind_ieee_mt.push(0x03); // DstAddrMode = IEEE
    bind_ieee_mt.extend_from_slice(&COORD_IEEE.to_le_bytes());
    bind_ieee_mt.push(0x01); // DstEndpoint

    let req_bind_ieee = MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::BIND_REQ, bind_ieee_mt.clone());
    ncp.feed_znp_bytes(&req_bind_ieee.encode(), 2_800_000);
    let _ = ncp.drain_znp_tx();

    let (dst4, aps4, zdo4) = extract_zdo_tx(&mut ncp, &TEST_NWK_KEY);
    assert_eq!(dst4, bind_dst);
    assert_eq!(aps4.cluster_id, Some(0x0021));
    assert_eq!(zdo4.len(), 1 + 21);
    assert_eq!(&zdo4[1..], &bind_ieee_mt[2..]);
}

#[test]
fn reboot_without_precfgkey_preserves_derived_nonzero_key_and_devices() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    // Form network WITHOUT setting NV_PRECFGKEY.
    form_network_with_key(&mut ncp, None, 1_000);

    let active_key_info = ncp
        .server()
        .nv()
        .get_osal(NV_NWK_ACTIVE_KEY_INFO)
        .expect("NV_NWK_ACTIVE_KEY_INFO must be populated on form");
    assert_eq!(active_key_info.len(), 17);
    let derived_key: [u8; 16] = active_key_info[1..17].try_into().unwrap();
    assert_ne!(
        derived_key, [0u8; 16],
        "NV_NWK_ACTIVE_KEY_INFO must hold the derived non-zero active key"
    );
    let mut snap = ncp.host().expect("host").export_snapshot();
    assert_eq!(
        snap.network_key, derived_key,
        "host active key must match NV_NWK_ACTIVE_KEY_INFO"
    );

    // Record a paired device in the persisted snapshot.
    let dev_ieee: u64 = 0x0015_8D00_DEAD_BEEF;
    let dev_short: u16 = 0x4444;
    snap.devices.push(DeviceSnapshotEntry {
        ieee_addr: dev_ieee,
        short_addr: dev_short,
        incoming_nwk_fc: 7,
        incoming_aps_fc: 2,
        link_key: None,
        has_nwk_fc: true,
        has_aps_fc: true,
        is_end_device: false,
        rx_on_when_idle: true,
        end_device_timeout_idx: None,
    });
    let encoded_snap = encode_snapshot(&snap);
    ncp.server_mut()
        .nv_mut()
        .set(0xFE, 0x0001, 0x0000, &encoded_snap);

    // Trigger SoftReset via ZNP.
    ncp.feed_znp_bytes(&SysResetReq { reset_type: 1 }.to_frame().encode(), 10_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();

    // Clone NV into a brand-new ZigbeeNcp (cold reboot simulation) with NO NV_PRECFGKEY.
    let nv_after_reboot = ncp.server().nv().clone();
    assert!(
        nv_after_reboot.get_osal(NV_PRECFGKEY).is_none(),
        "NV_PRECFGKEY was never written"
    );
    let mut ncp2 = ZigbeeNcp::new(nv_after_reboot, COORD_IEEE, Some(TEST_TCLK_SEED));
    form_network_with_key(&mut ncp2, None, 20_000);

    let snap2 = ncp2.host().expect("host after reboot").export_snapshot();
    assert_eq!(
        snap2.network_key, derived_key,
        "reboot without NV_PRECFGKEY must preserve derived non-zero key (never downgrade to 0)"
    );
    assert_eq!(
        ncp2.short_for_ieee(dev_ieee),
        Some(dev_short),
        "paired device from snapshot must be restored across reboot"
    );
    let active_after = ncp2
        .server()
        .nv()
        .get_osal(NV_NWK_ACTIVE_KEY_INFO)
        .expect("NV_NWK_ACTIVE_KEY_INFO after reboot");
    assert_eq!(&active_after[1..17], &derived_key);
}

#[cfg(feature = "ffi")]
#[test]
fn ffi_nv_store_get_into_cache_miss_large_item_returns_full_len_via_vtable_len() {
    struct MockNv {
        items: BTreeMap<(u8, u16, u16), Vec<u8>>,
        len_calls: usize,
    }

    // Simulates a C `get` callback (like ESP-IDF NVS) that returns bytes actually
    // copied (`min(item.len(), buf_cap)`), NOT the full item length.
    unsafe extern "C" fn mock_get_truncating(
        ctx: *mut c_void,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
        out_buf: *mut u8,
        buf_cap: usize,
    ) -> i32 {
        let nv = unsafe { &mut *(ctx as *mut MockNv) };
        match nv.items.get(&(sys_id, item_id, sub_id)) {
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

    unsafe extern "C" fn mock_len(ctx: *mut c_void, sys_id: u8, item_id: u16, sub_id: u16) -> i32 {
        let nv = unsafe { &mut *(ctx as *mut MockNv) };
        nv.len_calls += 1;
        match nv.items.get(&(sys_id, item_id, sub_id)) {
            Some(v) => v.len() as i32,
            None => -1,
        }
    }

    let large_item: Vec<u8> = (0u16..300u16).map(|i| (i & 0xFF) as u8).collect();
    let mut items = BTreeMap::new();
    items.insert((0xFE, 0x0001, 0x0000), large_item.clone());
    // Also insert a small item that fits exactly into `out`.
    let exact_item = vec![0xAA, 0xBB, 0xCC, 0xDD];
    items.insert((0x01, 0x0007, 0x0000), exact_item.clone());

    let mut mock = Box::new(MockNv {
        items,
        len_calls: 0,
    });
    let vtable = ZigbeeNcpNvVtable {
        ctx: (&mut *mock as *mut MockNv).cast::<c_void>(),
        get: Some(mock_get_truncating),
        set: None,
        del: None,
        len: Some(mock_len),
    };

    let store = unsafe { FfiNvStore::new(vtable) };

    // Cache miss on >256 B item with a 16-byte buffer must return full length (300) via vtable.len.
    let mut small_buf = [0u8; 16];
    let res = store.get_into(0xFE, 0x0001, 0x0000, &mut small_buf);
    assert_eq!(res, Some(300));
    assert_eq!(&small_buf, &large_item[..16]);
    assert_eq!(mock.len_calls, 1);

    // Cache miss on exact-fit 4-byte item should query len_fn once and cache it for subsequent hits.
    let mut exact_buf = [0u8; 4];
    let res2 = store.get_into(0x01, 0x0007, 0x0000, &mut exact_buf);
    assert_eq!(res2, Some(4));
    assert_eq!(&exact_buf, exact_item.as_slice());
    assert_eq!(mock.len_calls, 2);

    // Second read of exact-fit item must hit RAM cache without calling vtable.len again.
    let mut exact_buf2 = [0u8; 4];
    let res3 = store.get_into(0x01, 0x0007, 0x0000, &mut exact_buf2);
    assert_eq!(res3, Some(4));
    assert_eq!(&exact_buf2, exact_item.as_slice());
    assert_eq!(mock.len_calls, 2);
}
