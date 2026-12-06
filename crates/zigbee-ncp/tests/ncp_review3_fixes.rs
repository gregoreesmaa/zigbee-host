//! Regression tests for Review-3 fixes in `zigbee-ncp`:
//!
//! 1. Unicast `ZDO_MGMT_PERMIT_JOIN_REQ` to a router (`0x1234`) emits an OTA unicast
//!    ZDO `Mgmt_Permit_Joining_req` (`0x0036`) carrying `[tsn, duration, tc_significance]`,
//!    opens local Trust Center permit-join when `tc_significance != 0` (and leaves it
//!    untouched when `tc_significance == 0`), and never fabricates a coordinator
//!    `ZDO_MGMT_PERMIT_JOIN_RSP` (`0x8036`).
//! 2. ESP-IDF-strict `vtable.get` returning `-2` (`ESP_ERR_NVS_INVALID_LENGTH`) without
//!    writing when `buf_cap < stored.len()` succeeds on both a `> 257 B` ZNP
//!    `SYS_OSAL_NV_READ` and a 4-byte `get_into` on a 12-byte item via `vtable.len`
//!    fallback.

use std::collections::BTreeMap;
use std::ffi::c_void;

use ieee802154_core::frame::parse_frame;
use ieee802154_core::spinel::{decode_spinel_frame, SpinelProp};
use zigbee_host::{decrypt_nwk_frame, ApsDeliveryMode, ApsHeader, PROFILE_ZDO};
#[cfg(feature = "ffi")]
use zigbee_ncp::ffi::{FfiNvStore, ZigbeeNcpNvVtable};
use zigbee_ncp::ZigbeeNcp;
use zigbee_znp::nv::{NV_OSAL_SUB_ID, NV_PANID, NV_PRECFGKEY, NV_SYS_ID_OSAL};
use zigbee_znp::{
    bdb_mode, sys_cmd, zdo_cmd, AppCnfBdbSetChannelReq, AppCnfBdbStartCommissioningReq,
    InMemoryNvStore, MtCmdType, MtFrame, MtFrameDecoder, MtSubsys, NvStore, SysOsalNvReadReq,
    SysOsalNvWriteReq, ZdoMgmtPermitJoinReq, ZnpStatus,
};

const COORD_IEEE: u64 = 0x0012_4B00_24A0_3344;
const TEST_PAN_ID: u16 = 0x1A62;
const TEST_CHANNEL: u8 = 15;
const TEST_NWK_KEY: [u8; 16] = [
    0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18, 0x29, 0x3A, 0x4B, 0x5C, 0x6D, 0x7E, 0x8F, 0x90,
];
const TEST_TCLK_SEED: [u8; 32] = [0x5A; 32];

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

fn decode_znp_frames(raw_frames: Vec<Vec<u8>>) -> Vec<MtFrame> {
    let mut dec = MtFrameDecoder::new();
    let mut out = Vec::new();
    for raw in raw_frames {
        out.extend(dec.feed(&raw));
    }
    out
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
fn unicast_permit_join_to_router_sends_ota_0x0036_without_fabricating_coord_rsp() {
    let mut ncp = ZigbeeNcp::new(InMemoryNvStore::new(), COORD_IEEE, Some(TEST_TCLK_SEED));
    form_network(&mut ncp, 1_000);
    // Flush initial Link Status broadcast.
    ncp.tick(1_000);
    let _ = ncp.drain_spinel_tx();

    // 1. Unicast PermitJoin to router 0x1234 with tc_significance = 1.
    let req = ZdoMgmtPermitJoinReq {
        addr_mode: 0x02,
        dst_addr: 0x1234,
        duration: 120,
        tc_significance: 0x01,
    };
    ncp.feed_znp_bytes(&req.to_frame().encode(), 2_500_000);

    let znp_frames = decode_znp_frames(ncp.drain_znp_tx());
    assert!(
        znp_frames.iter().any(|f| {
            f.cmd_type == MtCmdType::Srsp
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::MGMT_PERMIT_JOIN_REQ
                && f.payload == [ZnpStatus::Success.as_u8()]
        }),
        "expected SRSP ZDO_MGMT_PERMIT_JOIN_REQ(Success)"
    );
    assert!(
        znp_frames.iter().any(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::PERMIT_JOIN_IND
                && f.payload == [120]
        }),
        "expected ZDO_PERMIT_JOIN_IND(120) when tc_significance != 0"
    );
    assert!(
        !znp_frames.iter().any(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && f.cmd1 == zdo_cmd::MGMT_PERMIT_JOIN_RSP
        }),
        "must NOT fabricate ZDO_MGMT_PERMIT_JOIN_RSP for unicast router PermitJoin"
    );
    assert!(
        ncp.host().expect("host").is_permit_join_open(2_500_000),
        "tc_significance != 0 must open local Trust Center permit-join"
    );

    let (dst, aps, zdo) = extract_zdo_tx(&mut ncp, &TEST_NWK_KEY);
    assert_eq!(dst, 0x1234);
    assert_eq!(aps.delivery_mode, ApsDeliveryMode::Unicast);
    assert_eq!(aps.profile_id, Some(PROFILE_ZDO));
    assert_eq!(aps.cluster_id, Some(0x0036));
    assert_eq!(
        zdo.len(),
        3,
        "ZDO Mgmt_Permit_Joining_req is [tsn, dur, tc_sig]"
    );
    assert_eq!(zdo[1], 120);
    assert_eq!(zdo[2], 0x01);

    // 2. Close local permit-join on coordinator (dst_addr = 0x0000), then send unicast
    //    PermitJoin to router 0x1234 with tc_significance = 0.
    let close_coord = ZdoMgmtPermitJoinReq {
        addr_mode: 0x02,
        dst_addr: 0x0000,
        duration: 0,
        tc_significance: 0x01,
    };
    ncp.feed_znp_bytes(&close_coord.to_frame().encode(), 2_600_000);
    let _ = ncp.drain_znp_tx();
    let _ = ncp.drain_spinel_tx();
    assert!(!ncp.host().expect("host").is_permit_join_open(2_600_000));

    let req_no_tc = ZdoMgmtPermitJoinReq {
        addr_mode: 0x02,
        dst_addr: 0x1234,
        duration: 60,
        tc_significance: 0x00,
    };
    ncp.feed_znp_bytes(&req_no_tc.to_frame().encode(), 2_700_000);

    let znp_frames2 = decode_znp_frames(ncp.drain_znp_tx());
    assert!(
        !znp_frames2.iter().any(|f| {
            f.cmd_type == MtCmdType::Areq
                && f.subsys == MtSubsys::Zdo
                && (f.cmd1 == zdo_cmd::PERMIT_JOIN_IND || f.cmd1 == zdo_cmd::MGMT_PERMIT_JOIN_RSP)
        }),
        "tc_significance == 0 unicast router PermitJoin must not emit PERMIT_JOIN_IND or fabricated RSP"
    );
    assert!(
        !ncp.host().expect("host").is_permit_join_open(2_700_000),
        "tc_significance == 0 must not open local Trust Center permit-join"
    );

    let (dst2, aps2, zdo2) = extract_zdo_tx(&mut ncp, &TEST_NWK_KEY);
    assert_eq!(dst2, 0x1234);
    assert_eq!(aps2.delivery_mode, ApsDeliveryMode::Unicast);
    assert_eq!(aps2.profile_id, Some(PROFILE_ZDO));
    assert_eq!(aps2.cluster_id, Some(0x0036));
    assert_eq!(zdo2.len(), 3);
    assert_eq!(zdo2[1], 60);
    assert_eq!(zdo2[2], 0x00);
}

#[cfg(feature = "ffi")]
#[test]
fn ffi_nv_store_strict_esp_idf_invalid_length_fallback() {
    struct StrictEspNv {
        items: BTreeMap<(u8, u16, u16), Vec<u8>>,
        len_calls: usize,
        short_buf_rejects: usize,
    }

    // Strict ESP-IDF `nvs_get_blob` semantics: if `buf_cap < stored.len()`,
    // returns `-2` (`ESP_ERR_NVS_INVALID_LENGTH`) WITHOUT writing to `out_buf`.
    unsafe extern "C" fn mock_get_strict(
        ctx: *mut c_void,
        sys_id: u8,
        item_id: u16,
        sub_id: u16,
        out_buf: *mut u8,
        buf_cap: usize,
    ) -> i32 {
        let nv = unsafe { &mut *(ctx as *mut StrictEspNv) };
        match nv.items.get(&(sys_id, item_id, sub_id)) {
            Some(v) => {
                if buf_cap < v.len() {
                    nv.short_buf_rejects += 1;
                    return -2;
                }
                unsafe {
                    std::ptr::copy_nonoverlapping(v.as_ptr(), out_buf, v.len());
                }
                v.len() as i32
            }
            None => -1,
        }
    }

    unsafe extern "C" fn mock_len(ctx: *mut c_void, sys_id: u8, item_id: u16, sub_id: u16) -> i32 {
        let nv = unsafe { &mut *(ctx as *mut StrictEspNv) };
        nv.len_calls += 1;
        match nv.items.get(&(sys_id, item_id, sub_id)) {
            Some(v) => v.len() as i32,
            None => -1,
        }
    }

    let large_osal: Vec<u8> = (0u16..300u16).map(|i| ((i * 7 + 3) & 0xFF) as u8).collect();
    let sec_mat_12: Vec<u8> = vec![
        0x78, 0x56, 0x34, 0x12, 0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44,
    ];

    let mut items = BTreeMap::new();
    items.insert((NV_SYS_ID_OSAL, 0x0F01, NV_OSAL_SUB_ID), large_osal.clone());
    items.insert((0x01, 0x0007, 0x0000), sec_mat_12.clone());

    let mut mock = Box::new(StrictEspNv {
        items,
        len_calls: 0,
        short_buf_rejects: 0,
    });
    let vtable = ZigbeeNcpNvVtable {
        ctx: (&mut *mock as *mut StrictEspNv).cast::<c_void>(),
        get: Some(mock_get_strict),
        set: None,
        del: None,
        len: Some(mock_len),
    };

    let store = unsafe { FfiNvStore::new(vtable) };

    // 1. 4-byte `get_into` on a 12-byte item must recover via `vtable.len` + `get`.
    let mut buf4 = [0u8; 4];
    let n = store.get_into(0x01, 0x0007, 0x0000, &mut buf4);
    assert_eq!(n, Some(12));
    assert_eq!(&buf4, &sec_mat_12[..4]);
    assert!(mock.short_buf_rejects >= 1);
    assert!(mock.len_calls >= 1);

    // 2. ZNP `SYS_OSAL_NV_READ` on a >257 B item (300 B) through `ZigbeeNcp<FfiNvStore>`
    //    must succeed even though ZnpServer passes a 257-byte stack buffer to `get_into`.
    let mut ncp = ZigbeeNcp::new(store, COORD_IEEE, Some(TEST_TCLK_SEED));
    let read_req0 = SysOsalNvReadReq {
        id: 0x0F01,
        offset: 0,
    };
    ncp.feed_znp_bytes(&read_req0.to_frame().encode(), 1_000);
    let rsp_frames0 = decode_znp_frames(ncp.drain_znp_tx());
    let srsp0 = rsp_frames0
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Srsp
                && f.subsys == MtSubsys::Sys
                && f.cmd1 == sys_cmd::OSAL_NV_READ
        })
        .expect("expected SRSP SYS_OSAL_NV_READ (offset 0)");
    assert_eq!(srsp0.payload[0], ZnpStatus::Success.as_u8());
    let len0 = srsp0.payload[1] as usize;
    assert!(len0 > 0 && len0 <= 248);
    assert_eq!(&srsp0.payload[2..2 + len0], &large_osal[..len0]);

    let read_req200 = SysOsalNvReadReq {
        id: 0x0F01,
        offset: 200,
    };
    ncp.feed_znp_bytes(&read_req200.to_frame().encode(), 2_000);
    let rsp_frames200 = decode_znp_frames(ncp.drain_znp_tx());
    let srsp200 = rsp_frames200
        .iter()
        .find(|f| {
            f.cmd_type == MtCmdType::Srsp
                && f.subsys == MtSubsys::Sys
                && f.cmd1 == sys_cmd::OSAL_NV_READ
        })
        .expect("expected SRSP SYS_OSAL_NV_READ (offset 200)");
    assert_eq!(srsp200.payload[0], ZnpStatus::Success.as_u8());
    let len200 = srsp200.payload[1] as usize;
    assert_eq!(
        len200, 100,
        "remaining 100 bytes from offset 200 of 300 B item"
    );
    assert_eq!(&srsp200.payload[2..2 + len200], &large_osal[200..300]);
}
