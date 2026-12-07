//! Clean-room, `#![no_std]` + `alloc` implementation of the Z-Stack 3.x.0
//! Monitor & Test (MT) / Zigbee Network Processor (ZNP) serial wire protocol.
//!
//! Designed for wire-level interoperability with stock Zigbee2MQTT
//! (`adapter: zstack`) and ZHA (`zigpy-znp`).

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

pub mod commands;
pub mod frame;
pub mod nv;
pub mod server;

pub use commands::{
    af_cmd, app_cnf_cmd, bdb_mode, bdb_notif_mode, gp_cmd, mt_cap, rpc_err, sapi_cmd, sys_cmd,
    util_cmd, zdo_cmd, AfDataConfirm, AfDataRequest, AfDataRequestExt, AfDataRequestExtRef,
    AfDataRequestRef, AfDataRequestSrcRtg, AfDataRequestSrcRtgRef, AfDeleteReq, AfIncomingMsg,
    AfIncomingMsgExt, AfIncomingMsgExtRef, AfIncomingMsgRef, AfInterPanCtlReq, AfRegisterReq,
    AppCnfBdbAddInstallCodeReq, AppCnfBdbCommissioningNotification, AppCnfBdbSetChannelReq,
    AppCnfBdbSetJoinUsesInstallCodeKeyReq, AppCnfBdbSetTcRequireKeyExchangeReq,
    AppCnfBdbStartCommissioningReq, CodecError, GpDataIndRef, InterPanCtlCmd,
    SapiReadConfigurationReq, SapiReadConfigurationRsp, SapiWriteConfigurationReq,
    SysGetExtAddrRsp, SysNvCreateReq, SysNvKeyReq, SysNvReadReq, SysNvReadRsp, SysNvUpdateReq,
    SysNvWriteReq, SysOsalNvDeleteReq, SysOsalNvItemInitReq, SysOsalNvLengthReq,
    SysOsalNvReadExtReq, SysOsalNvReadReq, SysOsalNvWriteExtReq, SysOsalNvWriteReq, SysPingRsp,
    SysResetInd, SysResetReq, SysSetExtAddrReq, SysSetTxPowerReq, SysStackTuneReq, SysVersionRsp,
    UtilAddrMgrExtAddrLookupReq, UtilAssocFindDeviceReq, UtilAssocFindDeviceRsp,
    UtilGetDeviceInfoRsp, UtilGetNvInfoRsp, UtilLedControlReq, ZdoDeviceState,
    ZdoEndDeviceAnnceInd, ZdoExtAddGroupReq, ZdoExtFindGroupReq, ZdoExtFindGroupRsp,
    ZdoExtNwkInfoRsp, ZdoExtRemoveGroupReq, ZdoLeaveInd, ZdoMgmtPermitJoinReq,
    ZdoMgmtPermitJoinRsp, ZdoMsgCbIncoming, ZdoMsgCbIncomingRef, ZdoMsgCbRegisterReq,
    ZdoPermitJoinInd, ZdoSrcRtgInd, ZdoStartupFromAppReq, ZdoStateChangeInd, ZdoTcDevInd,
    ZnpStatus,
};
pub use frame::{
    compute_fcs, FrameError, MtCmdType, MtFrame, MtFrameDecoder, MtFrameRef, MtSubsys,
    MAX_FRAME_LEN, MAX_PAYLOAD_LEN, MIN_FRAME_LEN, SOF,
};
pub use nv::{
    pack_key, InMemoryNvStore, NvStore, EX_ADDRMGR, EX_APS_KEY_DATA_TABLE, EX_BINDING_TABLE,
    EX_DEVICE_LIST, EX_LEGACY_ZNP, EX_NWK_SEC_MATERIAL_TABLE, EX_TCLK_IC_TABLE, EX_TCLK_TABLE,
    NV_ADDRMGR, NV_APS_LINK_KEY_TABLE, NV_APS_USE_EXT_PANID, NV_APS_USE_INSECURE_JOIN,
    NV_BDBNODEISONANETWORK, NV_BOOTCOUNTER, NV_CHANLIST, NV_DEVICE_LIST, NV_EXTADDR,
    NV_EXTENDED_PAN_ID, NV_LOGICAL_TYPE, NV_NIB, NV_NWKKEY, NV_NWK_ACTIVE_KEY_INFO,
    NV_NWK_ALTERN_KEY_INFO, NV_OSAL_SUB_ID, NV_PANID, NV_POLLRATE, NV_PRECFGKEY,
    NV_PRECFGKEYS_ENABLE, NV_SECURITY_LEVEL, NV_STARTUP_OPTION, NV_SYS_ID_OSAL, NV_SYS_ID_ZSTACK,
    NV_TCLK_SEED, NV_USE_DEFAULT_TCLK, NV_ZDO_DIRECT_CB, NV_ZNP_HAS_CONFIGURED_ZSTACK1,
    NV_ZNP_HAS_CONFIGURED_ZSTACK3,
};
pub use server::{
    AfEndpoint, AfSendRequest, AfSendRequestRef, ZnpAction, ZnpActionRef, ZnpOutput, ZnpServer,
};

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;

    /// Helper: wire-encode a frame, decode it byte-by-byte, then dispatch on `server`.
    fn wire_roundtrip(server: &mut ZnpServer<InMemoryNvStore>, req: MtFrame) -> ZnpOutput {
        let bytes = req.encode();
        let mut dec = MtFrameDecoder::new();
        let mut decoded = Vec::new();
        for b in bytes {
            if let Some(f) = dec.push_byte(b) {
                decoded.push(f);
            }
        }
        assert_eq!(decoded.len(), 1);
        server.handle_frame(&decoded[0])
    }

    #[test]
    fn full_z2m_zstack_startup_and_af_exchange() {
        let coord_ieee = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
        let mut server = ZnpServer::new(InMemoryNvStore::new(), coord_ieee);

        // 1. SYS_PING
        let out = wire_roundtrip(
            &mut server,
            MtFrame::sreq(MtSubsys::Sys, sys_cmd::PING, vec![]),
        );
        assert_eq!(out.responses.len(), 1);
        let ping = SysPingRsp::decode(&out.responses[0].payload).unwrap();
        assert_eq!(ping.capabilities, mt_cap::DEFAULT);

        // 2. SYS_VERSION -> Z-Stack 3.x.0 profile (2, 1, 2, 7, 1)
        let out = wire_roundtrip(
            &mut server,
            MtFrame::sreq(MtSubsys::Sys, sys_cmd::VERSION, vec![]),
        );
        let ver = SysVersionRsp::decode(&out.responses[0].payload).unwrap();
        assert_eq!(ver.transportrev, 2);
        assert_eq!(ver.product, 1);
        assert_eq!(ver.majorrel, 2);
        assert_eq!(ver.minorrel, 7);
        assert_eq!(ver.maintrel, 1);
        assert!(ver.revision.is_some());

        // 3. SYS_OSAL_NV_READ on NV_EXTADDR and NV_ZNP_HAS_CONFIGURED_ZSTACK3
        let out = wire_roundtrip(
            &mut server,
            SysOsalNvReadReq {
                id: NV_EXTADDR,
                offset: 0,
            }
            .to_frame(),
        );
        let nv_ext = SysNvReadRsp::decode(&out.responses[0].payload).unwrap();
        assert_eq!(nv_ext.status, ZnpStatus::Success.as_u8());
        assert_eq!(nv_ext.value, coord_ieee);

        let out = wire_roundtrip(
            &mut server,
            SysOsalNvReadReq {
                id: NV_ZNP_HAS_CONFIGURED_ZSTACK3,
                offset: 0,
            }
            .to_frame(),
        );
        let nv_cfg = SysNvReadRsp::decode(&out.responses[0].payload).unwrap();
        assert_eq!(nv_cfg.status, ZnpStatus::NvOperFailed.as_u8());

        // Initialize + write NV_ZNP_HAS_CONFIGURED_ZSTACK3 and NV_PRECFGKEY
        let out = wire_roundtrip(
            &mut server,
            SysOsalNvItemInitReq {
                id: NV_ZNP_HAS_CONFIGURED_ZSTACK3,
                item_len: 1,
                init_data: vec![0x55],
            }
            .to_frame(),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::NvItemUninit.as_u8()]
        );

        let net_key = [0x01u8; 16];
        let out = wire_roundtrip(
            &mut server,
            SysOsalNvWriteReq {
                id: NV_PRECFGKEY,
                offset: 0,
                value: net_key.to_vec(),
            }
            .to_frame(),
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

        // 4. AF_REGISTER endpoint 1 (HA profile 0x0104)
        let out = wire_roundtrip(
            &mut server,
            AfRegisterReq {
                endpoint: 1,
                app_prof_id: 0x0104,
                app_device_id: 0x0005,
                app_dev_ver: 0,
                latency_req: 0,
                in_clusters: vec![0x0000, 0x0006],
                out_clusters: vec![0x0019],
            }
            .to_frame(),
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert!(server.endpoints().contains_key(&1));

        // Duplicate endpoint registration returns DuplicateEntry
        let out = wire_roundtrip(
            &mut server,
            AfRegisterReq {
                endpoint: 1,
                app_prof_id: 0x0104,
                app_device_id: 0x0005,
                app_dev_ver: 0,
                latency_req: 0,
                in_clusters: vec![],
                out_clusters: vec![],
            }
            .to_frame(),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::DuplicateEntry.as_u8()]
        );

        // 5. APP_CNF_BDB_SET_CHANNEL (primary = channel 15)
        let ch15_mask = 1u32 << 15;
        let out = wire_roundtrip(
            &mut server,
            AppCnfBdbSetChannelReq {
                is_primary: true,
                channel_mask: ch15_mask,
            }
            .to_frame(),
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert_eq!(server.channel(), 15);

        // 6. APP_CNF_BDB_START_COMMISSIONING (NetworkFormation = 0x04)
        let out = wire_roundtrip(
            &mut server,
            AppCnfBdbStartCommissioningReq {
                mode: bdb_mode::NETWORK_FORMATION,
            }
            .to_frame(),
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert_eq!(
            out.actions,
            vec![ZnpAction::FormNetwork {
                channel_mask: ch15_mask,
                pan_id: server::DEFAULT_PAN_ID,
                extended_pan_id: coord_ieee,
                network_key: Some(zeroize::Zeroizing::new(net_key)),
            }]
        );

        // 7. Host finishes forming -> ZDO_STATE_CHANGE_IND(0x09) + BDB notification
        let formed_inds = server.set_network_formed(0x1A62, coord_ieee, 15);
        assert_eq!(formed_inds.len(), 2);
        let state_ind = ZdoStateChangeInd::decode(&formed_inds[0].payload).unwrap();
        assert_eq!(state_ind.state, ZdoDeviceState::ZbCoord.as_u8());
        let bdb_notif =
            AppCnfBdbCommissioningNotification::decode(&formed_inds[1].payload).unwrap();
        assert_eq!(bdb_notif.status, ZnpStatus::Success.as_u8());
        assert_eq!(bdb_notif.commissioning_mode, bdb_notif_mode::FORMATION);

        // Verify ZDO_EXT_NWK_INFO reflects formed network
        let out = wire_roundtrip(
            &mut server,
            MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_NWK_INFO, vec![]),
        );
        let nwk_info = ZdoExtNwkInfoRsp::decode(&out.responses[0].payload).unwrap();
        assert_eq!(nwk_info.short_addr, 0x0000);
        assert_eq!(nwk_info.dev_state, ZdoDeviceState::ZbCoord.as_u8());
        assert_eq!(nwk_info.pan_id, 0x1A62);
        assert_eq!(nwk_info.channel, 15);

        // 8. AF_DATA_REQUEST_EXT (ZCL OnOff Toggle to 0x1234 ep 1)
        let mut dst = [0u8; 8];
        dst[0..2].copy_from_slice(&0x1234u16.to_le_bytes());
        let out = wire_roundtrip(
            &mut server,
            AfDataRequestExt {
                dst_addr_mode: 0x02,
                dst_addr: dst,
                dst_endpoint: 1,
                dst_pan_id: 0x0000,
                src_endpoint: 1,
                cluster_id: 0x0006,
                trans_id: 42,
                options: 0x30,
                radius: 30,
                data: vec![0x01, 0x07, 0x02],
            }
            .to_frame(),
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert_eq!(out.actions.len(), 1);
        match &out.actions[0] {
            ZnpAction::SendAfData(req) => {
                assert_eq!(req.dst_short_addr(), 0x1234);
                assert_eq!(req.cluster_id, 0x0006);
                assert_eq!(req.trans_id, 42);
                assert_eq!(req.data, vec![0x01, 0x07, 0x02]);
            }
            other => panic!("unexpected action: {other:?}"),
        }

        // 9. AF_DATA_CONFIRM back to host
        let confirm_frame = server.build_af_data_confirm(ZnpStatus::Success.as_u8(), 1, 42);
        let confirm = AfDataConfirm::decode(&confirm_frame.payload).unwrap();
        assert_eq!(confirm.status, 0x00);
        assert_eq!(confirm.endpoint, 1);
        assert_eq!(confirm.trans_id, 42);

        // 10. AF_INCOMING_MSG back to host
        let incoming = AfIncomingMsg {
            group_id: 0x0000,
            cluster_id: 0x0006,
            src_addr: 0x1234,
            src_endpoint: 1,
            dst_endpoint: 1,
            was_broadcast: 0,
            link_quality: 180,
            security_use: 1,
            timestamp: 0x0001_0203,
            trans_seq_num: 7,
            data: vec![0x18, 0x07, 0x0B, 0x02, 0x00],
            mac_src_addr: Some(0x1234),
            msg_result_radius: Some(29),
        };
        let in_frame = server.build_af_incoming_msg(&incoming);
        let decoded_in = AfIncomingMsg::decode(&in_frame.payload).unwrap();
        assert_eq!(decoded_in, incoming);
    }

    #[test]
    fn extended_nv_crud_and_sapi_and_util() {
        let coord_ieee = [0xAA, 0xBB, 0xCC, 0xDD, 0x01, 0x02, 0x03, 0x04];
        let mut server = ZnpServer::new(InMemoryNvStore::new(), coord_ieee);

        // Extended NV create / write / length / read / update / delete
        let out = wire_roundtrip(
            &mut server,
            SysNvCreateReq {
                sys_id: NV_SYS_ID_ZSTACK,
                item_id: EX_TCLK_TABLE,
                sub_id: 0x0002,
                length: 16,
            }
            .to_frame(),
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

        let out = wire_roundtrip(
            &mut server,
            SysNvWriteReq {
                sys_id: NV_SYS_ID_ZSTACK,
                item_id: EX_TCLK_TABLE,
                sub_id: 0x0002,
                offset: 4,
                value: vec![0xDE, 0xAD, 0xBE, 0xEF],
            }
            .to_frame(),
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

        let out = wire_roundtrip(
            &mut server,
            SysNvKeyReq {
                sys_id: NV_SYS_ID_ZSTACK,
                item_id: EX_TCLK_TABLE,
                sub_id: 0x0002,
            }
            .to_frame(sys_cmd::NV_LENGTH),
        );
        assert_eq!(out.responses[0].payload, 16u32.to_le_bytes());

        let out = wire_roundtrip(
            &mut server,
            SysNvReadReq {
                sys_id: NV_SYS_ID_ZSTACK,
                item_id: EX_TCLK_TABLE,
                sub_id: 0x0002,
                offset: 4,
                len: 4,
            }
            .to_frame(),
        );
        let rd = SysNvReadRsp::decode(&out.responses[0].payload).unwrap();
        assert_eq!(rd.status, ZnpStatus::Success.as_u8());
        assert_eq!(rd.value, vec![0xDE, 0xAD, 0xBE, 0xEF]);

        // SAPI write & read configuration
        let out = wire_roundtrip(
            &mut server,
            SapiWriteConfigurationReq {
                config_id: NV_PANID as u8,
                value: 0xBEEFu16.to_le_bytes().to_vec(),
            }
            .to_frame(),
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert_eq!(server.pan_id(), 0xBEEF);

        let out = wire_roundtrip(
            &mut server,
            SapiReadConfigurationReq {
                config_id: NV_PANID as u8,
            }
            .to_frame(),
        );
        let sapi_rd = SapiReadConfigurationRsp::decode(&out.responses[0].payload).unwrap();
        assert_eq!(sapi_rd.status, ZnpStatus::Success.as_u8());
        assert_eq!(sapi_rd.value, 0xBEEFu16.to_le_bytes());

        // ZDO_TC_DEV_IND updates address manager for UTIL_ADDRMGR_EXT_ADDR_LOOKUP
        let dev_ieee = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
        let _ = server.build_zdo_tc_dev_ind(&ZdoTcDevInd {
            src_nwk_addr: 0x4567,
            ext_addr: dev_ieee,
            parent_addr: 0x0000,
        });

        let out = wire_roundtrip(
            &mut server,
            UtilAddrMgrExtAddrLookupReq { ext_addr: dev_ieee }.to_frame(),
        );
        assert_eq!(out.responses[0].payload, 0x4567u16.to_le_bytes());

        let out = wire_roundtrip(
            &mut server,
            MtFrame::sreq(MtSubsys::Util, util_cmd::GET_DEVICE_INFO, vec![]),
        );
        let dev_info = UtilGetDeviceInfoRsp::decode(&out.responses[0].payload).unwrap();
        assert_eq!(dev_info.ieee_addr, coord_ieee);
        assert_eq!(dev_info.assoc_devices, vec![0x4567]);
    }

    #[test]
    fn zdo_callbacks_permit_join_soft_reset_and_rpc_error() {
        let mut server = ZnpServer::new(InMemoryNvStore::new(), [0x55; 8]);

        // Register ZDO callback for Active_EP_rsp (0x8005)
        let out = wire_roundtrip(
            &mut server,
            ZdoMsgCbRegisterReq { cluster_id: 0x8005 }.to_frame(),
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

        let msg = ZdoMsgCbIncoming {
            src_addr: 0x2222,
            was_broadcast: 0,
            cluster_id: 0x8005,
            security_use: 0,
            seq_num: 3,
            mac_dst_addr: 0x0000,
            data: vec![0x00, 0x22, 0x22, 0x01, 0x01],
        };
        assert!(server.build_zdo_msg_cb_incoming(&msg).is_some());

        let unregistered = ZdoMsgCbIncoming {
            cluster_id: 0x8004,
            ..msg.clone()
        };
        assert!(server.build_zdo_msg_cb_incoming(&unregistered).is_none());

        // PermitJoin
        let out = wire_roundtrip(
            &mut server,
            ZdoMgmtPermitJoinReq {
                addr_mode: 0x0F,
                dst_addr: 0xFFFC,
                duration: 60,
                tc_significance: 0x01,
            }
            .to_frame(),
        );
        assert_eq!(
            out.actions,
            vec![ZnpAction::PermitJoin {
                addr_mode: 0x0F,
                dst_addr: 0xFFFC,
                duration: 60,
                tc_significance: 0x01,
            }]
        );

        // Unknown command returns RpcError SRSP (never hangs host)
        let out = wire_roundtrip(&mut server, MtFrame::sreq(MtSubsys::Sys, 0xEE, vec![]));
        assert_eq!(out.responses[0].subsys, MtSubsys::RpcError);
        assert_eq!(out.responses[0].cmd_type, MtCmdType::Srsp);
        assert_eq!(
            out.responses[0].payload,
            vec![rpc_err::COMMAND_ID_NOT_SUPPORTED, 0x21, 0xEE]
        );

        // Soft reset clears endpoints and emits SYS_RESET_IND + SoftReset action
        let out = wire_roundtrip(&mut server, SysResetReq { reset_type: 1 }.to_frame());
        assert_eq!(
            out.actions,
            vec![ZnpAction::SoftReset {
                reset_type: 1,
                clear_config: false,
                clear_state: false,
            }]
        );
        let reset_ind = SysResetInd::decode(&out.responses[0].payload).unwrap();
        assert_eq!(reset_ind.product, 1);
        assert_eq!(server.device_state(), ZdoDeviceState::Hold);
    }

    #[test]
    fn zero_alloc_ref_pipeline_and_external_addr_lookup() {
        // pack_key is pub const fn
        const PACKED: u64 = pack_key(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 0x0007);
        assert_eq!(
            PACKED,
            ((NV_SYS_ID_ZSTACK as u64) << 32) | ((EX_TCLK_TABLE as u64) << 16) | 7
        );

        let coord_ieee = [0xAA, 0xBB, 0xCC, 0xDD, 0x01, 0x02, 0x03, 0x04];
        let dev_ieee = [0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80];
        let dev_ieee_u64 = u64::from_le_bytes(dev_ieee);

        let mut server = ZnpServer::new(InMemoryNvStore::new(), coord_ieee);
        server.set_use_external_addr_mgr(true);
        server.register_device_addr(dev_ieee, 0x4567);

        // Without external lookup callback, addr_mgr was not populated so lookup returns 0xFFFE.
        let lookup_frame = UtilAddrMgrExtAddrLookupReq { ext_addr: dev_ieee }.to_frame();
        let mut rsp_short = 0u16;
        server.handle_frame_ref_with(
            lookup_frame.as_ref(),
            |rsp| {
                rsp_short = u16::from_le_bytes([rsp.payload[0], rsp.payload[1]]);
            },
            |_| panic!("unexpected action"),
        );
        assert_eq!(rsp_short, 0xFFFE);

        // With external lookup callback, both UTIL_ADDRMGR_EXT_ADDR_LOOKUP and
        // UTIL_ASSOC_GET_WITH_ADDRESS resolve via the callback.
        let ext_lookup = |ieee: u64| {
            if ieee == dev_ieee_u64 {
                Some(0x4567)
            } else {
                None
            }
        };
        server.handle_frame_ref_with_addr_lookup(
            lookup_frame.as_ref(),
            |rsp| {
                rsp_short = u16::from_le_bytes([rsp.payload[0], rsp.payload[1]]);
            },
            |_| panic!("unexpected action"),
            ext_lookup,
        );
        assert_eq!(rsp_short, 0x4567);

        let mut assoc_req_payload = [0u8; 10];
        assoc_req_payload[0..8].copy_from_slice(&dev_ieee);
        assoc_req_payload[8..10].copy_from_slice(&0xFFFEu16.to_le_bytes());
        let assoc_req = MtFrameRef::sreq(
            MtSubsys::Util,
            util_cmd::ASSOC_GET_WITH_ADDRESS,
            &assoc_req_payload,
        );
        let mut assoc_rsp = None;
        server.handle_frame_ref_with_addr_lookup(
            assoc_req,
            |rsp| {
                assert_eq!(rsp.cmd1, util_cmd::ASSOC_GET_WITH_ADDRESS);
                assoc_rsp = Some(UtilAssocFindDeviceRsp::decode(rsp.payload).unwrap());
            },
            |_| panic!("unexpected action"),
            ext_lookup,
        );
        let assoc_rsp = assoc_rsp.expect("assoc response");
        assert_eq!(assoc_rsp.short_addr, 0x4567);
        assert_eq!(assoc_rsp.addr_idx, 0);

        // has_zdo_callback exact and wildcard
        assert!(!server.has_zdo_callback(0x8005));
        let reg_cb = ZdoMsgCbRegisterReq { cluster_id: 0x8005 }.to_frame();
        server.handle_frame_ref_with(reg_cb.as_ref(), |_| {}, |_| {});
        assert!(server.has_zdo_callback(0x8005));
        assert!(!server.has_zdo_callback(0x8004));
        let reg_wild = ZdoMsgCbRegisterReq { cluster_id: 0xFFFF }.to_frame();
        server.handle_frame_ref_with(reg_wild.as_ref(), |_| {}, |_| {});
        assert!(server.has_zdo_callback(0x8004));

        // AF_DATA_REQUEST_SRC_RTG borrowed dispatch + AfSendRequestRef
        let src_rtg = AfDataRequestSrcRtg {
            dst_addr: 0x2222,
            dst_endpoint: 1,
            src_endpoint: 1,
            cluster_id: 0x0006,
            trans_id: 9,
            options: 0x30,
            radius: 15,
            relay_list: vec![0x1111, 0x1112],
            data: vec![0x01, 0x02, 0x03],
        }
        .to_frame();
        let mut got_action = None;
        server.handle_frame_ref_with(
            src_rtg.as_ref(),
            |rsp| assert_eq!(rsp.payload, &[ZnpStatus::Success.as_u8()]),
            |act| {
                if let ZnpActionRef::SendAfData(req) = act {
                    assert_eq!(req.dst_short_addr(), 0x2222);
                    assert_eq!(req.relay_list, &[0x1111, 0x1112]);
                    assert_eq!(req.data, &[0x01, 0x02, 0x03]);
                }
                got_action = Some(act.to_owned());
            },
        );
        assert!(matches!(got_action, Some(ZnpAction::SendAfData(_))));

        // Borrowed encode views match owned to_frame() byte-for-byte
        let af_in = AfIncomingMsg {
            group_id: 0,
            cluster_id: 0x0006,
            src_addr: 0x1234,
            src_endpoint: 1,
            dst_endpoint: 1,
            was_broadcast: 0,
            link_quality: 200,
            security_use: 1,
            timestamp: 0x1122_3344,
            trans_seq_num: 5,
            data: vec![0x18, 0x05, 0x0A],
            mac_src_addr: Some(0x1234),
            msg_result_radius: Some(30),
        };
        let mut stack_buf = [0u8; MAX_PAYLOAD_LEN];
        let n = af_in.as_ref().encode_payload_into(&mut stack_buf).unwrap();
        assert_eq!(&stack_buf[..n], af_in.to_frame().payload.as_slice());

        let zdo_in = ZdoMsgCbIncoming {
            src_addr: 0x2222,
            was_broadcast: 0,
            cluster_id: 0x8005,
            security_use: 0,
            seq_num: 7,
            mac_dst_addr: 0x0000,
            data: vec![0x00, 0x22, 0x22, 0x01, 0x01],
        };
        let n = zdo_in.as_ref().encode_payload_into(&mut stack_buf).unwrap();
        assert_eq!(&stack_buf[..n], zdo_in.to_frame().payload.as_slice());

        // Error paths on encode_payload_into
        let mut tiny = [0u8; 4];
        assert!(matches!(
            af_in.as_ref().encode_payload_into(&mut tiny),
            Err(FrameError::BufferTooSmall { .. })
        ));
        assert!(matches!(
            zdo_in.as_ref().encode_payload_into(&mut tiny),
            Err(FrameError::BufferTooSmall { .. })
        ));
    }
}
