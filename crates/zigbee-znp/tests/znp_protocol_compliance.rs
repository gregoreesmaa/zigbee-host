//! Comprehensive ZNP Monitor & Test (MT) protocol compliance, framing torture,
//! and boundary test suite for `zigbee-znp`.

use zigbee_znp::server::{DEFAULT_CHANNEL, DEFAULT_PAN_ID, DEFAULT_SECURITY_LEVEL};
use zigbee_znp::{
    af_cmd, app_cnf_cmd, bdb_mode, compute_fcs, gp_cmd, mt_cap, rpc_err, sapi_cmd, sys_cmd,
    util_cmd, zdo_cmd, AfDataConfirm, AfDataRequest, AfDataRequestExt, AfDataRequestSrcRtg,
    AfDeleteReq, AfIncomingMsg, AfIncomingMsgExt, AfIncomingMsgExtRef, AfInterPanCtlReq,
    AfRegisterReq, AppCnfBdbAddInstallCodeReq, AppCnfBdbCommissioningNotification,
    AppCnfBdbSetChannelReq, AppCnfBdbSetJoinUsesInstallCodeKeyReq,
    AppCnfBdbSetTcRequireKeyExchangeReq, AppCnfBdbStartCommissioningReq, FrameError, GpDataIndRef,
    InMemoryNvStore, InterPanCtlCmd, MtCmdType, MtFrame, MtFrameDecoder, MtSubsys, NvStore,
    SapiReadConfigurationReq, SapiReadConfigurationRsp, SapiWriteConfigurationReq,
    SysGetExtAddrRsp, SysNvCreateReq, SysNvKeyReq, SysNvReadReq, SysNvReadRsp, SysNvUpdateReq,
    SysNvWriteReq, SysOsalNvDeleteReq, SysOsalNvItemInitReq, SysOsalNvLengthReq,
    SysOsalNvReadExtReq, SysOsalNvReadReq, SysOsalNvWriteExtReq, SysOsalNvWriteReq, SysPingRsp,
    SysResetInd, SysResetReq, SysSetExtAddrReq, SysSetTxPowerReq, SysStackTuneReq, SysVersionRsp,
    UtilAddrMgrExtAddrLookupReq, UtilAssocFindDeviceReq, UtilAssocFindDeviceRsp,
    UtilGetDeviceInfoRsp, UtilGetNvInfoRsp, UtilLedControlReq, ZdoDeviceState,
    ZdoEndDeviceAnnceInd, ZdoExtAddGroupReq, ZdoExtFindGroupReq, ZdoExtFindGroupRsp,
    ZdoExtNwkInfoRsp, ZdoExtRemoveGroupReq, ZdoLeaveInd, ZdoMgmtPermitJoinReq,
    ZdoMgmtPermitJoinRsp, ZdoMsgCbIncoming, ZdoMsgCbRegisterReq, ZdoPermitJoinInd, ZdoSrcRtgInd,
    ZdoStartupFromAppReq, ZdoStateChangeInd, ZdoTcDevInd, ZnpAction, ZnpOutput, ZnpServer,
    ZnpStatus, EX_ADDRMGR, EX_APS_KEY_DATA_TABLE, EX_DEVICE_LIST, EX_LEGACY_ZNP,
    EX_NWK_SEC_MATERIAL_TABLE, EX_TCLK_IC_TABLE, EX_TCLK_TABLE, MAX_FRAME_LEN, MAX_PAYLOAD_LEN,
    MIN_FRAME_LEN, NV_BDBNODEISONANETWORK, NV_CHANLIST, NV_EXTADDR, NV_EXTENDED_PAN_ID, NV_NIB,
    NV_NWKKEY, NV_NWK_ACTIVE_KEY_INFO, NV_NWK_ALTERN_KEY_INFO, NV_OSAL_SUB_ID, NV_PANID,
    NV_PRECFGKEY, NV_SECURITY_LEVEL, NV_STARTUP_OPTION, NV_SYS_ID_OSAL, NV_SYS_ID_ZSTACK,
    NV_ZNP_HAS_CONFIGURED_ZSTACK3, SOF,
};

/// Wire-encode a request frame, decode it byte-by-byte, dispatch on `server`,
/// and verify every outgoing response frame also survives full wire encode/decode.
fn wire_dispatch(server: &mut ZnpServer<InMemoryNvStore>, req: MtFrame) -> ZnpOutput {
    let raw = req.try_encode().expect("request frame must be valid");
    let mut dec = MtFrameDecoder::new();
    let mut decoded_reqs = Vec::new();
    for b in raw {
        if let Some(f) = dec.push_byte(b) {
            decoded_reqs.push(f);
        }
    }
    assert_eq!(decoded_reqs, vec![req]);
    assert_eq!(dec.bad_fcs_count(), 0);
    assert_eq!(dec.resync_count(), 0);

    let out = server.handle_frame(&decoded_reqs[0]);

    // Round-trip every response frame through wire encoding/decoding as well.
    let mut rsp_dec = MtFrameDecoder::new();
    let mut wire_rsps = Vec::with_capacity(out.responses.len());
    for rsp in &out.responses {
        let encoded = rsp.try_encode().expect("response frame must be valid");
        let parsed = rsp_dec.feed(&encoded);
        assert_eq!(parsed.len(), 1);
        wire_rsps.push(parsed.into_iter().next().unwrap());
    }
    assert_eq!(wire_rsps, out.responses);
    assert_eq!(rsp_dec.bad_fcs_count(), 0);
    assert_eq!(rsp_dec.resync_count(), 0);

    ZnpOutput {
        responses: wire_rsps,
        actions: out.actions,
    }
}

fn new_server() -> ZnpServer<InMemoryNvStore> {
    ZnpServer::new(
        InMemoryNvStore::new(),
        [0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF],
    )
}

// ===========================================================================
// 1. MtFrameDecoder Torture & Framing Boundary Tests
// ===========================================================================

#[test]
fn decoder_byte_by_byte_fragmented_feeds() {
    let frames = vec![
        MtFrame::sreq(MtSubsys::Sys, sys_cmd::PING, vec![]),
        MtFrame::srsp(MtSubsys::Sys, sys_cmd::VERSION, vec![2, 1, 2, 7, 1]),
        MtFrame::areq(MtSubsys::Af, af_cmd::DATA_CONFIRM, vec![0x00, 0x01, 0x42]),
        MtFrame::new(
            MtCmdType::Poll,
            MtSubsys::Util,
            0x00,
            vec![0xFE, 0x00, 0xFE, 0xFF],
        ),
    ];

    let mut dec = MtFrameDecoder::new();
    let mut got = Vec::new();
    for frame in &frames {
        let wire = frame.try_encode().unwrap();
        for (i, &b) in wire.iter().enumerate() {
            let res = dec.push_byte(b);
            if i + 1 < wire.len() {
                assert!(res.is_none(), "unexpected early frame at byte {i}");
            } else {
                got.push(res.expect("frame should complete on final FCS byte"));
            }
        }
    }

    assert_eq!(got, frames);
    assert_eq!(dec.bad_fcs_count(), 0);
    assert_eq!(dec.resync_count(), 0);
}

#[test]
fn decoder_twenty_back_to_back_frames_in_one_slice() {
    let subsys_cycle = [
        MtSubsys::Sys,
        MtSubsys::Af,
        MtSubsys::Zdo,
        MtSubsys::Sapi,
        MtSubsys::Util,
        MtSubsys::AppCnf,
    ];
    let cmd_type_cycle = [
        MtCmdType::Poll,
        MtCmdType::Sreq,
        MtCmdType::Areq,
        MtCmdType::Srsp,
    ];

    let mut expected = Vec::with_capacity(20);
    let mut stream = Vec::new();
    for i in 0..20usize {
        let payload_len = (i * 13) % (MAX_PAYLOAD_LEN + 1);
        let payload: Vec<u8> = (0..payload_len)
            .map(|j| ((i * 31 + j * 17) & 0xFF) as u8)
            .collect();
        let frame = MtFrame::new(
            cmd_type_cycle[i % cmd_type_cycle.len()],
            subsys_cycle[i % subsys_cycle.len()],
            (i as u8).wrapping_mul(7),
            payload,
        );
        stream.extend_from_slice(&frame.try_encode().unwrap());
        expected.push(frame);
    }

    let mut dec = MtFrameDecoder::new();
    let decoded = dec.feed(&stream);
    assert_eq!(decoded.len(), 20);
    assert_eq!(decoded, expected);
    assert_eq!(dec.bad_fcs_count(), 0);
    assert_eq!(dec.resync_count(), 0);
}

#[test]
fn decoder_garbage_prefix_and_invalid_cmd0_resync_to_valid_frame() {
    let valid = MtFrame::sreq(MtSubsys::Sys, sys_cmd::VERSION, vec![]);
    let mut stream = Vec::new();
    // Random leading noise without SOF
    stream.extend_from_slice(&[0x00, 0x11, 0x55, 0xAA, 0x7F, 0xFD, 0xFF]);
    // Repeated SOF bytes followed by invalid CMD0 types (top 3 bits 0x80..=0xE0)
    stream.extend_from_slice(&[SOF, SOF, 0x02, 0x81, 0x00, 0x11, 0x22]);
    stream.extend_from_slice(&[SOF, 0x00, 0xA1, 0x01, 0xA0]);
    stream.extend_from_slice(&[SOF, 0x00, 0xC1, 0x01, 0xC0]);
    stream.extend_from_slice(&[SOF, 0x00, 0xE1, 0x01, 0xE0]);
    // Followed by a valid frame
    stream.extend_from_slice(&valid.try_encode().unwrap());

    let mut dec = MtFrameDecoder::new();
    let decoded = dec.feed(&stream);
    assert_eq!(decoded, vec![valid]);
    assert!(dec.resync_count() >= 5);
}

#[test]
fn decoder_corrupted_fcs_with_embedded_sof_resyncs_to_embedded_and_next_frames() {
    // Case A: A corrupted outer frame whose payload embeds a complete valid frame
    // starting with 0xFE (SOF), followed by another valid frame.
    let inner_valid = MtFrame::srsp(MtSubsys::Sys, sys_cmd::PING, vec![0x79, 0x02]);
    let trailing_valid = MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_NWK_INFO, vec![]);
    let inner_wire = inner_valid.try_encode().unwrap();

    // Craft an outer frame whose payload contains [0x11, 0x22, <inner_wire>, 0x33]
    // and intentionally corrupt its FCS so the decoder must resync on the embedded 0xFE.
    let mut outer_payload = vec![0x11, 0x22];
    outer_payload.extend_from_slice(&inner_wire);
    outer_payload.push(0x33);
    let mut corrupted_outer = MtFrame::sreq(MtSubsys::Af, af_cmd::DATA_REQUEST, outer_payload)
        .try_encode()
        .unwrap();
    *corrupted_outer.last_mut().unwrap() ^= 0x01;

    let mut stream = Vec::new();
    stream.extend_from_slice(&corrupted_outer);
    stream.extend_from_slice(&trailing_valid.try_encode().unwrap());

    let mut dec = MtFrameDecoder::new();
    let decoded = dec.feed(&stream);
    assert_eq!(decoded, vec![inner_valid, trailing_valid]);
    assert_eq!(dec.bad_fcs_count(), 1);
    assert!(dec.resync_count() >= 1);

    // Case B: A corrupted frame with stray 0xFE inside payload (not a valid frame),
    // immediately followed by a valid frame.
    let next_valid = MtFrame::areq(MtSubsys::Zdo, zdo_cmd::PERMIT_JOIN_IND, vec![0x3C]);
    let mut bad_with_sof = MtFrame::sreq(MtSubsys::Sys, 0x05, vec![0x01, SOF, 0x02, 0x21])
        .try_encode()
        .unwrap();
    *bad_with_sof.last_mut().unwrap() ^= 0xFF;

    let mut stream_b = Vec::new();
    stream_b.extend_from_slice(&bad_with_sof);
    stream_b.extend_from_slice(&next_valid.try_encode().unwrap());

    let mut dec_b = MtFrameDecoder::new();
    let decoded_b = dec_b.feed(&stream_b);
    assert_eq!(decoded_b, vec![next_valid]);
    assert!(dec_b.bad_fcs_count() >= 1);
    assert!(dec_b.resync_count() >= 1);
}

#[test]
fn decoder_zero_byte_and_max_250_byte_payload_boundaries() {
    // 0-byte payload
    let zero_frame = MtFrame::sreq(MtSubsys::Sys, sys_cmd::PING, vec![]);
    assert_eq!(zero_frame.encoded_len(), MIN_FRAME_LEN);
    let zero_wire = zero_frame.try_encode().unwrap();
    assert_eq!(zero_wire.len(), MIN_FRAME_LEN);
    assert_eq!(zero_wire[0], SOF);
    assert_eq!(zero_wire[1], 0);
    assert_eq!(
        zero_wire[4],
        compute_fcs(0, zero_frame.cmd0(), sys_cmd::PING, &[])
    );

    // Max 250-byte payload (containing SOF bytes inside payload)
    let max_payload: Vec<u8> = (0..MAX_PAYLOAD_LEN)
        .map(|i| {
            if i % 17 == 0 {
                SOF
            } else {
                (i as u8).wrapping_mul(5)
            }
        })
        .collect();
    let max_frame = MtFrame::areq(MtSubsys::Af, af_cmd::INCOMING_MSG, max_payload);
    assert_eq!(max_frame.encoded_len(), MAX_FRAME_LEN);

    let mut stack_buf = [0u8; MAX_FRAME_LEN];
    let written = max_frame.encode_into(&mut stack_buf).unwrap();
    assert_eq!(written, MAX_FRAME_LEN);
    assert_eq!(
        max_frame.encode_into(&mut stack_buf[..MAX_FRAME_LEN - 1]),
        Err(FrameError::BufferTooSmall {
            required: MAX_FRAME_LEN,
            available: MAX_FRAME_LEN - 1,
        })
    );

    let mut dec = MtFrameDecoder::new();
    let mut combined = Vec::with_capacity(MIN_FRAME_LEN + MAX_FRAME_LEN);
    combined.extend_from_slice(&zero_wire);
    combined.extend_from_slice(&stack_buf);

    let decoded = dec.feed(&combined);
    assert_eq!(decoded, vec![zero_frame, max_frame]);
    assert_eq!(dec.bad_fcs_count(), 0);
    assert_eq!(dec.resync_count(), 0);
}

#[test]
fn decoder_rejects_oversized_lengths_251_through_255_without_panicking() {
    // Wire-level rejection for len = 251..=255
    for bad_len in 251u8..=255u8 {
        let valid = MtFrame::sreq(MtSubsys::Sys, sys_cmd::PING, vec![]);
        let mut stream = Vec::new();
        if bad_len == SOF {
            // SOF followed by 0xFE (254) treats the second 0xFE as a fresh SOF;
            // feeding the valid frame's body (without SOF) or a full valid frame recovers cleanly.
            stream.push(SOF);
            stream.push(bad_len);
            // Send a valid frame right after (its leading 0xFE triggers one more resync-as-SOF)
            stream.extend_from_slice(&valid.try_encode().unwrap());
        } else {
            stream.push(SOF);
            stream.push(bad_len);
            stream.extend_from_slice(&[0x21, 0x01, 0xAA, 0xBB]);
            stream.extend_from_slice(&valid.try_encode().unwrap());
        }

        let mut dec = MtFrameDecoder::new();
        let decoded = dec.feed(&stream);
        assert_eq!(
            decoded,
            vec![valid],
            "failed to recover after oversized len={bad_len}"
        );
        assert!(
            dec.resync_count() >= 1,
            "expected resync for oversized len={bad_len}"
        );
    }

    // Encoder-level rejection & non-panicking fallback for payloads > 250
    for oversized_len in 251usize..=255usize {
        let frame = MtFrame::sreq(
            MtSubsys::Af,
            af_cmd::DATA_REQUEST,
            vec![0x5A; oversized_len],
        );
        assert_eq!(
            frame.try_encode(),
            Err(FrameError::PayloadTooLong(oversized_len))
        );
        let mut buf = [0u8; 300];
        assert_eq!(
            frame.encode_into(&mut buf),
            Err(FrameError::PayloadTooLong(oversized_len))
        );
        // Infallible `encode()` truncates cleanly to MAX_PAYLOAD_LEN without panicking.
        let truncated = frame.encode();
        assert_eq!(truncated.len(), MAX_FRAME_LEN);
        assert_eq!(truncated[1], MAX_PAYLOAD_LEN as u8);
    }
}

#[test]
fn decoder_deterministic_fuzz_and_mid_frame_reset() {
    // Deterministic xorshift32 noise interleaved with known valid frames.
    let mut seed: u32 = 0xC0DE_CAFE;
    let mut next_u8 = || -> u8 {
        seed ^= seed << 13;
        seed ^= seed >> 17;
        seed ^= seed << 5;
        (seed & 0xFF) as u8
    };

    let mut dec = MtFrameDecoder::new();
    // Feed 2,000 pseudo-random bytes; must never panic.
    let noise: Vec<u8> = (0..2000).map(|_| next_u8()).collect();
    let _ = dec.feed(&noise);

    // Reset mid-frame and confirm clean recovery on the very next valid frame.
    dec.reset();
    let partial = MtFrame::sreq(MtSubsys::Sys, sys_cmd::OSAL_NV_WRITE, vec![1, 2, 3, 4, 5])
        .try_encode()
        .unwrap();
    assert!(dec.feed(&partial[..4]).is_empty());
    dec.reset();

    let clean = MtFrame::sreq(MtSubsys::Util, util_cmd::GET_NV_INFO, vec![]);
    assert_eq!(dec.feed(&clean.try_encode().unwrap()), vec![clean]);
}

// ===========================================================================
// 2. Complete Subsystem Round-Trip Coverage
// ===========================================================================

#[test]
fn sys_ping_version_extaddr_txpower_and_reset_roundtrip() {
    let mut server = new_server();
    let initial_ieee = server.ieee_addr();

    // SYS_PING
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Sys, sys_cmd::PING, vec![]),
    );
    assert_eq!(out.responses.len(), 1);
    let ping = SysPingRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(ping.capabilities, mt_cap::DEFAULT);

    // SYS_VERSION (default Z-Stack 3.x.0 profile)
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Sys, sys_cmd::VERSION, vec![]),
    );
    let ver = SysVersionRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(ver, SysVersionRsp::zstack_3x0_default());

    // Custom SYS_VERSION without optional 32-bit revision
    let custom_ver = SysVersionRsp {
        transportrev: 2,
        product: 1,
        majorrel: 2,
        minorrel: 7,
        maintrel: 2,
        revision: None,
    };
    server.set_version(custom_ver);
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Sys, sys_cmd::VERSION, vec![]),
    );
    assert_eq!(
        SysVersionRsp::decode(&out.responses[0].payload).unwrap(),
        custom_ver
    );

    // SYS_GET_EXTADDR
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Sys, sys_cmd::GET_EXTADDR, vec![]),
    );
    let got_ext = SysGetExtAddrRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(got_ext.ext_addr, initial_ieee);

    // SYS_SET_EXTADDR (valid + truncated invalid)
    let new_ieee = [0xDE, 0xAD, 0xBE, 0xEF, 0x10, 0x20, 0x30, 0x40];
    let out = wire_dispatch(
        &mut server,
        SysSetExtAddrReq { ext_addr: new_ieee }.to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(server.ieee_addr(), new_ieee);
    assert_eq!(
        server.nv().get_osal(NV_EXTADDR).as_deref(),
        Some(&new_ieee[..])
    );

    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Sys, sys_cmd::SET_EXTADDR, vec![0x01, 0x02]),
    );
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );

    // SYS_SET_TX_POWER (positive and negative dBm) -> returns ZnpStatus::Success (0x00)
    for dbm in [20i8, 0i8, -12i8] {
        let out = wire_dispatch(&mut server, SysSetTxPowerReq { tx_power: dbm }.to_frame());
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert_eq!(out.actions, vec![ZnpAction::SetTxPower { dbm }]);
        assert_eq!(server.tx_power(), dbm);
    }

    // Seed an endpoint, ZDO callback, formed network, and NV_STARTUP_OPTION clear bits
    let _ = wire_dispatch(
        &mut server,
        AfRegisterReq {
            endpoint: 1,
            app_prof_id: 0x0104,
            app_device_id: 0x0005,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![0x0000],
            out_clusters: vec![],
        }
        .to_frame(),
    );
    let _ = wire_dispatch(
        &mut server,
        ZdoMsgCbRegisterReq { cluster_id: 0x8005 }.to_frame(),
    );
    let _ = server.set_network_formed(0x4321, new_ieee, 20);
    server.nv_mut().set_osal(NV_STARTUP_OPTION, &[0x03]);

    // SYS_RESET_REQ (soft reset = 1)
    let out = wire_dispatch(&mut server, SysResetReq { reset_type: 1 }.to_frame());
    assert_eq!(
        out.actions,
        vec![ZnpAction::SoftReset {
            reset_type: 1,
            clear_config: true,
            clear_state: true,
        }]
    );
    let ind = SysResetInd::decode(&out.responses[0].payload).unwrap();
    assert_eq!(ind.reason, 0x01);
    assert_eq!(ind.product, custom_ver.product);
    assert_eq!(ind.majorrel, custom_ver.majorrel);
    assert_eq!(server.device_state(), ZdoDeviceState::Hold);
    assert!(server.endpoints().is_empty());
    assert!(server.zdo_callbacks().is_empty());
    assert_eq!(server.nv().get_osal(NV_BDBNODEISONANETWORK), None);
    assert_eq!(
        server.nv().get_osal(NV_STARTUP_OPTION).as_deref(),
        Some(&[0x00][..])
    );

    // SYS_RESET_REQ (hard reset = 0)
    let out = wire_dispatch(&mut server, SysResetReq { reset_type: 0 }.to_frame());
    assert_eq!(
        out.actions,
        vec![ZnpAction::SoftReset {
            reset_type: 0,
            clear_config: false,
            clear_state: false,
        }]
    );
    let ind = SysResetInd::decode(&out.responses[0].payload).unwrap();
    assert_eq!(ind.reason, 0x00);
}

#[test]
fn sys_legacy_osal_nv_crud_and_ext_roundtrip() {
    let mut server = new_server();
    let item_id: u16 = 0x0401;

    // Missing item: length = 0, read = NvOperFailed, delete = NvOperFailed
    let out = wire_dispatch(&mut server, SysOsalNvLengthReq { id: item_id }.to_frame());
    assert_eq!(out.responses[0].payload, 0u16.to_le_bytes());

    let out = wire_dispatch(
        &mut server,
        SysOsalNvReadReq {
            id: item_id,
            offset: 0,
        }
        .to_frame(),
    );
    let rd = SysNvReadRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(rd.status, ZnpStatus::NvOperFailed.as_u8());
    assert!(rd.value.is_empty());

    let out = wire_dispatch(
        &mut server,
        SysOsalNvDeleteReq {
            id: item_id,
            item_len: 8,
        }
        .to_frame(),
    );
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::NvItemUninit.as_u8()]
    );

    // Init creates item zero-padded to item_len and returns NvItemUninit
    let out = wire_dispatch(
        &mut server,
        SysOsalNvItemInitReq {
            id: item_id,
            item_len: 8,
            init_data: vec![0xAA, 0xBB],
        }
        .to_frame(),
    );
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::NvItemUninit.as_u8()]
    );

    // Second init on existing item returns Success without clobbering data
    let out = wire_dispatch(
        &mut server,
        SysOsalNvItemInitReq {
            id: item_id,
            item_len: 8,
            init_data: vec![0x11, 0x22],
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

    // Length & read verify zero-padded init
    let out = wire_dispatch(&mut server, SysOsalNvLengthReq { id: item_id }.to_frame());
    assert_eq!(out.responses[0].payload, 8u16.to_le_bytes());

    let out = wire_dispatch(
        &mut server,
        SysOsalNvReadReq {
            id: item_id,
            offset: 0,
        }
        .to_frame(),
    );
    let rd = SysNvReadRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(rd.status, ZnpStatus::Success.as_u8());
    assert_eq!(rd.value, vec![0xAA, 0xBB, 0, 0, 0, 0, 0, 0]);

    // Write at non-zero offset
    let out = wire_dispatch(
        &mut server,
        SysOsalNvWriteReq {
            id: item_id,
            offset: 2,
            value: vec![0xCC, 0xDD, 0xEE],
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

    let out = wire_dispatch(
        &mut server,
        SysOsalNvReadReq {
            id: item_id,
            offset: 1,
        }
        .to_frame(),
    );
    let rd = SysNvReadRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(rd.status, ZnpStatus::Success.as_u8());
    assert_eq!(rd.value, vec![0xBB, 0xCC, 0xDD, 0xEE, 0, 0, 0]);

    // Out-of-bounds offset returns InvalidParam
    let out = wire_dispatch(
        &mut server,
        SysOsalNvReadReq {
            id: item_id,
            offset: 9,
        }
        .to_frame(),
    );
    let rd = SysNvReadRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(rd.status, ZnpStatus::InvalidParam.as_u8());

    // ReadExt / WriteExt with 16-bit offset > 255
    let ext_item_id: u16 = 0x0402;
    let out = wire_dispatch(
        &mut server,
        SysOsalNvWriteExtReq {
            id: ext_item_id,
            offset: 260,
            value: vec![0x12, 0x34, 0x56, 0x78],
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

    let out = wire_dispatch(
        &mut server,
        SysOsalNvLengthReq { id: ext_item_id }.to_frame(),
    );
    assert_eq!(out.responses[0].payload, 264u16.to_le_bytes());

    let out = wire_dispatch(
        &mut server,
        SysOsalNvReadExtReq {
            id: ext_item_id,
            offset: 260,
        }
        .to_frame(),
    );
    let rd = SysNvReadRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(rd.status, ZnpStatus::Success.as_u8());
    assert_eq!(rd.value, vec![0x12, 0x34, 0x56, 0x78]);

    // ReadExt from offset 0 caps at 248 bytes so response fits in an MT frame
    let out = wire_dispatch(
        &mut server,
        SysOsalNvReadExtReq {
            id: ext_item_id,
            offset: 0,
        }
        .to_frame(),
    );
    let rd = SysNvReadRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(rd.status, ZnpStatus::Success.as_u8());
    assert_eq!(rd.value.len(), 248);

    // Delete item and confirm removal
    let out = wire_dispatch(
        &mut server,
        SysOsalNvDeleteReq {
            id: item_id,
            item_len: 8,
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

    let out = wire_dispatch(&mut server, SysOsalNvLengthReq { id: item_id }.to_frame());
    assert_eq!(out.responses[0].payload, 0u16.to_le_bytes());
}

#[test]
fn sys_extended_nv_create_length_read_write_update_delete_roundtrip() {
    let mut server = new_server();
    let key = SysNvKeyReq {
        sys_id: NV_SYS_ID_ZSTACK,
        item_id: EX_TCLK_TABLE,
        sub_id: 0x0020,
    };

    // Create 20-byte entry -> Success; duplicate create -> Failure
    let out = wire_dispatch(
        &mut server,
        SysNvCreateReq {
            sys_id: key.sys_id,
            item_id: key.item_id,
            sub_id: key.sub_id,
            length: 20,
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

    let out = wire_dispatch(
        &mut server,
        SysNvCreateReq {
            sys_id: key.sys_id,
            item_id: key.item_id,
            sub_id: key.sub_id,
            length: 20,
        }
        .to_frame(),
    );
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::NvOperFailed.as_u8()]
    );

    // Length == 20 (u32 LE)
    let out = wire_dispatch(&mut server, key.to_frame(sys_cmd::NV_LENGTH));
    assert_eq!(out.responses[0].payload, 20u32.to_le_bytes());

    // Write at offset 6
    let out = wire_dispatch(
        &mut server,
        SysNvWriteReq {
            sys_id: key.sys_id,
            item_id: key.item_id,
            sub_id: key.sub_id,
            offset: 6,
            value: vec![0xDE, 0xAD, 0xBE, 0xEF],
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

    // Read 6 bytes from offset 5 -> [0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0x00]
    let out = wire_dispatch(
        &mut server,
        SysNvReadReq {
            sys_id: key.sys_id,
            item_id: key.item_id,
            sub_id: key.sub_id,
            offset: 5,
            len: 6,
        }
        .to_frame(),
    );
    let rd = SysNvReadRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(rd.status, ZnpStatus::Success.as_u8());
    assert_eq!(rd.value, vec![0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0x00]);

    // Update replaces entire value and length
    let replacement = vec![0x11, 0x22, 0x33];
    let out = wire_dispatch(
        &mut server,
        SysNvUpdateReq {
            sys_id: key.sys_id,
            item_id: key.item_id,
            sub_id: key.sub_id,
            value: replacement.clone(),
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

    let out = wire_dispatch(&mut server, key.to_frame(sys_cmd::NV_LENGTH));
    assert_eq!(out.responses[0].payload, 3u32.to_le_bytes());

    let out = wire_dispatch(
        &mut server,
        SysNvReadReq {
            sys_id: key.sys_id,
            item_id: key.item_id,
            sub_id: key.sub_id,
            offset: 0,
            len: 10,
        }
        .to_frame(),
    );
    let rd = SysNvReadRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(rd.status, ZnpStatus::Success.as_u8());
    assert_eq!(rd.value, replacement);

    // Delete -> Success, second delete -> NvOperFailed, length -> 0
    let out = wire_dispatch(&mut server, key.to_frame(sys_cmd::NV_DELETE));
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

    let out = wire_dispatch(&mut server, key.to_frame(sys_cmd::NV_DELETE));
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::NvOperFailed.as_u8()]
    );

    let out = wire_dispatch(&mut server, key.to_frame(sys_cmd::NV_LENGTH));
    assert_eq!(out.responses[0].payload, 0u32.to_le_bytes());
}

#[test]
fn sapi_read_and_write_configuration_roundtrip() {
    let mut server = new_server();

    // Missing config returns NvOperFailed
    let out = wire_dispatch(
        &mut server,
        SapiReadConfigurationReq { config_id: 0xAA }.to_frame(),
    );
    let rsp = SapiReadConfigurationRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(rsp.status, ZnpStatus::NvOperFailed.as_u8());
    assert_eq!(rsp.config_id, 0xAA);
    assert!(rsp.value.is_empty());

    // Write NV_PANID via SAPI and verify server state syncs
    let pan_bytes = 0xCAFEu16.to_le_bytes().to_vec();
    let out = wire_dispatch(
        &mut server,
        SapiWriteConfigurationReq {
            config_id: NV_PANID as u8,
            value: pan_bytes.clone(),
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(server.pan_id(), 0xCAFE);

    // Read NV_PANID back via SAPI
    let out = wire_dispatch(
        &mut server,
        SapiReadConfigurationReq {
            config_id: NV_PANID as u8,
        }
        .to_frame(),
    );
    let rsp = SapiReadConfigurationRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(rsp.status, ZnpStatus::Success.as_u8());
    assert_eq!(rsp.config_id, NV_PANID as u8);
    assert_eq!(rsp.value, pan_bytes);

    // Truncated SAPI payloads return InvalidParam
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Sapi, sapi_cmd::READ_CONFIGURATION, vec![]),
    );
    let rsp = SapiReadConfigurationRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(rsp.status, ZnpStatus::InvalidParam.as_u8());

    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Sapi, sapi_cmd::WRITE_CONFIGURATION, vec![0x01]),
    );
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );
}

#[test]
fn util_device_info_nv_info_and_addrmgr_lookup_roundtrip() {
    let mut server = new_server();
    let coord_ieee = server.ieee_addr();

    // Configure security level and preconfigured network key in NV
    let key = [0x42u8; 16];
    server.nv_mut().set_osal(NV_PRECFGKEY, &key);
    server.nv_mut().set_osal(NV_SECURITY_LEVEL, &[0x05]);

    // UTIL_GET_NV_INFO
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Util, util_cmd::GET_NV_INFO, vec![]),
    );
    let nv_info = UtilGetNvInfoRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(nv_info.status, ZnpStatus::Success.as_u8());
    assert_eq!(nv_info.ieee_addr, coord_ieee);
    assert_eq!(nv_info.scan_channels, 1u32 << DEFAULT_CHANNEL);
    assert_eq!(nv_info.pan_id, DEFAULT_PAN_ID);
    assert_eq!(nv_info.security_level, DEFAULT_SECURITY_LEVEL);
    assert_eq!(nv_info.preconfig_key, key);

    // Register two devices via ZDO indications
    let dev1_ieee = [0x11; 8];
    let dev2_ieee = [0x22; 8];
    let tc_frame = server.build_zdo_tc_dev_ind(&ZdoTcDevInd {
        src_nwk_addr: 0x1111,
        ext_addr: dev1_ieee,
        parent_addr: 0x0000,
    });
    assert_eq!(
        ZdoTcDevInd::decode(&tc_frame.payload).unwrap().src_nwk_addr,
        0x1111
    );

    let annce_frame = server.build_zdo_end_device_annce_ind(&ZdoEndDeviceAnnceInd {
        src_addr: 0x2222,
        nwk_addr: 0x2222,
        ieee_addr: dev2_ieee,
        capabilities: 0x8E,
    });
    assert_eq!(
        ZdoEndDeviceAnnceInd::decode(&annce_frame.payload)
            .unwrap()
            .capabilities,
        0x8E
    );

    // UTIL_GET_DEVICE_INFO
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Util, util_cmd::GET_DEVICE_INFO, vec![]),
    );
    let dev_info = UtilGetDeviceInfoRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(dev_info.status, ZnpStatus::Success.as_u8());
    assert_eq!(dev_info.ieee_addr, coord_ieee);
    assert_eq!(dev_info.short_addr, 0x0000);
    assert_eq!(dev_info.device_type, 0x07);
    assert_eq!(dev_info.device_state, ZdoDeviceState::Hold.as_u8());
    assert_eq!(dev_info.assoc_devices, vec![0x1111, 0x2222]);

    // UTIL_ADDRMGR_EXT_ADDR_LOOKUP: coordinator, known devices, unknown device, truncated
    let out = wire_dispatch(
        &mut server,
        UtilAddrMgrExtAddrLookupReq {
            ext_addr: coord_ieee,
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, 0x0000u16.to_le_bytes());

    let out = wire_dispatch(
        &mut server,
        UtilAddrMgrExtAddrLookupReq {
            ext_addr: dev1_ieee,
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, 0x1111u16.to_le_bytes());

    let out = wire_dispatch(
        &mut server,
        UtilAddrMgrExtAddrLookupReq {
            ext_addr: [0x99; 8],
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, 0xFFFEu16.to_le_bytes());

    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(
            MtSubsys::Util,
            util_cmd::ADDRMGR_EXT_ADDR_LOOKUP,
            vec![0x01],
        ),
    );
    assert_eq!(out.responses[0].payload, 0xFFFEu16.to_le_bytes());

    // Leave without rejoin removes device from addr_mgr and assoc_devices
    let leave_frame = server.build_zdo_leave_ind(&ZdoLeaveInd {
        src_addr: 0x1111,
        ext_addr: dev1_ieee,
        request: 0,
        remove: 0,
        rejoin: 0,
    });
    assert_eq!(
        ZdoLeaveInd::decode(&leave_frame.payload).unwrap().src_addr,
        0x1111
    );
    let out = wire_dispatch(
        &mut server,
        UtilAddrMgrExtAddrLookupReq {
            ext_addr: dev1_ieee,
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, 0xFFFEu16.to_le_bytes());
}

#[test]
fn af_register_delete_and_all_data_request_variants_roundtrip() {
    let mut server = new_server();

    // AF_REGISTER -> Success, duplicate -> DuplicateEntry
    let reg = AfRegisterReq {
        endpoint: 11,
        app_prof_id: 0x0104,
        app_device_id: 0x0100,
        app_dev_ver: 1,
        latency_req: 0,
        in_clusters: vec![0x0000, 0x0006, 0x0008],
        out_clusters: vec![0x0019],
    };
    let out = wire_dispatch(&mut server, reg.to_frame());
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert!(server.endpoints().contains_key(&11));

    let out = wire_dispatch(&mut server, reg.to_frame());
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::DuplicateEntry.as_u8()]
    );

    // AF_DATA_REQUEST (short address)
    let out = wire_dispatch(
        &mut server,
        AfDataRequest {
            dst_addr: 0x5678,
            dst_endpoint: 1,
            src_endpoint: 11,
            cluster_id: 0x0006,
            trans_id: 7,
            options: 0x30,
            radius: 30,
            data: vec![0x01, 0x02, 0x03],
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    match &out.actions[0] {
        ZnpAction::SendAfData(req) => {
            assert_eq!(req.dst_addr_mode, 0x02);
            assert_eq!(req.dst_short_addr(), 0x5678);
            assert_eq!(req.dst_pan_id, server.pan_id());
            assert_eq!(req.src_endpoint, 11);
            assert_eq!(req.dst_endpoint, 1);
            assert_eq!(req.cluster_id, 0x0006);
            assert_eq!(req.trans_id, 7);
            assert!(req.relay_list.is_empty());
            assert_eq!(req.data, vec![0x01, 0x02, 0x03]);
        }
        other => panic!("unexpected action: {other:?}"),
    }

    // AF_DATA_REQUEST_EXT (IEEE address mode 0x03)
    let dst_ieee = [0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x07, 0x18];
    let out = wire_dispatch(
        &mut server,
        AfDataRequestExt {
            dst_addr_mode: 0x03,
            dst_addr: dst_ieee,
            dst_endpoint: 2,
            dst_pan_id: 0x1234,
            src_endpoint: 11,
            cluster_id: 0x0008,
            trans_id: 8,
            options: 0x20,
            radius: 15,
            data: vec![0x11, 0x22, 0x33, 0x44],
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    match &out.actions[0] {
        ZnpAction::SendAfData(req) => {
            assert_eq!(req.dst_addr_mode, 0x03);
            assert_eq!(req.dst_addr, dst_ieee);
            assert_eq!(req.dst_pan_id, 0x1234);
            assert_eq!(req.cluster_id, 0x0008);
            assert_eq!(req.trans_id, 8);
            assert_eq!(req.data, vec![0x11, 0x22, 0x33, 0x44]);
        }
        other => panic!("unexpected action: {other:?}"),
    }

    // AF_DATA_REQUEST_SRC_RTG (multi-hop relay list)
    let out = wire_dispatch(
        &mut server,
        AfDataRequestSrcRtg {
            dst_addr: 0x9ABC,
            dst_endpoint: 3,
            src_endpoint: 11,
            cluster_id: 0x0300,
            trans_id: 9,
            options: 0x30,
            radius: 20,
            relay_list: vec![0x1001, 0x2002, 0x3003],
            data: vec![0xFE, 0xED],
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    match &out.actions[0] {
        ZnpAction::SendAfData(req) => {
            assert_eq!(req.dst_short_addr(), 0x9ABC);
            assert_eq!(req.relay_list, vec![0x1001, 0x2002, 0x3003]);
            assert_eq!(req.data, vec![0xFE, 0xED]);
        }
        other => panic!("unexpected action: {other:?}"),
    }

    // AF_DELETE -> Success, deleting again -> Failure
    let out = wire_dispatch(&mut server, AfDeleteReq { endpoint: 11 }.to_frame());
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert!(!server.endpoints().contains_key(&11));

    let out = wire_dispatch(&mut server, AfDeleteReq { endpoint: 11 }.to_frame());
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Failure.as_u8()]);

    // AF indication builders round-trip (AF_DATA_CONFIRM, AF_INCOMING_MSG, AF_INCOMING_MSG_EXT)
    let confirm = server.build_af_data_confirm(ZnpStatus::Success.as_u8(), 11, 9);
    assert_eq!(
        AfDataConfirm::decode(&confirm.payload).unwrap(),
        AfDataConfirm {
            status: 0x00,
            endpoint: 11,
            trans_id: 9,
        }
    );

    let inc_no_opt = AfIncomingMsg {
        group_id: 0,
        cluster_id: 0x0006,
        src_addr: 0x5678,
        src_endpoint: 1,
        dst_endpoint: 11,
        was_broadcast: 0,
        link_quality: 200,
        security_use: 1,
        timestamp: 0x0102_0304,
        trans_seq_num: 12,
        data: vec![0x18, 0x0C, 0x0A],
        mac_src_addr: None,
        msg_result_radius: None,
    };
    let inc_frame = server.build_af_incoming_msg(&inc_no_opt);
    assert_eq!(
        AfIncomingMsg::decode(&inc_frame.payload).unwrap(),
        inc_no_opt
    );

    let inc_ext = AfIncomingMsgExt {
        group_id: 0x0001,
        cluster_id: 0x0008,
        src_addr_mode: 0x03,
        src_addr: dst_ieee,
        src_endpoint: 2,
        src_pan_id: 0x1234,
        dst_endpoint: 11,
        was_broadcast: 0,
        link_quality: 150,
        security_use: 1,
        timestamp: 0x0506_0708,
        trans_seq_num: 13,
        data: vec![0xAA, 0xBB],
    };
    let inc_ext_frame = server.build_af_incoming_msg_ext(&inc_ext);
    assert_eq!(
        AfIncomingMsgExt::decode(&inc_ext_frame.payload).unwrap(),
        inc_ext
    );
}

#[test]
fn zdo_startup_ext_nwk_info_msg_cb_register_and_permit_join_roundtrip() {
    let mut server = new_server();
    let coord_ieee = server.ieee_addr();

    // ZDO_STARTUP_FROM_APP on fresh NV -> 0x01 (NewNetworkState)
    let out = wire_dispatch(
        &mut server,
        ZdoStartupFromAppReq { start_delay: 100 }.to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![0x01]);
    assert_eq!(server.device_state(), ZdoDeviceState::CoordStarting);
    assert_eq!(
        out.actions,
        vec![ZnpAction::FormNetwork {
            channel_mask: 1u32 << DEFAULT_CHANNEL,
            pan_id: DEFAULT_PAN_ID,
            extended_pan_id: coord_ieee,
            network_key: None,
        }]
    );

    // Host reports network formed -> ZDO_STATE_CHANGE_IND + BDB notification
    let ext_pan = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02];
    let inds = server.set_network_formed(0x2345, ext_pan, 25);
    assert_eq!(inds.len(), 2);
    assert_eq!(
        server.nv().get_osal(NV_EXTENDED_PAN_ID).as_deref(),
        Some(&ext_pan[..])
    );
    assert_eq!(
        ZdoStateChangeInd::decode(&inds[0].payload).unwrap().state,
        ZdoDeviceState::ZbCoord.as_u8()
    );
    assert_eq!(
        AppCnfBdbCommissioningNotification::decode(&inds[1].payload)
            .unwrap()
            .status,
        ZnpStatus::Success.as_u8()
    );

    // ZDO_STARTUP_FROM_APP after network formed -> 0x00 (RestoredNetworkState)
    let out = wire_dispatch(
        &mut server,
        ZdoStartupFromAppReq { start_delay: 0 }.to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![0x00]);

    // Restore ZbCoord state and inspect ZDO_EXT_NWK_INFO
    let _ = server.build_zdo_state_change_ind(ZdoDeviceState::ZbCoord);
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_NWK_INFO, vec![]),
    );
    let info = ZdoExtNwkInfoRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(info.short_addr, 0x0000);
    assert_eq!(info.dev_state, ZdoDeviceState::ZbCoord.as_u8());
    assert_eq!(info.pan_id, 0x2345);
    assert_eq!(info.parent_addr, 0xFFFE);
    assert_eq!(info.extended_pan_id, ext_pan);
    assert_eq!(info.channel, 25);

    // ZDO_MSG_CB_REGISTER (specific + wildcard 0xFFFF)
    let out = wire_dispatch(
        &mut server,
        ZdoMsgCbRegisterReq { cluster_id: 0x8004 }.to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

    let cb_msg = ZdoMsgCbIncoming {
        src_addr: 0x3333,
        was_broadcast: 0,
        cluster_id: 0x8004,
        security_use: 0,
        seq_num: 1,
        mac_dst_addr: 0x0000,
        data: vec![0x00, 0x33, 0x33],
    };
    let built = server.build_zdo_msg_cb_incoming(&cb_msg).unwrap();
    assert_eq!(ZdoMsgCbIncoming::decode(&built.payload).unwrap(), cb_msg);

    let other_msg = ZdoMsgCbIncoming {
        cluster_id: 0x8031,
        ..cb_msg.clone()
    };
    assert!(server.build_zdo_msg_cb_incoming(&other_msg).is_none());

    // Register wildcard 0xFFFF -> now any cluster passes
    let _ = wire_dispatch(
        &mut server,
        ZdoMsgCbRegisterReq { cluster_id: 0xFFFF }.to_frame(),
    );
    assert!(server.build_zdo_msg_cb_incoming(&other_msg).is_some());

    // ZDO_MGMT_PERMIT_JOIN_REQ + related indication builders
    let out = wire_dispatch(
        &mut server,
        ZdoMgmtPermitJoinReq {
            addr_mode: 0x02,
            dst_addr: 0x0000,
            duration: 180,
            tc_significance: 0x01,
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(
        out.actions,
        vec![ZnpAction::PermitJoin {
            addr_mode: 0x02,
            dst_addr: 0x0000,
            duration: 180,
            tc_significance: 0x01,
        }]
    );

    let pj_ind = server.build_zdo_permit_join_ind(180);
    assert_eq!(
        ZdoPermitJoinInd::decode(&pj_ind.payload).unwrap().duration,
        180
    );
    let pj_rsp = server.build_zdo_mgmt_permit_join_rsp(0x0000, ZnpStatus::Success.as_u8());
    assert_eq!(
        ZdoMgmtPermitJoinRsp::decode(&pj_rsp.payload).unwrap(),
        ZdoMgmtPermitJoinRsp {
            src_addr: 0x0000,
            status: 0x00,
        }
    );
    let src_rtg = ZdoSrcRtgInd {
        dst_addr: 0x7777,
        relay_list: vec![0x1111, 0x2222],
    };
    let src_rtg_frame = server.build_zdo_src_rtg_ind(&src_rtg);
    assert_eq!(
        ZdoSrcRtgInd::decode(&src_rtg_frame.payload).unwrap(),
        src_rtg
    );
}

#[test]
fn app_cnf_bdb_channel_commissioning_installcode_and_tc_key_exchange_roundtrip() {
    let mut server = new_server();

    // APP_CNF_BDB_SET_CHANNEL (primary = ch 20, secondary = ch 25)
    let ch20_mask = 1u32 << 20;
    let out = wire_dispatch(
        &mut server,
        AppCnfBdbSetChannelReq {
            is_primary: true,
            channel_mask: ch20_mask,
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(server.channel(), 20);
    assert_eq!(
        server.nv().get_osal(NV_CHANLIST).as_deref(),
        Some(&ch20_mask.to_le_bytes()[..])
    );

    let out = wire_dispatch(
        &mut server,
        AppCnfBdbSetChannelReq {
            is_primary: false,
            channel_mask: 1u32 << 25,
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    // Secondary channel must not overwrite primary channel
    assert_eq!(server.channel(), 20);

    // APP_CNF_BDB_START_COMMISSIONING (formation + steering combined)
    let out = wire_dispatch(
        &mut server,
        AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::NETWORK_FORMATION | bdb_mode::NETWORK_STEERING,
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(out.actions.len(), 2);
    assert!(matches!(out.actions[0], ZnpAction::FormNetwork { .. }));
    assert_eq!(out.actions[1], ZnpAction::StartNetworkSteering);

    // APP_CNF_BDB_START_COMMISSIONING (initialization = 0x00 also triggers FormNetwork)
    let out = wire_dispatch(
        &mut server,
        AppCnfBdbStartCommissioningReq {
            mode: bdb_mode::INITIALIZATION,
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert!(matches!(out.actions[0], ZnpAction::FormNetwork { .. }));

    // APP_CNF_BDB_ADD_INSTALLCODE (valid 18-byte code with CRC-16-X25 + invalid empty code)
    let dev_ieee = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    let mut code = vec![0xAA; 16];
    let crc = test_install_code_crc16(&code);
    code.extend_from_slice(&crc.to_le_bytes());
    let out = wire_dispatch(
        &mut server,
        AppCnfBdbAddInstallCodeReq {
            install_code_format: 0x01,
            ieee_addr: dev_ieee,
            install_code: code.clone(),
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(
        out.actions,
        vec![ZnpAction::AddInstallCode {
            format: 0x01,
            ieee_addr: dev_ieee,
            code,
        }]
    );

    let out = wire_dispatch(
        &mut server,
        AppCnfBdbAddInstallCodeReq {
            install_code_format: 0x01,
            ieee_addr: dev_ieee,
            install_code: vec![],
        }
        .to_frame(),
    );
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );
    assert!(out.actions.is_empty());

    // APP_CNF_BDB_SET_TC_REQUIRE_KEY_EXCHANGE
    assert!(server.tc_require_key_exchange());
    let out = wire_dispatch(
        &mut server,
        AppCnfBdbSetTcRequireKeyExchangeReq {
            require_key_exchange: false,
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert!(!server.tc_require_key_exchange());

    let out = wire_dispatch(
        &mut server,
        AppCnfBdbSetTcRequireKeyExchangeReq {
            require_key_exchange: true,
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert!(server.tc_require_key_exchange());

    // Truncated APP_CNF request returns InvalidParam
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(
            MtSubsys::AppCnf,
            app_cnf_cmd::BDB_SET_TC_REQUIRE_KEY_EXCHANGE,
            vec![],
        ),
    );
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );
}

// ===========================================================================
// 3. RPC_ERROR Handling & Legacy vs Extended NV Namespace Isolation
// ===========================================================================

#[test]
fn unknown_subsystem_and_unknown_cmd1_return_clean_rpc_error() {
    let mut server = new_server();

    // Unsupported subsystems with SREQ -> SUBSYSTEM_NOT_SUPPORTED
    for subsys in [MtSubsys::Mac, MtSubsys::Nwk, MtSubsys::Unknown(0x1E)] {
        let req = MtFrame::sreq(subsys, 0x42, vec![0x01, 0x02]);
        let expected_cmd0 = req.cmd0();
        let out = wire_dispatch(&mut server, req);
        assert_eq!(out.responses.len(), 1);
        assert_eq!(out.responses[0].cmd_type, MtCmdType::Srsp);
        assert_eq!(out.responses[0].subsys, MtSubsys::RpcError);
        assert_eq!(out.responses[0].cmd1, 0x00);
        assert_eq!(
            out.responses[0].payload,
            vec![rpc_err::SUBSYSTEM_NOT_SUPPORTED, expected_cmd0, 0x42]
        );
        assert!(out.actions.is_empty());

        // Same unsupported subsystem as AREQ -> ignored cleanly (no SRSP)
        let areq_out = wire_dispatch(&mut server, MtFrame::areq(subsys, 0x42, vec![]));
        assert!(areq_out.responses.is_empty());
        assert!(areq_out.actions.is_empty());
    }

    // Unknown CMD1 on every supported subsystem with SREQ -> COMMAND_ID_NOT_SUPPORTED
    for subsys in [
        MtSubsys::Sys,
        MtSubsys::Af,
        MtSubsys::Zdo,
        MtSubsys::Sapi,
        MtSubsys::Util,
        MtSubsys::AppCnf,
    ] {
        let req = MtFrame::sreq(subsys, 0xFE, vec![0x99]);
        let expected_cmd0 = req.cmd0();
        let out = wire_dispatch(&mut server, req);
        assert_eq!(out.responses.len(), 1);
        assert_eq!(out.responses[0].cmd_type, MtCmdType::Srsp);
        assert_eq!(out.responses[0].subsys, MtSubsys::RpcError);
        assert_eq!(out.responses[0].cmd1, 0x00);
        assert_eq!(
            out.responses[0].payload,
            vec![rpc_err::COMMAND_ID_NOT_SUPPORTED, expected_cmd0, 0xFE]
        );
        assert!(out.actions.is_empty());

        // Unknown CMD1 as AREQ -> ignored cleanly without crashing
        let areq_out = wire_dispatch(&mut server, MtFrame::areq(subsys, 0xFE, vec![]));
        assert!(areq_out.responses.is_empty());
    }
}

#[test]
fn legacy_osal_nv_and_extended_zstack_nv_namespaces_never_collide() {
    let mut server = new_server();
    // NV_EXTADDR (0x0001) and EX_ADDRMGR (0x0001) intentionally share item_id = 0x0001!
    assert_eq!(NV_EXTADDR, EX_ADDRMGR);
    let shared_item_id: u16 = 0x0001;
    let orig_ieee = server.ieee_addr();

    // Create and write extended NV (sys_id = 0x01, item_id = 0x0001, sub_id = 0x0000)
    let out = wire_dispatch(
        &mut server,
        SysNvCreateReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: shared_item_id,
            sub_id: NV_OSAL_SUB_ID,
            length: 4,
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

    let ext_val = vec![0xDE, 0xAD, 0xBE, 0xEF];
    let out = wire_dispatch(
        &mut server,
        SysNvWriteReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: shared_item_id,
            sub_id: NV_OSAL_SUB_ID,
            offset: 0,
            value: ext_val.clone(),
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

    // Legacy NV_EXTADDR must be completely untouched (8 bytes == orig_ieee)
    let out = wire_dispatch(
        &mut server,
        SysOsalNvLengthReq { id: shared_item_id }.to_frame(),
    );
    assert_eq!(out.responses[0].payload, 8u16.to_le_bytes());

    let out = wire_dispatch(
        &mut server,
        SysOsalNvReadReq {
            id: shared_item_id,
            offset: 0,
        }
        .to_frame(),
    );
    let legacy_rd = SysNvReadRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(legacy_rd.status, ZnpStatus::Success.as_u8());
    assert_eq!(legacy_rd.value, orig_ieee);
    assert_eq!(server.ieee_addr(), orig_ieee);

    // Extended NV entry has its own length (4) and value
    let ext_key = SysNvKeyReq {
        sys_id: NV_SYS_ID_ZSTACK,
        item_id: shared_item_id,
        sub_id: NV_OSAL_SUB_ID,
    };
    let out = wire_dispatch(&mut server, ext_key.to_frame(sys_cmd::NV_LENGTH));
    assert_eq!(out.responses[0].payload, 4u32.to_le_bytes());

    let out = wire_dispatch(
        &mut server,
        SysNvReadReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: shared_item_id,
            sub_id: NV_OSAL_SUB_ID,
            offset: 0,
            len: 4,
        }
        .to_frame(),
    );
    let ext_rd = SysNvReadRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(ext_rd.status, ZnpStatus::Success.as_u8());
    assert_eq!(ext_rd.value, ext_val);

    // Updating legacy NV_EXTADDR does not affect extended NV (sys_id = 0x01)
    let updated_ieee = [0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22];
    let out = wire_dispatch(
        &mut server,
        SysOsalNvWriteReq {
            id: shared_item_id,
            offset: 0,
            value: updated_ieee.to_vec(),
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(server.ieee_addr(), updated_ieee);

    let out = wire_dispatch(
        &mut server,
        SysNvReadReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: shared_item_id,
            sub_id: NV_OSAL_SUB_ID,
            offset: 0,
            len: 4,
        }
        .to_frame(),
    );
    assert_eq!(
        SysNvReadRsp::decode(&out.responses[0].payload)
            .unwrap()
            .value,
        ext_val
    );

    // Deleting extended NV entry leaves legacy OSAL entry intact
    let out = wire_dispatch(&mut server, ext_key.to_frame(sys_cmd::NV_DELETE));
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

    let out = wire_dispatch(
        &mut server,
        SysOsalNvReadReq {
            id: shared_item_id,
            offset: 0,
        }
        .to_frame(),
    );
    let legacy_after = SysNvReadRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(legacy_after.status, ZnpStatus::Success.as_u8());
    assert_eq!(legacy_after.value, updated_ieee);

    // Also verify extended NV via NV_SYS_ID_OSAL with sub_id != 0 doesn't collide with legacy sub_id=0
    let out = wire_dispatch(
        &mut server,
        SysNvUpdateReq {
            sys_id: NV_SYS_ID_OSAL,
            item_id: shared_item_id,
            sub_id: 0x0001,
            value: vec![0x42, 0x43],
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(
        server.nv().get_osal(shared_item_id).as_deref(),
        Some(&updated_ieee[..])
    );
    assert_eq!(
        server
            .nv()
            .get(NV_SYS_ID_OSAL, shared_item_id, 0x0001)
            .as_deref(),
        Some(&[0x42, 0x43][..])
    );
}

// ===========================================================================
// 4. Z2M (adapter: zstack) & ZHA (zigpy-znp) Wire Interop Compliance Tests
// ===========================================================================

#[test]
fn wire_constants_and_zdo_ext_nwk_info_24_bytes() {
    assert_eq!(NV_ZNP_HAS_CONFIGURED_ZSTACK3, 0x0060);
    assert_eq!(NV_SECURITY_LEVEL, 0x0061);
    assert_eq!(NV_NWK_ACTIVE_KEY_INFO, 0x003A);
    assert_eq!(NV_NWKKEY, 0x0082);
    assert_eq!(EX_LEGACY_ZNP, 0x0000);
    assert_eq!(EX_TCLK_IC_TABLE, 0x0005);
    assert_eq!(EX_APS_KEY_DATA_TABLE, 0x0006);
    assert_eq!(ZnpStatus::NvBadItemLen.as_u8(), 0x0C);

    let mut server = new_server();
    let _ = server.set_network_formed(0x1A62, [0xAA; 8], 15);
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::EXT_NWK_INFO, vec![]),
    );
    // Exact 24-byte wire payload: short(2) + state(1) + pan(2) + parent(2) + extPan(8) + extParent(8) + ch(1)
    assert_eq!(out.responses[0].payload.len(), 24);
    assert_eq!(out.responses[0].payload[23], 15);
    let rsp = ZdoExtNwkInfoRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(rsp.channel, 15);
}

#[test]
fn sys_osal_nv_write_ext_uses_u8_length() {
    let mut server = new_server();
    let req = SysOsalNvWriteExtReq {
        id: 0x0410,
        offset: 0x0004,
        value: vec![0xDE, 0xAD, 0xBE, 0xEF],
    };
    let frame = req.to_frame();
    // Wire payload (SWRA198 §3.8.1.35): id(2) + offset(2) + len(1) + value(4) = 9 bytes
    assert_eq!(
        frame.payload,
        vec![0x10, 0x04, 0x04, 0x00, 0x04, 0xDE, 0xAD, 0xBE, 0xEF]
    );
    assert_eq!(SysOsalNvWriteExtReq::decode(&frame.payload).unwrap(), req);

    let out = wire_dispatch(&mut server, frame);
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(
        server.nv().get_osal(0x0410).as_deref(),
        Some(&[0, 0, 0, 0, 0xDE, 0xAD, 0xBE, 0xEF][..])
    );
}

#[test]
fn nv_nwkkey_preseeded_and_network_formed_populates_nib_and_keys() {
    let mut server = new_server();
    let coord_ieee = server.ieee_addr();

    // NV_NWKKEY (0x0082) must be pre-seeded to 21 zero bytes for Z2M alignment detection.
    let out = wire_dispatch(&mut server, SysOsalNvLengthReq { id: NV_NWKKEY }.to_frame());
    assert_eq!(out.responses[0].payload, 21u16.to_le_bytes());
    assert_eq!(server.nv().get_osal(NV_NWKKEY), Some(vec![0u8; 21]));

    // Write preconfigured key before forming network.
    let net_key = [
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
        0x01,
    ];
    server.nv_mut().set_osal(NV_PRECFGKEY, &net_key);

    let ext_pan = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    let _ = server.set_network_formed(0x1A62, ext_pan, 20);

    // Verify NV_NIB (0x0021) — 110-byte unaligned Z-Stack 3.x NIB
    let nib = server
        .nv()
        .get_osal(NV_NIB)
        .expect("NV_NIB must be populated");
    assert_eq!(nib.len(), 110);
    assert_eq!(&nib[20..22], &0x0000u16.to_le_bytes()); // nwkDevAddress
    assert_eq!(nib[22], 20); // nwkLogicalChannel
    assert_eq!(&nib[23..25], &0x0000u16.to_le_bytes()); // nwkCoordAddress
    assert_eq!(&nib[25..33], &coord_ieee); // nwkCoordExtAddress
    assert_eq!(&nib[33..35], &0x1A62u16.to_le_bytes()); // nwkPanId
    assert_eq!(nib[35], 8); // nwkState = NWK_ROUTER
    assert_eq!(&nib[36..40], &(1u32 << 20).to_le_bytes()); // channelList
    assert_eq!(&nib[53..61], &ext_pan); // extendedPANID
    assert_eq!(nib[61], 1); // nwkKeyLoaded

    // Verify NV_NWK_ACTIVE_KEY_INFO (0x003A, 17 B) and NV_NWK_ALTERN_KEY_INFO (0x003B, 17 B)
    let active_key_info = server
        .nv()
        .get_osal(NV_NWK_ACTIVE_KEY_INFO)
        .expect("NV_NWK_ACTIVE_KEY_INFO must be populated");
    assert_eq!(active_key_info.len(), 17);
    assert_eq!(active_key_info[0], 0x00);
    assert_eq!(&active_key_info[1..17], &net_key);
    let altern_key_info = server
        .nv()
        .get_osal(NV_NWK_ALTERN_KEY_INFO)
        .expect("NV_NWK_ALTERN_KEY_INFO must be populated");
    assert_eq!(altern_key_info, active_key_info);

    // Verify NV_NWKKEY (0x0082, 21 B)
    let nwk_key = server.nv().get_osal(NV_NWKKEY).unwrap();
    assert_eq!(nwk_key.len(), 21);
    assert_eq!(&nwk_key[1..17], &net_key);

    // Verify EX_NWK_SEC_MATERIAL_TABLE (sys_id=1, item_id=7, sub_id=0, 12 B)
    let sec_mat = server
        .nv()
        .get(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0)
        .expect("EX_NWK_SEC_MATERIAL_TABLE must be populated");
    assert_eq!(sec_mat.len(), 12);
    assert_eq!(&sec_mat[0..4], &0u32.to_le_bytes());
    assert_eq!(&sec_mat[4..12], &ext_pan);

    // Verify NV_EXTADDR, NV_PANID, NV_EXTENDED_PAN_ID, NV_BDBNODEISONANETWORK
    assert_eq!(
        server.nv().get_osal(NV_EXTADDR).as_deref(),
        Some(&coord_ieee[..])
    );
    assert_eq!(
        server.nv().get_osal(NV_PANID).as_deref(),
        Some(&0x1A62u16.to_le_bytes()[..])
    );
    assert_eq!(
        server.nv().get_osal(NV_EXTENDED_PAN_ID).as_deref(),
        Some(&ext_pan[..])
    );
    assert_eq!(
        server.nv().get_osal(NV_BDBNODEISONANETWORK).as_deref(),
        Some(&[0x01][..])
    );
}

#[test]
fn util_assoc_find_device_and_led_control_roundtrip() {
    let mut server = new_server();

    // Empty table: index 0 returns 28-byte sentinel with shortAddr = 0xFFFF (required by ZHA connect())
    let out = wire_dispatch(&mut server, UtilAssocFindDeviceReq { number: 0 }.to_frame());
    assert_eq!(
        out.responses[0].payload.len(),
        UtilAssocFindDeviceRsp::WIRE_LEN
    );
    let rsp = UtilAssocFindDeviceRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(rsp.short_addr, 0xFFFF);
    assert_eq!(rsp.addr_idx, 0xFFFF);
    assert_eq!(rsp.node_relation, 0xFF);

    // Register a device and query index 0 and out-of-range index 1
    server.register_device_addr([0x44; 8], 0x3456);
    let out = wire_dispatch(&mut server, UtilAssocFindDeviceReq { number: 0 }.to_frame());
    assert_eq!(out.responses[0].payload.len(), 28);
    let rsp = UtilAssocFindDeviceRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(rsp.short_addr, 0x3456);
    assert_eq!(rsp.addr_idx, 0);

    let out = wire_dispatch(&mut server, UtilAssocFindDeviceReq { number: 1 }.to_frame());
    let rsp = UtilAssocFindDeviceRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(rsp.short_addr, 0xFFFF);

    // UTIL_LED_CONTROL -> Status(0x00)
    let out = wire_dispatch(
        &mut server,
        UtilLedControlReq { led_id: 1, mode: 0 }.to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
}

#[test]
fn zdo_ext_groups_sys_stack_tune_zdo_reqs_and_install_code_key_flag() {
    let mut server = new_server();

    // ZDO_EXT_FIND_GROUP on missing Green Power group (ep=242, group=2948) -> Failure
    let out = wire_dispatch(
        &mut server,
        ZdoExtFindGroupReq {
            endpoint: 242,
            group_id: 2948,
        }
        .to_frame(),
    );
    let find = ZdoExtFindGroupRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(find.status, ZnpStatus::Failure.as_u8());

    // ZDO_EXT_ADD_GROUP -> Success, duplicate -> DuplicateEntry
    let add_req = ZdoExtAddGroupReq {
        endpoint: 242,
        group_id: 2948,
        group_name: b"gp".to_vec(),
    };
    let out = wire_dispatch(&mut server, add_req.to_frame());
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

    let out = wire_dispatch(&mut server, add_req.to_frame());
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::DuplicateEntry.as_u8()]
    );

    // ZDO_EXT_FIND_GROUP now finds it
    let out = wire_dispatch(
        &mut server,
        ZdoExtFindGroupReq {
            endpoint: 242,
            group_id: 2948,
        }
        .to_frame(),
    );
    let find = ZdoExtFindGroupRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(find.status, ZnpStatus::Success.as_u8());
    assert_eq!(find.group_id, 2948);
    assert_eq!(find.group_name, b"gp".to_vec());

    // ZDO_EXT_REMOVE_GROUP -> Success, second remove -> Failure
    let rm_req = ZdoExtRemoveGroupReq {
        endpoint: 242,
        group_id: 2948,
    };
    let out = wire_dispatch(&mut server, rm_req.to_frame());
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

    let out = wire_dispatch(&mut server, rm_req.to_frame());
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Failure.as_u8()]);

    // SYS_STACK_TUNE (operation == 0 sets TX power & emits SetTxPower; operation != 0 does not)
    let out = wire_dispatch(
        &mut server,
        SysStackTuneReq {
            operation: 0,
            value: 9,
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![9u8]);
    assert_eq!(out.actions, vec![ZnpAction::SetTxPower { dbm: 9 }]);
    assert_eq!(server.tx_power(), 9);

    let out = wire_dispatch(
        &mut server,
        SysStackTuneReq {
            operation: 1,
            value: 3,
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![3u8]);
    assert!(out.actions.is_empty());

    // APP_CNF_BDB_SET_JOIN_USES_INSTALL_CODE_KEY -> Status(0x00)
    let out = wire_dispatch(
        &mut server,
        AppCnfBdbSetJoinUsesInstallCodeKeyReq {
            join_uses_install_code_key: false,
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

    // All 11 over-the-air ZDO request SREQs return Status(0x00) + emit ZnpAction::SendZdo
    let zdo_cases: &[(u8, Vec<u8>)] = &[
        (
            zdo_cmd::NWK_ADDR_REQ,
            vec![0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x00, 0x00],
        ),
        (zdo_cmd::IEEE_ADDR_REQ, vec![0x34, 0x12, 0x00, 0x00]),
        (zdo_cmd::NODE_DESC_REQ, vec![0x34, 0x12, 0x34, 0x12]),
        (zdo_cmd::SIMPLE_DESC_REQ, vec![0x34, 0x12, 0x34, 0x12, 0x01]),
        (zdo_cmd::ACTIVE_EP_REQ, vec![0x34, 0x12, 0x34, 0x12]),
        (zdo_cmd::BIND_REQ, {
            let mut p = vec![
                0x34, 0x12, 1, 2, 3, 4, 5, 6, 7, 8, 1, 0x06, 0x00, 0x01, 0x01, 0x00,
            ];
            p[13] = 0x01; // group mode
            p
        }),
        (zdo_cmd::UNBIND_REQ, {
            let mut p = vec![
                0x34, 0x12, 1, 2, 3, 4, 5, 6, 7, 8, 1, 0x06, 0x00, 0x01, 0x01, 0x00,
            ];
            p[13] = 0x01; // group mode
            p
        }),
        (zdo_cmd::MGMT_LQI_REQ, vec![0x34, 0x12, 0x00]),
        (zdo_cmd::MGMT_RTG_REQ, vec![0x34, 0x12, 0x00]),
        (zdo_cmd::MGMT_BIND_REQ, vec![0x34, 0x12, 0x00]),
        (
            zdo_cmd::MGMT_LEAVE_REQ,
            vec![0x34, 0x12, 1, 2, 3, 4, 5, 6, 7, 8, 0x00],
        ),
    ];
    for (cmd1, payload) in zdo_cases {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Zdo, *cmd1, payload.clone()),
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert_eq!(
            out.actions,
            vec![ZnpAction::SendZdo {
                cluster_id: u16::from(*cmd1),
                payload: payload.clone(),
            }]
        );
    }

    // Local-only ZDO route helpers return Status(0x00) without emitting SendZdo
    for cmd1 in [zdo_cmd::EXT_ROUTE_DISC, zdo_cmd::EXT_ROUTE_CHECK] {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Zdo, cmd1, vec![0x34, 0x12, 0x00]),
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert!(out.actions.is_empty());
    }
}

#[test]
fn review1_nv_oom_bounds_wire_opcode_and_relays_clamp() {
    let mut server = new_server();

    // Task 2: OSAL_NV_ITEM_INIT rejects item_len > 4096 with NvBadItemLen.
    let out = wire_dispatch(
        &mut server,
        SysOsalNvItemInitReq {
            id: 0x0450,
            item_len: 4097,
            init_data: vec![0xAA],
        }
        .to_frame(),
    );
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::NvBadItemLen.as_u8()]
    );
    assert_eq!(server.nv().len_osal(0x0450), None);

    // Task 2: OSAL_NV_WRITE_EXT and NV_WRITE reject offset + len > 4096 with NvBadItemLen.
    let out = wire_dispatch(
        &mut server,
        SysOsalNvWriteExtReq {
            id: 0x0451,
            offset: 4096,
            value: vec![0x01],
        }
        .to_frame(),
    );
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::NvBadItemLen.as_u8()]
    );

    let out = wire_dispatch(
        &mut server,
        SysNvWriteReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_TCLK_IC_TABLE,
            sub_id: 0,
            offset: 4095,
            value: vec![0x01, 0x02],
        }
        .to_frame(),
    );
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::NvBadItemLen.as_u8()]
    );

    // Task 3: ZDO_EXT_REMOVE_GROUP wire opcode is 0x47 (not 0x4C).
    assert_eq!(zdo_cmd::EXT_REMOVE_GROUP, 0x47);
    let rm_frame = ZdoExtRemoveGroupReq {
        endpoint: 1,
        group_id: 0x1234,
    }
    .to_frame();
    assert_eq!(rm_frame.cmd1, 0x47);

    // Task 3: AfDataRequestSrcRtgRef::relays() clamps relay_count > MAX_RELAYS without panicking.
    let crafted = zigbee_znp::AfDataRequestSrcRtgRef {
        dst_addr: 0x1234,
        dst_endpoint: 1,
        src_endpoint: 1,
        cluster_id: 0x0006,
        trans_id: 1,
        options: 0,
        radius: 30,
        relay_list: [0x1111; zigbee_znp::AfDataRequestSrcRtgRef::MAX_RELAYS],
        relay_count: 255,
        data: &[],
    };
    assert_eq!(
        crafted.relays().len(),
        zigbee_znp::AfDataRequestSrcRtgRef::MAX_RELAYS
    );
}

#[test]
fn review1_virtual_backup_restore_nv_table_defaults_and_key_fallback() {
    let mut server = new_server();
    let initial_entries = server.nv().entry_count();

    // NV_APS_LINK_KEY_TABLE (0x004C): 322 B = [64, 0] + 64 x [0xFE, 0xFF, 0xFF, 0xFF, 0x00].
    let out = wire_dispatch(
        &mut server,
        SysOsalNvLengthReq {
            id: zigbee_znp::nv::NV_APS_LINK_KEY_TABLE,
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, 322u16.to_le_bytes());

    // Chunked read > 256 B: offset 0 returns 248 B, offset 248 returns remaining 74 B.
    let out = wire_dispatch(
        &mut server,
        SysOsalNvReadReq {
            id: zigbee_znp::nv::NV_APS_LINK_KEY_TABLE,
            offset: 0,
        }
        .to_frame(),
    );
    let rd0 = SysNvReadRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(rd0.status, ZnpStatus::Success.as_u8());
    assert_eq!(rd0.value.len(), 248);

    let out = wire_dispatch(
        &mut server,
        SysOsalNvReadReq {
            id: zigbee_znp::nv::NV_APS_LINK_KEY_TABLE,
            offset: 248,
        }
        .to_frame(),
    );
    let rd1 = SysNvReadRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(rd1.status, ZnpStatus::Success.as_u8());
    assert_eq!(rd1.value.len(), 74);

    let mut full_aps_tbl = Vec::with_capacity(322);
    full_aps_tbl.extend_from_slice(&rd0.value);
    full_aps_tbl.extend_from_slice(&rd1.value);
    assert_eq!(full_aps_tbl.len(), 322);
    assert_eq!(&full_aps_tbl[0..2], &[64, 0]);
    for entry in full_aps_tbl[2..].as_chunks::<5>().0 {
        assert_eq!(entry, &[0xFE, 0xFF, 0xFF, 0xFF, 0x00]);
    }

    // Offset > 0 read shifts cleanly.
    let out = wire_dispatch(
        &mut server,
        SysOsalNvReadReq {
            id: zigbee_znp::nv::NV_APS_LINK_KEY_TABLE,
            offset: 2,
        }
        .to_frame(),
    );
    let rd_off = SysNvReadRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(rd_off.status, ZnpStatus::Success.as_u8());
    assert_eq!(rd_off.value.len(), 248);
    assert_eq!(&rd_off.value[0..5], &[0xFE, 0xFF, 0xFF, 0xFF, 0x00]);

    // Extended Z-Stack 3.x.0 backup-restore tables: virtual defaults in-range, 0 out-of-range.
    let tables: &[(u16, u16, u32)] = &[
        (EX_ADDRMGR, 64, 11),
        (EX_TCLK_TABLE, 64, 19),
        (EX_APS_KEY_DATA_TABLE, 64, 24),
        (EX_NWK_SEC_MATERIAL_TABLE, 2, 12),
    ];
    for &(item_id, cap, expected_len) in tables {
        for sub_id in [0, cap - 1] {
            let key = SysNvKeyReq {
                sys_id: NV_SYS_ID_ZSTACK,
                item_id,
                sub_id,
            };
            let out = wire_dispatch(&mut server, key.to_frame(sys_cmd::NV_LENGTH));
            assert_eq!(out.responses[0].payload, expected_len.to_le_bytes());

            let out = wire_dispatch(
                &mut server,
                SysNvReadReq {
                    sys_id: NV_SYS_ID_ZSTACK,
                    item_id,
                    sub_id,
                    offset: 0,
                    len: expected_len as u8,
                }
                .to_frame(),
            );
            let rd = SysNvReadRsp::decode(&out.responses[0].payload).unwrap();
            assert_eq!(rd.status, ZnpStatus::Success.as_u8());
            assert_eq!(rd.value, vec![0u8; expected_len as usize]);
        }

        // sub_id == cap must terminate readTable loop cleanly (length = 0, read = NvOperFailed).
        let oob_key = SysNvKeyReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id,
            sub_id: cap,
        };
        let out = wire_dispatch(&mut server, oob_key.to_frame(sys_cmd::NV_LENGTH));
        assert_eq!(out.responses[0].payload, 0u32.to_le_bytes());

        let out = wire_dispatch(
            &mut server,
            SysNvReadReq {
                sys_id: NV_SYS_ID_ZSTACK,
                item_id,
                sub_id: cap,
                offset: 0,
                len: expected_len as u8,
            }
            .to_frame(),
        );
        let rd = SysNvReadRsp::decode(&out.responses[0].payload).unwrap();
        assert_eq!(rd.status, ZnpStatus::NvOperFailed.as_u8());
    }

    // Virtual default reads must NOT write anything to the backing NV store.
    assert_eq!(server.nv().entry_count(), initial_entries);

    // Task 5: build_form_network_action_ref falls back to NV_NWK_ACTIVE_KEY_INFO when NV_PRECFGKEY is absent.
    let restored_key = [
        0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7, 0xA8, 0xA9, 0xAA, 0xAB, 0xAC, 0xAD, 0xAE,
        0xAF,
    ];
    let mut active_info = vec![0x01u8]; // keySeqNum = 1
    active_info.extend_from_slice(&restored_key);
    server
        .nv_mut()
        .set_osal(NV_NWK_ACTIVE_KEY_INFO, &active_info);
    assert_eq!(server.nv().get_osal(NV_PRECFGKEY), None);

    let out = wire_dispatch(
        &mut server,
        ZdoStartupFromAppReq { start_delay: 0 }.to_frame(),
    );
    match &out.actions[0] {
        ZnpAction::FormNetwork { network_key, .. } => {
            assert_eq!(network_key.as_deref(), Some(&restored_key));
        }
        other => panic!("unexpected action: {other:?}"),
    }
}

#[test]
fn review2_all_zero_key_rejected_in_form_network_and_set_network_formed() {
    let mut server = new_server();

    // Case 1: All-zero NV_PRECFGKEY alone must yield network_key = None.
    server.nv_mut().set_osal(NV_PRECFGKEY, &[0u8; 16]);
    let out = wire_dispatch(
        &mut server,
        ZdoStartupFromAppReq { start_delay: 0 }.to_frame(),
    );
    match &out.actions[0] {
        ZnpAction::FormNetwork { network_key, .. } => assert_eq!(*network_key, None),
        other => panic!("unexpected action: {other:?}"),
    }

    // Case 2: All-zero NV_NWK_ACTIVE_KEY_INFO alone must also yield network_key = None.
    server.nv_mut().delete_osal(NV_PRECFGKEY);
    server.nv_mut().set_osal(NV_NWK_ACTIVE_KEY_INFO, &[0u8; 17]);
    let out = wire_dispatch(
        &mut server,
        ZdoStartupFromAppReq { start_delay: 0 }.to_frame(),
    );
    match &out.actions[0] {
        ZnpAction::FormNetwork { network_key, .. } => assert_eq!(*network_key, None),
        other => panic!("unexpected action: {other:?}"),
    }

    // Case 3: All-zero NV_PRECFGKEY must NOT override a valid non-zero NV_NWK_ACTIVE_KEY_INFO
    // in either build_form_network_action_ref or set_network_formed.
    let real_key = [
        0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0, 0xF0,
        0x01,
    ];
    let mut active_info = vec![0x00u8];
    active_info.extend_from_slice(&real_key);
    server.nv_mut().set_osal(NV_PRECFGKEY, &[0u8; 16]);
    server
        .nv_mut()
        .set_osal(NV_NWK_ACTIVE_KEY_INFO, &active_info);

    let out = wire_dispatch(
        &mut server,
        ZdoStartupFromAppReq { start_delay: 0 }.to_frame(),
    );
    match &out.actions[0] {
        ZnpAction::FormNetwork { network_key, .. } => {
            assert_eq!(network_key.as_deref(), Some(&real_key))
        }
        other => panic!("unexpected action: {other:?}"),
    }

    let _ = server.set_network_formed(0x1A62, [0xBB; 8], 15);
    assert_eq!(
        &server.nv().get_osal(NV_NWK_ACTIVE_KEY_INFO).unwrap()[1..17],
        &real_key
    );
    assert_eq!(&server.nv().get_osal(NV_NWKKEY).unwrap()[1..17], &real_key);
}

#[test]
fn review2_virtual_nv_tombstone_and_osal_nv_item_init_preserves_default() {
    let mut server = new_server();
    let aps_id = zigbee_znp::nv::NV_APS_LINK_KEY_TABLE;
    let initial_entries = server.nv().entry_count();

    // OSAL_NV_ITEM_INIT on virtual NV_APS_LINK_KEY_TABLE returns Success and must NOT overwrite
    // the [64, 0, 0xFE, 0xFF, 0xFF, 0xFF, 0x00, ...] default table with zeros.
    let out = wire_dispatch(
        &mut server,
        SysOsalNvItemInitReq {
            id: aps_id,
            item_len: 322,
            init_data: vec![0u8; 82],
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(server.nv().entry_count(), initial_entries);

    let out = wire_dispatch(
        &mut server,
        SysOsalNvReadReq {
            id: aps_id,
            offset: 0,
        }
        .to_frame(),
    );
    let rd = SysNvReadRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(rd.status, ZnpStatus::Success.as_u8());
    assert_eq!(&rd.value[0..7], &[64, 0, 0xFE, 0xFF, 0xFF, 0xFF, 0x00]);

    // Deleting a virtual OSAL NV item tombstones it: first delete -> Success, second -> NvOperFailed.
    let out = wire_dispatch(
        &mut server,
        SysOsalNvDeleteReq {
            id: aps_id,
            item_len: 322,
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);

    let out = wire_dispatch(
        &mut server,
        SysOsalNvDeleteReq {
            id: aps_id,
            item_len: 322,
        }
        .to_frame(),
    );
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::NvItemUninit.as_u8()]
    );

    // Tombstoned virtual item reports length 0 and NvOperFailed on read.
    let out = wire_dispatch(&mut server, SysOsalNvLengthReq { id: aps_id }.to_frame());
    assert_eq!(out.responses[0].payload, 0u16.to_le_bytes());

    let out = wire_dispatch(
        &mut server,
        SysOsalNvReadReq {
            id: aps_id,
            offset: 0,
        }
        .to_frame(),
    );
    let rd = SysNvReadRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(rd.status, ZnpStatus::NvOperFailed.as_u8());

    // Re-initializing after delete clears the tombstone and creates the item (NvItemUninit).
    let out = wire_dispatch(
        &mut server,
        SysOsalNvItemInitReq {
            id: aps_id,
            item_len: 4,
            init_data: vec![0xAA, 0xBB, 0xCC, 0xDD],
        }
        .to_frame(),
    );
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::NvItemUninit.as_u8()]
    );
    let out = wire_dispatch(&mut server, SysOsalNvLengthReq { id: aps_id }.to_frame());
    assert_eq!(out.responses[0].payload, 4u16.to_le_bytes());

    // Extended virtual NV tombstone lifecycle (EX_TCLK_TABLE sub_id 0).
    let ext_key = SysNvKeyReq {
        sys_id: NV_SYS_ID_ZSTACK,
        item_id: EX_TCLK_TABLE,
        sub_id: 0,
    };
    let out = wire_dispatch(&mut server, ext_key.to_frame(sys_cmd::NV_DELETE));
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    let out = wire_dispatch(&mut server, ext_key.to_frame(sys_cmd::NV_DELETE));
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::NvOperFailed.as_u8()]
    );
    let out = wire_dispatch(&mut server, ext_key.to_frame(sys_cmd::NV_LENGTH));
    assert_eq!(out.responses[0].payload, 0u32.to_le_bytes());

    // Recreate clears tombstone.
    let out = wire_dispatch(
        &mut server,
        SysNvCreateReq {
            sys_id: ext_key.sys_id,
            item_id: ext_key.item_id,
            sub_id: ext_key.sub_id,
            length: 19,
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    let out = wire_dispatch(&mut server, ext_key.to_frame(sys_cmd::NV_LENGTH));
    assert_eq!(out.responses[0].payload, 19u32.to_le_bytes());
}

#[test]
fn review2_sys_nv_create_rejects_oversized_and_ext_route_cmds_local_only() {
    let mut server = new_server();

    // SYS_NV_CREATE rejects length > MAX_NV_ITEM_LEN (4096) with NvBadItemLen instead of clamping.
    let out = wire_dispatch(
        &mut server,
        SysNvCreateReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_TCLK_IC_TABLE,
            sub_id: 7,
            length: 4097,
        }
        .to_frame(),
    );
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::NvBadItemLen.as_u8()]
    );
    assert_eq!(server.nv().len(NV_SYS_ID_ZSTACK, EX_TCLK_IC_TABLE, 7), None);

    // ZDO_EXT_ROUTE_DISC and ZDO_EXT_ROUTE_CHECK reply locally with Success and emit no SendZdo.
    for cmd1 in [zdo_cmd::EXT_ROUTE_DISC, zdo_cmd::EXT_ROUTE_CHECK] {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Zdo, cmd1, vec![0x34, 0x12, 0x00, 0x05]),
        );
        assert_eq!(out.responses.len(), 1);
        assert_eq!(out.responses[0].cmd1, cmd1);
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert!(out.actions.is_empty());
    }
}

// ===========================================================================
// Inter-PAN (AF_INTER_PAN_CTL) & Green Power (MtSubsys::Gp) Compliance Tests
// ===========================================================================

#[test]
fn af_inter_pan_ctl_set_reg_chk_clr_and_validation() {
    let mut server = new_server();
    assert_eq!(server.interpan_channel(), None);
    assert_eq!(server.interpan_endpoint(), None);

    // Chk semantics match TI Z-Stack StubAPS_InterPan(panId, endPoint):
    // Success iff ep == 0xFE || (pan_id != 0 && pan_id != self.pan_id).
    let chk_same_pan = AfInterPanCtlReq {
        cmd: InterPanCtlCmd::Chk.as_u8(),
        data: [
            (DEFAULT_PAN_ID & 0xFF) as u8,
            (DEFAULT_PAN_ID >> 8) as u8,
            13,
            0,
        ],
        data_len: 3,
    };
    let out = wire_dispatch(&mut server, chk_same_pan.to_frame());
    assert_eq!(out.responses[0].subsys, MtSubsys::Af);
    assert_eq!(out.responses[0].cmd1, af_cmd::INTER_PAN_CTL);
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Failure.as_u8()]);
    assert!(out.actions.is_empty());

    // pan_id == 0 with non-0xFE endpoint -> Failure
    let chk_zero_pan = AfInterPanCtlReq {
        cmd: InterPanCtlCmd::Chk.as_u8(),
        data: [0x00, 0x00, 13, 0],
        data_len: 3,
    };
    let out = wire_dispatch(&mut server, chk_zero_pan.to_frame());
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Failure.as_u8()]);

    // ep == 0xFE (StubAPS Inter-PAN endpoint) -> Success even with pan_id == 0 or self.pan_id
    for pan in [0x0000u16, DEFAULT_PAN_ID] {
        let [lo, hi] = pan.to_le_bytes();
        let chk_ep_fe = AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Chk.as_u8(),
            data: [lo, hi, 0xFE, 0],
            data_len: 3,
        };
        let out = wire_dispatch(&mut server, chk_ep_fe.to_frame());
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert!(out.actions.is_empty());
    }

    // Foreign non-zero pan_id (0x1234, 0xFFFF) with normal endpoint -> Success
    for foreign_pan in [0x1234u16, 0xFFFFu16] {
        let [lo, hi] = foreign_pan.to_le_bytes();
        let chk_foreign = AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Chk.as_u8(),
            data: [lo, hi, 13, 0],
            data_len: 3,
        };
        let out = wire_dispatch(&mut server, chk_foreign.to_frame());
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert!(out.actions.is_empty());
    }

    // Set invalid channel (10, 27) and truncated Set -> InvalidParam, no state change
    for bad_payload in [vec![1, 10], vec![1, 27], vec![1]] {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Af, af_cmd::INTER_PAN_CTL, bad_payload),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
        assert!(out.actions.is_empty());
        assert_eq!(server.interpan_channel(), None);
    }

    // Set valid channel (11, 20, 26) -> Success + InterPanCtl action
    for ch in [11u8, 20, 26] {
        let set_req = AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Set.as_u8(),
            data: [ch, 0, 0, 0],
            data_len: 1,
        };
        let out = wire_dispatch(&mut server, set_req.to_frame());
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert_eq!(
            out.actions,
            vec![ZnpAction::InterPanCtl {
                cmd: InterPanCtlCmd::Set.as_u8(),
                channel: Some(ch),
                endpoint: None,
            }]
        );
        assert_eq!(server.interpan_channel(), Some(ch));
    }

    // Reg unregistered endpoint 13 -> InvalidParam (SWRA198 §3.2.1.5)
    let reg_req = AfInterPanCtlReq {
        cmd: InterPanCtlCmd::Reg.as_u8(),
        data: [13, 0, 0, 0],
        data_len: 1,
    };
    let out = wire_dispatch(&mut server, reg_req.to_frame());
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );
    assert!(out.actions.is_empty());
    assert_eq!(server.interpan_endpoint(), None);

    // Register AF endpoint 13 first, then Reg endpoint 13 -> Success + InterPanCtl action
    let reg_af = wire_dispatch(
        &mut server,
        AfRegisterReq {
            endpoint: 13,
            app_prof_id: 0xC05E,
            app_device_id: 0x0840,
            app_dev_ver: 0,
            latency_req: 0,
            in_clusters: vec![],
            out_clusters: vec![],
        }
        .to_frame(),
    );
    assert_eq!(
        reg_af.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );

    let out = wire_dispatch(&mut server, reg_req.to_frame());
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(
        out.actions,
        vec![ZnpAction::InterPanCtl {
            cmd: InterPanCtlCmd::Reg.as_u8(),
            channel: None,
            endpoint: Some(13),
        }]
    );
    assert_eq!(server.interpan_endpoint(), Some(13));

    // Chk truncated -> InvalidParam
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Af, af_cmd::INTER_PAN_CTL, vec![3, 0x62, 0x1A]),
    );
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );

    // Clr -> clears interpan_channel, preserves endpoint, emits InterPanCtl(Clr)
    let clr_req = AfInterPanCtlReq {
        cmd: InterPanCtlCmd::Clr.as_u8(),
        data: [0; 4],
        data_len: 0,
    };
    let out = wire_dispatch(&mut server, clr_req.to_frame());
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(
        out.actions,
        vec![ZnpAction::InterPanCtl {
            cmd: InterPanCtlCmd::Clr.as_u8(),
            channel: None,
            endpoint: None,
        }]
    );
    assert_eq!(server.interpan_channel(), None);
    assert_eq!(server.interpan_endpoint(), Some(13));

    // Unknown cmd, empty payload, and oversized data (>4 bytes) -> InvalidParam
    for bad_payload in [vec![], vec![4], vec![1, 15, 0, 0, 0, 0]] {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Af, af_cmd::INTER_PAN_CTL, bad_payload),
        );
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
    }

    // Soft reset clears Inter-PAN channel and endpoint
    let _ = wire_dispatch(
        &mut server,
        AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Set.as_u8(),
            data: [15, 0, 0, 0],
            data_len: 1,
        }
        .to_frame(),
    );
    assert_eq!(server.interpan_channel(), Some(15));
    let _ = wire_dispatch(&mut server, SysResetReq { reset_type: 1 }.to_frame());
    assert_eq!(server.interpan_channel(), None);
    assert_eq!(server.interpan_endpoint(), None);

    // clear_interpan_channel() and set_network_formed() both clear interpan_channel
    let _ = wire_dispatch(
        &mut server,
        AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Set.as_u8(),
            data: [20, 0, 0, 0],
            data_len: 1,
        }
        .to_frame(),
    );
    assert_eq!(server.interpan_channel(), Some(20));
    server.clear_interpan_channel();
    assert_eq!(server.interpan_channel(), None);

    let _ = wire_dispatch(
        &mut server,
        AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Set.as_u8(),
            data: [25, 0, 0, 0],
            data_len: 1,
        }
        .to_frame(),
    );
    assert_eq!(server.interpan_channel(), Some(25));
    let _ = server.set_network_formed(0x2345, [0x11; 8], 15);
    assert_eq!(server.interpan_channel(), None);

    // AF_DELETE clears interpan_endpoint when deleting the registered Inter-PAN endpoint,
    // and preserves it when deleting a different endpoint.
    for ep in [12u8, 13u8] {
        let out = wire_dispatch(
            &mut server,
            AfRegisterReq {
                endpoint: ep,
                app_prof_id: 0x0104,
                app_device_id: 0x0005,
                app_dev_ver: 0,
                latency_req: 0,
                in_clusters: vec![],
                out_clusters: vec![],
            }
            .to_frame(),
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    }
    let _ = wire_dispatch(
        &mut server,
        AfInterPanCtlReq {
            cmd: InterPanCtlCmd::Reg.as_u8(),
            data: [13, 0, 0, 0],
            data_len: 1,
        }
        .to_frame(),
    );
    assert_eq!(server.interpan_endpoint(), Some(13));

    // Deleting unrelated endpoint 12 leaves interpan_endpoint intact
    let out = wire_dispatch(&mut server, AfDeleteReq { endpoint: 12 }.to_frame());
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(server.interpan_endpoint(), Some(13));

    // Deleting registered Inter-PAN endpoint 13 clears interpan_endpoint
    let out = wire_dispatch(&mut server, AfDeleteReq { endpoint: 13 }.to_frame());
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(server.interpan_endpoint(), None);
}

#[test]
fn af_incoming_msg_ext_ref_zero_alloc_and_oversize_rejection() {
    let payload_data = [0x11, 0x22, 0x33, 0x44, 0x55];
    let msg = AfIncomingMsgExt {
        group_id: 0x0000,
        cluster_id: 0x1000,
        src_addr_mode: 0x03,
        src_addr: [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
        src_endpoint: 0x0B,
        src_pan_id: 0xABCD,
        dst_endpoint: 13,
        was_broadcast: 0,
        link_quality: 220,
        security_use: 0,
        timestamp: 0x0102_0304,
        trans_seq_num: 9,
        data: payload_data.to_vec(),
    };
    let view: AfIncomingMsgExtRef<'_> = msg.as_ref();
    assert_eq!(view.payload_len(), 27 + payload_data.len());

    let mut buf = [0u8; MAX_PAYLOAD_LEN];
    let n = view.encode_payload_into(&mut buf).unwrap();
    assert_eq!(n, 27 + payload_data.len());
    assert_eq!(&buf[..n], msg.to_frame().payload.as_slice());

    let decoded_ref = AfIncomingMsgExtRef::decode(&buf[..n]).unwrap();
    assert_eq!(decoded_ref, view);
    assert_eq!(decoded_ref.to_owned(), msg);

    // Exact maximum boundary: 27 + 223 == 250 == MAX_PAYLOAD_LEN succeeds
    let max_data = [0xABu8; MAX_PAYLOAD_LEN - 27];
    assert_eq!(max_data.len(), 223);
    let max_view = AfIncomingMsgExtRef {
        data: &max_data,
        ..view
    };
    assert_eq!(max_view.encode_payload_into(&mut buf), Ok(MAX_PAYLOAD_LEN));

    // Oversize rejection: 224 bytes -> 27 + 224 == 251 > MAX_PAYLOAD_LEN
    let oversize_data = [0xCDu8; MAX_PAYLOAD_LEN - 27 + 1];
    assert_eq!(oversize_data.len(), 224);
    let oversize_view = AfIncomingMsgExtRef {
        data: &oversize_data,
        ..view
    };
    assert_eq!(
        oversize_view.encode_payload_into(&mut buf),
        Err(FrameError::PayloadTooLong(MAX_PAYLOAD_LEN + 1))
    );

    // Small output buffer rejection
    let mut tiny = [0u8; 16];
    assert_eq!(
        view.encode_payload_into(&mut tiny),
        Err(FrameError::BufferTooSmall {
            required: 27 + payload_data.len(),
            available: 16,
        })
    );
}

#[test]
fn gp_subsystem_sreq_and_gp_data_ind_wire_encoding() {
    assert_eq!(MtSubsys::from_u8(0x15), MtSubsys::Gp);
    assert_eq!(MtSubsys::Gp.as_u8(), 0x15);
    assert_eq!(gp_cmd::DATA_REQ, 0x01);
    assert_eq!(gp_cmd::SEC_RSP, 0x02);
    assert_eq!(gp_cmd::SEC_REQ, 0x03);
    assert_eq!(gp_cmd::DATA_IND, 0x04);
    assert_eq!(gp_cmd::DATA_CNF, 0x05);
    assert_eq!(
        MtFrame::sreq(MtSubsys::Gp, gp_cmd::DATA_REQ, vec![]).cmd0(),
        0x35
    );
    assert_eq!(
        MtFrame::srsp(MtSubsys::Gp, gp_cmd::DATA_REQ, vec![]).cmd0(),
        0x75
    );
    assert_eq!(
        MtFrame::areq(MtSubsys::Gp, gp_cmd::DATA_IND, vec![]).cmd0(),
        0x55
    );

    let mut server = new_server();

    // GP_DATA_REQ (0x01) and GP_SEC_RSP (0x02) return Success SRSP (not RPC_ERROR)
    for cmd1 in [gp_cmd::DATA_REQ, gp_cmd::SEC_RSP] {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Gp, cmd1, vec![0x01, 0x02, 0x03]),
        );
        assert_eq!(out.responses.len(), 1);
        assert_eq!(out.responses[0].cmd_type, MtCmdType::Srsp);
        assert_eq!(out.responses[0].subsys, MtSubsys::Gp);
        assert_eq!(out.responses[0].cmd1, cmd1);
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert!(out.actions.is_empty());
    }

    // Unknown GP SREQ command returns RPC_ERROR(COMMAND_ID_NOT_SUPPORTED)
    let out = wire_dispatch(&mut server, MtFrame::sreq(MtSubsys::Gp, 0x99, vec![]));
    assert_eq!(out.responses[0].subsys, MtSubsys::RpcError);
    assert_eq!(
        out.responses[0].payload,
        vec![rpc_err::COMMAND_ID_NOT_SUPPORTED, 0x35, 0x99]
    );

    // GpDataIndRef wire layout & round-trip verification (SWRA198 Rev 1.19 §3.14.2.3)
    let asdu = [0x11, 0x22, 0x33, 0x44, 0x55];
    let ind = GpDataIndRef {
        status: 0x00,
        rssi: -58,
        link_quality: 210,
        seq_num: 0x42,
        src_addr_mode: 0x02,
        src_pan_id: 0x1A62,
        src_addr: [0x34, 0x12, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        frame_type: 0x00,
        app_id: 0x00,
        gpdf_sec_lvl: 0x02,
        gpdf_key_type: 0x04,
        auto_commissioning: 0x00,
        rx_after_tx: 0x01,
        src_id: 0x1234_5678,
        endpoint: 0x00,
        gpd_sec_frame_counter: 0x0000_0105,
        gpd_cmd_id: 0x20,
        gpd_asdu: &asdu,
        mic: 0xDEAD_BEEF,
    };
    assert_eq!(GpDataIndRef::HEADER_LEN, 32);
    assert_eq!(ind.payload_len(), 36 + asdu.len());

    let mut buf = [0u8; MAX_PAYLOAD_LEN];
    let n = ind.encode_payload_into(&mut buf).unwrap();
    assert_eq!(n, 36 + asdu.len());
    assert_eq!(buf[0], 0x00); // status
    assert_eq!(buf[1], (-58i8) as u8); // rssi
    assert_eq!(buf[2], 210); // link_quality
    assert_eq!(buf[3], 0x42); // seq_num
    assert_eq!(buf[4], 0x02); // src_addr_mode
    assert_eq!(&buf[5..7], &0x1A62u16.to_le_bytes()); // src_pan_id
    assert_eq!(&buf[7..15], &ind.src_addr); // src_addr
    assert_eq!(buf[15], 0x00); // frame_type
    assert_eq!(buf[16], 0x00); // app_id
    assert_eq!(buf[17], 0x02); // gpdf_sec_lvl
    assert_eq!(buf[18], 0x04); // gpdf_key_type
    assert_eq!(buf[19], 0x00); // auto_commissioning
    assert_eq!(buf[20], 0x01); // rx_after_tx
    assert_eq!(&buf[21..25], &0x1234_5678u32.to_le_bytes()); // src_id
    assert_eq!(buf[25], 0x00); // endpoint
    assert_eq!(&buf[26..30], &0x0000_0105u32.to_le_bytes()); // gpd_sec_frame_counter
    assert_eq!(buf[30], 0x20); // gpd_cmd_id
    assert_eq!(buf[31], asdu.len() as u8); // gpd_asdu_len
    assert_eq!(&buf[32..32 + asdu.len()], &asdu); // gpd_asdu
    assert_eq!(&buf[32 + asdu.len()..n], &0xDEAD_BEEFu32.to_le_bytes()); // mic

    let decoded = GpDataIndRef::decode(&buf[..n]).unwrap();
    assert_eq!(decoded, ind);

    // Frame encode/decode roundtrip
    let frame = ind.to_frame();
    assert_eq!(frame.cmd_type, MtCmdType::Areq);
    assert_eq!(frame.subsys, MtSubsys::Gp);
    assert_eq!(frame.cmd1, gp_cmd::DATA_IND);
    assert_eq!(frame.payload, &buf[..n]);
    let mut dec = MtFrameDecoder::new();
    let parsed = dec.feed(&frame.try_encode().unwrap());
    assert_eq!(parsed, vec![frame]);

    // Error paths on encode_payload_into
    let mut tiny = [0u8; 10];
    assert_eq!(
        ind.encode_payload_into(&mut tiny),
        Err(FrameError::BufferTooSmall {
            required: n,
            available: 10,
        })
    );
    let oversized_asdu = [0xAAu8; MAX_PAYLOAD_LEN];
    let oversized = GpDataIndRef {
        gpd_asdu: &oversized_asdu,
        ..ind
    };
    assert_eq!(
        oversized.encode_payload_into(&mut buf),
        Err(FrameError::PayloadTooLong(36 + MAX_PAYLOAD_LEN))
    );
}

#[test]
fn nv_nib_backup_restore_and_key_seq_num_preservation() {
    let mut nv = InMemoryNvStore::new();
    let mut nib = [0u8; 110];
    nib[22] = 20; // nwkLogicalChannel
    nib[33..35].copy_from_slice(&0xBEEFu16.to_le_bytes()); // nwkPanId
    nib[36..40].copy_from_slice(&(1u32 << 20).to_le_bytes()); // channelList
    let ext_pan = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    nib[53..61].copy_from_slice(&ext_pan);
    nv.set_osal(NV_NIB, &nib);

    let mut active_info = [0u8; 17];
    active_info[0] = 0x07; // non-zero keySeqNum
    active_info[1..17].copy_from_slice(&[0xAA; 16]);
    nv.set_osal(NV_NWK_ACTIVE_KEY_INFO, &active_info);

    let mut altern_info = [0u8; 17];
    altern_info[0] = 0x06;
    altern_info[1..17].copy_from_slice(&[0xBB; 16]);
    nv.set_osal(NV_NWK_ALTERN_KEY_INFO, &altern_info);

    let coord_ieee = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
    let mut server = ZnpServer::new(nv, coord_ieee);
    assert_eq!(server.channel(), 20);
    assert_eq!(server.pan_id(), 0xBEEF);
    assert_eq!(server.extended_pan_id(), ext_pan);

    let _ = server.set_network_formed(0xBEEF, ext_pan, 20);
    let stored_active = server.nv().get_osal(NV_NWK_ACTIVE_KEY_INFO).unwrap();
    assert_eq!(stored_active[0], 0x07, "keySeqNum must be preserved");
    assert_eq!(&stored_active[1..17], &[0xAA; 16]);

    let stored_nwk_key = server.nv().get_osal(NV_NWKKEY).unwrap();
    assert_eq!(stored_nwk_key[0], 0x07, "NV_NWKKEY keySeqNum must match");

    let stored_altern = server.nv().get_osal(NV_NWK_ALTERN_KEY_INFO).unwrap();
    assert_eq!(
        stored_altern.as_slice(),
        &altern_info[..],
        "existing NV_NWK_ALTERN_KEY_INFO must not be overwritten"
    );
}

#[test]
fn util_get_device_info_and_simple_desc_clamp_to_max_payload() {
    let mut server = new_server();
    // Register 130 associated devices (> 118 max that fit in 250 B MT payload).
    for i in 1u16..=130 {
        let mut ieee = [0u8; 8];
        ieee[0..2].copy_from_slice(&i.to_le_bytes());
        ieee[7] = 0x01;
        server.register_device_addr(ieee, 0x1000 + i);
    }

    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Util, util_cmd::GET_DEVICE_INFO, vec![]),
    );
    assert_eq!(out.responses.len(), 1);
    let rsp = &out.responses[0];
    assert_eq!(rsp.payload.len(), MAX_PAYLOAD_LEN);
    assert_eq!(rsp.payload[13], 118, "assoc count must clamp to 118");
    let wire = rsp.try_encode().expect("clamped frame must fit MT wire");
    let mut dec = MtFrameDecoder::new();
    assert_eq!(dec.feed(&wire), vec![rsp.clone()]);

    // Register endpoint with 100 in_clusters + 20 out_clusters (249 B fits AF_REGISTER,
    // but 254 B exceeds 250 B MT payload for SIMPLE_DESC_RSP -> clamps to 100 + 18 = 118).
    let reg = AfRegisterReq {
        endpoint: 1,
        app_prof_id: 0x0104,
        app_device_id: 0x0005,
        app_dev_ver: 0,
        latency_req: 0,
        in_clusters: (0..100).collect(),
        out_clusters: (100..120).collect(),
    };
    let _ = wire_dispatch(&mut server, reg.to_frame());

    let mut sd_req = Vec::new();
    sd_req.extend_from_slice(&0x0000u16.to_le_bytes()); // dst_addr
    sd_req.extend_from_slice(&0x0000u16.to_le_bytes()); // nwk_addr_of_interest
    sd_req.push(1); // endpoint
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Zdo, zdo_cmd::SIMPLE_DESC_REQ, sd_req),
    );
    let sd_rsp = out
        .responses
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::SIMPLE_DESC_RSP)
        .expect("missing SIMPLE_DESC_RSP");
    assert!(sd_rsp.payload.len() <= MAX_PAYLOAD_LEN);
    assert_eq!(sd_rsp.payload[5], (8 + 118 * 2) as u8);
    assert_eq!(sd_rsp.payload[12], 100);
    assert_eq!(sd_rsp.payload[13 + 100 * 2], 18);
    let wire = sd_rsp
        .try_encode()
        .expect("clamped simple desc must encode");
    assert_eq!(dec.feed(&wire), vec![sd_rsp.clone()]);
}

#[test]
fn round2_clear_config_reseeds_nwkkey_and_resets_ram_defaults_and_clear_state_wipes_ex_tables() {
    let mut server = new_server();
    let orig_ieee = server.ieee_addr();

    // Configure non-default PAN ID, extended PAN ID, channel, and populate state tables.
    let custom_ext_pan = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x11, 0x22];
    let _ = wire_dispatch(
        &mut server,
        SysOsalNvWriteReq {
            id: NV_PANID,
            offset: 0,
            value: 0x4242u16.to_le_bytes().to_vec(),
        }
        .to_frame(),
    );
    let _ = wire_dispatch(
        &mut server,
        SysOsalNvWriteReq {
            id: NV_EXTENDED_PAN_ID,
            offset: 0,
            value: custom_ext_pan.to_vec(),
        }
        .to_frame(),
    );
    let _ = wire_dispatch(
        &mut server,
        SysOsalNvWriteReq {
            id: NV_CHANLIST,
            offset: 0,
            value: (1u32 << 20).to_le_bytes().to_vec(),
        }
        .to_frame(),
    );
    assert_eq!(server.pan_id(), 0x4242);
    assert_eq!(server.extended_pan_id(), custom_ext_pan);
    assert_eq!(server.channel(), 20);

    // Populate NV_APS_LINK_KEY_TABLE, NV_TCLK_SEED, EX_ADDRMGR, EX_TCLK_TABLE, EX_APS_KEY_DATA_TABLE.
    server.nv_mut().set_osal(
        zigbee_znp::nv::NV_APS_LINK_KEY_TABLE,
        &[1, 0, 0, 0, 0, 0, 0],
    );
    server
        .nv_mut()
        .set_osal(zigbee_znp::nv::NV_TCLK_SEED, &[0x77; 16]);
    for (item_id, sub_id, val) in [
        (EX_ADDRMGR, 3u16, vec![0x01u8; 11]),
        (EX_TCLK_TABLE, 5u16, vec![0x02u8; 19]),
        (EX_APS_KEY_DATA_TABLE, 7u16, vec![0x03u8; 24]),
    ] {
        let _ = wire_dispatch(
            &mut server,
            SysNvWriteReq {
                sys_id: NV_SYS_ID_ZSTACK,
                item_id,
                sub_id,
                offset: 0,
                value: val,
            }
            .to_frame(),
        );
    }

    // Trigger SYS_RESET_REQ with NV_STARTUP_OPTION = 0x03 (clear_config | clear_state).
    let _ = wire_dispatch(
        &mut server,
        SysOsalNvWriteReq {
            id: NV_STARTUP_OPTION,
            offset: 0,
            value: vec![0x03],
        }
        .to_frame(),
    );
    let _ = wire_dispatch(&mut server, SysResetReq { reset_type: 0x01 }.to_frame());

    // Item 1: NV_NWKKEY must be re-seeded to 21 zero bytes and RAM fields reset to defaults.
    assert_eq!(server.nv().get_osal(NV_NWKKEY), Some(vec![0u8; 21]));
    assert_eq!(server.pan_id(), zigbee_znp::server::DEFAULT_PAN_ID);
    assert_eq!(server.extended_pan_id(), orig_ieee);
    assert_eq!(server.channel(), zigbee_znp::server::DEFAULT_CHANNEL);
    let startup_out = wire_dispatch(
        &mut server,
        ZdoStartupFromAppReq { start_delay: 0 }.to_frame(),
    );
    match &startup_out.actions[0] {
        ZnpAction::FormNetwork {
            channel_mask,
            pan_id,
            extended_pan_id,
            ..
        } => {
            assert_eq!(*channel_mask, zigbee_znp::server::DEFAULT_CHANNEL_MASK);
            assert_eq!(*pan_id, zigbee_znp::server::DEFAULT_PAN_ID);
            assert_eq!(*extended_pan_id, orig_ieee);
        }
        other => panic!("unexpected action after clear_config reset: {other:?}"),
    }

    // Item 2: clear_state must wipe NV_APS_LINK_KEY_TABLE, NV_TCLK_SEED, and EX_* tables from raw NV.
    assert_eq!(
        server.nv().get_osal(zigbee_znp::nv::NV_APS_LINK_KEY_TABLE),
        None
    );
    assert_eq!(server.nv().get_osal(zigbee_znp::nv::NV_TCLK_SEED), None);
    assert_eq!(server.nv().get(NV_SYS_ID_ZSTACK, EX_ADDRMGR, 3), None);
    assert_eq!(server.nv().get(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 5), None);
    assert_eq!(
        server.nv().get(NV_SYS_ID_ZSTACK, EX_APS_KEY_DATA_TABLE, 7),
        None
    );
}

#[test]
fn round3_sys_nv_ex_legacy_znp_aliases_to_osal() {
    let mut server = new_server();

    // NV_CREATE via (NV_SYS_ID_ZSTACK, EX_LEGACY_ZNP, 0x0405) creates OSAL 0x0405.
    let out = wire_dispatch(
        &mut server,
        SysNvCreateReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_LEGACY_ZNP,
            sub_id: 0x0405,
            length: 4,
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(server.nv().get_osal(0x0405), Some(vec![0, 0, 0, 0]));
    assert_eq!(
        server.nv().get(NV_SYS_ID_ZSTACK, EX_LEGACY_ZNP, 0x0405),
        None
    );

    // NV_LENGTH via alias sees the OSAL item.
    let out = wire_dispatch(
        &mut server,
        SysNvKeyReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_LEGACY_ZNP,
            sub_id: 0x0405,
        }
        .to_frame(sys_cmd::NV_LENGTH),
    );
    assert_eq!(out.responses[0].payload, 4u32.to_le_bytes());

    // NV_WRITE via alias writes into OSAL item.
    let out = wire_dispatch(
        &mut server,
        SysNvWriteReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_LEGACY_ZNP,
            sub_id: 0x0405,
            offset: 1,
            value: vec![0xAA, 0xBB],
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(server.nv().get_osal(0x0405), Some(vec![0, 0xAA, 0xBB, 0]));

    // NV_READ via alias reads back the OSAL item.
    let out = wire_dispatch(
        &mut server,
        SysNvReadReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_LEGACY_ZNP,
            sub_id: 0x0405,
            offset: 0,
            len: 4,
        }
        .to_frame(),
    );
    let rsp = SysNvReadRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(rsp.status, ZnpStatus::Success.as_u8());
    assert_eq!(rsp.value, vec![0, 0xAA, 0xBB, 0]);

    // NV_UPDATE via alias for NV_PANID syncs RAM pan_id as well as OSAL storage.
    let out = wire_dispatch(
        &mut server,
        SysNvUpdateReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_LEGACY_ZNP,
            sub_id: NV_PANID,
            value: 0x3344u16.to_le_bytes().to_vec(),
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(server.pan_id(), 0x3344);
    assert_eq!(
        server.nv().get_osal(NV_PANID).as_deref(),
        Some(&0x3344u16.to_le_bytes()[..])
    );

    // NV_DELETE via alias deletes the OSAL item.
    let out = wire_dispatch(
        &mut server,
        SysNvKeyReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_LEGACY_ZNP,
            sub_id: 0x0405,
        }
        .to_frame(sys_cmd::NV_DELETE),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(server.nv().get_osal(0x0405), None);
}

#[test]
fn round3_clear_state_only_clears_network_state_but_keeps_config() {
    let mut server = new_server();
    let precfg_key = [0xAB; 16];
    let ext_pan = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    server.nv_mut().set_osal(NV_PRECFGKEY, &precfg_key);
    let _ = wire_dispatch(
        &mut server,
        SysOsalNvWriteReq {
            id: NV_PANID,
            offset: 0,
            value: 0x5566u16.to_le_bytes().to_vec(),
        }
        .to_frame(),
    );
    let _ = wire_dispatch(
        &mut server,
        SysOsalNvWriteReq {
            id: NV_EXTENDED_PAN_ID,
            offset: 0,
            value: ext_pan.to_vec(),
        }
        .to_frame(),
    );
    let _ = wire_dispatch(
        &mut server,
        SysOsalNvWriteReq {
            id: NV_CHANLIST,
            offset: 0,
            value: (1u32 << 25).to_le_bytes().to_vec(),
        }
        .to_frame(),
    );
    let _ = server.set_network_formed(0x5566, ext_pan, 25);
    server
        .nv_mut()
        .set(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 1, &[0xEE; 12]);

    // Trigger SYS_RESET_REQ with NV_STARTUP_OPTION = 0x02 (CLEAR_STATE only).
    let _ = wire_dispatch(
        &mut server,
        SysOsalNvWriteReq {
            id: NV_STARTUP_OPTION,
            offset: 0,
            value: vec![0x02],
        }
        .to_frame(),
    );
    let _ = wire_dispatch(&mut server, SysResetReq { reset_type: 0x01 }.to_frame());

    // Network state items must be cleared & NV_NWKKEY re-seeded to 21 zero bytes.
    assert_eq!(server.nv().get_osal(NV_NIB), None);
    assert_eq!(server.nv().get_osal(NV_NWK_ACTIVE_KEY_INFO), None);
    assert_eq!(server.nv().get_osal(NV_NWK_ALTERN_KEY_INFO), None);
    assert_eq!(server.nv().get_osal(NV_NWKKEY), Some(vec![0u8; 21]));
    assert_eq!(
        server
            .nv()
            .get(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 0),
        None
    );
    assert_eq!(
        server
            .nv()
            .get(NV_SYS_ID_ZSTACK, EX_NWK_SEC_MATERIAL_TABLE, 1),
        None
    );

    // Config items & RAM config must be preserved.
    assert_eq!(
        server.nv().get_osal(NV_PRECFGKEY).as_deref(),
        Some(&precfg_key[..])
    );
    assert_eq!(
        server.nv().get_osal(NV_PANID).as_deref(),
        Some(&0x5566u16.to_le_bytes()[..])
    );
    assert_eq!(
        server.nv().get_osal(NV_EXTENDED_PAN_ID).as_deref(),
        Some(&ext_pan[..])
    );
    assert_eq!(
        server.nv().get_osal(NV_CHANLIST).as_deref(),
        Some(&(1u32 << 25).to_le_bytes()[..])
    );
    assert_eq!(server.pan_id(), 0x5566);
    assert_eq!(server.extended_pan_id(), ext_pan);
    assert_eq!(server.channel(), 25);
}

#[test]
fn round3_set_network_formed_preserves_restored_nib_fields() {
    let mut server = new_server();
    let mut restored_nib = [0u8; 110];
    restored_nib[105..107].copy_from_slice(&0x1234u16.to_le_bytes()); // nwkManagerAddr
    restored_nib[109] = 0x07; // nwkUpdateId
    server.nv_mut().set_osal(NV_NIB, &restored_nib);

    let ext_pan = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02];
    let _ = server.set_network_formed(0x2345, ext_pan, 20);

    let nib = server.nv().get_osal(NV_NIB).unwrap();
    assert_eq!(nib.len(), 110);
    // Restored fields preserved:
    assert_eq!(&nib[105..107], &0x1234u16.to_le_bytes());
    assert_eq!(nib[109], 0x07);
    // Live fields updated:
    assert_eq!(nib[22], 20);
    assert_eq!(&nib[33..35], &0x2345u16.to_le_bytes());
    assert_eq!(&nib[53..61], &ext_pan);
    assert_eq!(nib[61], 1);
}

#[test]
fn round3_write_nv_slice_skips_write_when_matching_virtual_default() {
    let mut server = new_server();
    assert_eq!(server.nv().get(NV_SYS_ID_ZSTACK, EX_ADDRMGR, 0), None);

    // Writing the virtual default (11 zero bytes) must succeed without persisting to NV.
    let out = wire_dispatch(
        &mut server,
        SysNvWriteReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_ADDRMGR,
            sub_id: 0,
            offset: 0,
            value: vec![0u8; 11],
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(
        server.nv().get(NV_SYS_ID_ZSTACK, EX_ADDRMGR, 0),
        None,
        "matching virtual default write must skip backing NV write"
    );

    // Writing a non-default byte must persist.
    let out = wire_dispatch(
        &mut server,
        SysNvWriteReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: EX_ADDRMGR,
            sub_id: 0,
            offset: 0,
            value: vec![0x01],
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert!(server.nv().get(NV_SYS_ID_ZSTACK, EX_ADDRMGR, 0).is_some());
}

#[test]
fn round3_permit_join_clamps_0xff_to_254_and_node_desc_server_mask_0x2c41() {
    let mut server = new_server();

    // PermitJoin 0xFF must be clamped to 254 (Zigbee 3.0 maximum).
    let out = wire_dispatch(
        &mut server,
        ZdoMgmtPermitJoinReq {
            addr_mode: 0x0F,
            dst_addr: 0xFFFC,
            duration: 0xFF,
            tc_significance: 0x01,
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(
        out.actions,
        vec![ZnpAction::PermitJoin {
            addr_mode: 0x0F,
            dst_addr: 0xFFFC,
            duration: 254,
            tc_significance: 0x01,
        }]
    );

    // Local ZDO_NODE_DESC_REQ for coordinator 0x0000 must report server_mask 0x2C41.
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(
            MtSubsys::Zdo,
            zdo_cmd::NODE_DESC_REQ,
            vec![0x00, 0x00, 0x00, 0x00],
        ),
    );
    let node_desc_rsp = out
        .responses
        .iter()
        .find(|f| f.subsys == MtSubsys::Zdo && f.cmd1 == zdo_cmd::NODE_DESC_RSP)
        .expect("local ZDO_NODE_DESC_RSP");
    assert_eq!(&node_desc_rsp.payload[13..15], &0x2C41u16.to_le_bytes());
}

#[test]
fn round3_add_installcode_validates_format_01_and_02() {
    let mut server = new_server();
    let ieee = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];

    // Format 0x01 (install code + 2-byte CRC-16-X25): valid lengths 8, 10, 14, 18.
    for len in [8usize, 10, 14, 18] {
        let mut payload = vec![0x01];
        payload.extend_from_slice(&ieee);
        let body = vec![0x5A; len - 2];
        let crc = test_install_code_crc16(&body);
        payload.extend_from_slice(&body);
        payload.extend_from_slice(&crc.to_le_bytes());
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::AppCnf, app_cnf_cmd::BDB_ADD_INSTALLCODE, payload),
        );
        assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
        assert_eq!(out.actions.len(), 1);
    }

    // Format 0x01 with corrupted CRC-16 -> InvalidParam, no action.
    let mut bad_crc = vec![0x01];
    bad_crc.extend_from_slice(&ieee);
    let body = [0x5Au8; 16];
    let wrong_crc = test_install_code_crc16(&body) ^ 0x0001;
    bad_crc.extend_from_slice(&body);
    bad_crc.extend_from_slice(&wrong_crc.to_le_bytes());
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::AppCnf, app_cnf_cmd::BDB_ADD_INSTALLCODE, bad_crc),
    );
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );
    assert!(out.actions.is_empty());

    // Format 0x01 with invalid length 16 -> InvalidParam, no action.
    let mut bad_fmt1 = vec![0x01];
    bad_fmt1.extend_from_slice(&ieee);
    bad_fmt1.extend_from_slice(&[0x5A; 16]);
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::AppCnf, app_cnf_cmd::BDB_ADD_INSTALLCODE, bad_fmt1),
    );
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );
    assert!(out.actions.is_empty());

    // Format 0x02 (pre-derived 16-byte link key): valid length 16.
    let mut good_fmt2 = vec![0x02];
    good_fmt2.extend_from_slice(&ieee);
    good_fmt2.extend_from_slice(&[0x77; 16]);
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(
            MtSubsys::AppCnf,
            app_cnf_cmd::BDB_ADD_INSTALLCODE,
            good_fmt2,
        ),
    );
    assert_eq!(out.responses[0].payload, vec![ZnpStatus::Success.as_u8()]);
    assert_eq!(
        out.actions,
        vec![ZnpAction::AddInstallCode {
            format: 0x02,
            ieee_addr: ieee,
            code: vec![0x77; 16],
        }]
    );

    // Format 0x02 with invalid length 18 -> InvalidParam.
    let mut bad_fmt2 = vec![0x02];
    bad_fmt2.extend_from_slice(&ieee);
    bad_fmt2.extend_from_slice(&[0x77; 18]);
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::AppCnf, app_cnf_cmd::BDB_ADD_INSTALLCODE, bad_fmt2),
    );
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );
    assert!(out.actions.is_empty());

    // Unknown format 0x03 -> InvalidParam.
    let mut bad_fmt3 = vec![0x03];
    bad_fmt3.extend_from_slice(&ieee);
    bad_fmt3.extend_from_slice(&[0x77; 16]);
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::AppCnf, app_cnf_cmd::BDB_ADD_INSTALLCODE, bad_fmt3),
    );
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::InvalidParam.as_u8()]
    );
    assert!(out.actions.is_empty());
}

#[test]
fn round4_nv_write_failure_returns_nv_oper_failed_and_skips_sync() {
    use core::cell::Cell;

    struct FailingNvStore {
        inner: InMemoryNvStore,
        fail_writes: bool,
        get_calls: Cell<usize>,
    }

    impl NvStore for FailingNvStore {
        fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
            self.get_calls.set(self.get_calls.get() + 1);
            self.inner.get(sys_id, item_id, sub_id)
        }
        fn get_into(&self, sys_id: u8, item_id: u16, sub_id: u16, out: &mut [u8]) -> Option<usize> {
            self.inner.get_into(sys_id, item_id, sub_id, out)
        }
        fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
            if !self.fail_writes {
                self.inner.set(sys_id, item_id, sub_id, value);
            }
        }
        fn try_set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) -> bool {
            if self.fail_writes {
                false
            } else {
                self.inner.set(sys_id, item_id, sub_id, value);
                true
            }
        }
        fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
            self.inner.delete(sys_id, item_id, sub_id)
        }
        fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
            self.inner.len(sys_id, item_id, sub_id)
        }
    }

    let mut nv = FailingNvStore {
        inner: InMemoryNvStore::new(),
        fail_writes: false,
        get_calls: Cell::new(0),
    };
    // Seed a 322-byte item to also test single-read fast path in read_nv_slice_into.
    let big_item: Vec<u8> = (0u16..322).map(|i| (i & 0xFF) as u8).collect();
    nv.inner.set(NV_SYS_ID_ZSTACK, 0x0020, 0x0001, &big_item);

    let mut server = ZnpServer::new(nv, [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]);
    let orig_pan_id = server.pan_id();

    // Fast path for > 256 B item when offset + take <= 257 must NOT call nv.get().
    server.nv().get_calls.set(0);
    let out = server.handle_frame(
        &SysNvReadReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: 0x0020,
            sub_id: 0x0001,
            offset: 10,
            len: 200,
        }
        .to_frame(),
    );
    let rd = SysNvReadRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(rd.status, ZnpStatus::Success.as_u8());
    assert_eq!(rd.value, &big_item[10..210]);
    assert_eq!(
        server.nv().get_calls.get(),
        0,
        "offset+take <= 257 must serve from get_into without calling nv.get()"
    );

    // Enable write failures and verify all NV write commands return NvOperFailed and skip sync.
    server.nv_mut().fail_writes = true;

    // 1. OSAL_NV_ITEM_INIT
    let out = server.handle_frame(
        &SysOsalNvItemInitReq {
            id: 0x0201,
            item_len: 4,
            init_data: vec![1, 2, 3, 4],
        }
        .to_frame(),
    );
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::NvOperFailed.as_u8()]
    );

    // 2. OSAL_NV_WRITE to NV_PANID must return NvOperFailed and NOT update server.pan_id()
    let out = server.handle_frame(
        &SysOsalNvWriteReq {
            id: NV_PANID,
            offset: 0,
            value: 0x4321u16.to_le_bytes().to_vec(),
        }
        .to_frame(),
    );
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::NvOperFailed.as_u8()]
    );
    assert_eq!(server.pan_id(), orig_pan_id);

    // 3. NV_CREATE
    let out = server.handle_frame(
        &SysNvCreateReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: 0x0030,
            sub_id: 0,
            length: 8,
        }
        .to_frame(),
    );
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::NvOperFailed.as_u8()]
    );

    // 4. NV_UPDATE on OSAL NV_PANID must return NvOperFailed and NOT update server.pan_id()
    let out = server.handle_frame(
        &SysNvUpdateReq {
            sys_id: NV_SYS_ID_OSAL,
            item_id: NV_PANID,
            sub_id: 0,
            value: 0x4321u16.to_le_bytes().to_vec(),
        }
        .to_frame(),
    );
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::NvOperFailed.as_u8()]
    );
    assert_eq!(server.pan_id(), orig_pan_id);
}

#[test]
fn round4_zdo_short_payload_validation_srsp_before_action_and_install_code_action() {
    let mut server = new_server();

    // Short payloads for ACTIVE_EP_REQ (< 4), NODE_DESC_REQ (< 4), SIMPLE_DESC_REQ (< 5) -> InvalidParam
    for (cmd1, short_payload) in [
        (zdo_cmd::ACTIVE_EP_REQ, vec![0x00, 0x00, 0x00]),
        (zdo_cmd::NODE_DESC_REQ, vec![0x00, 0x00, 0x00]),
        (zdo_cmd::SIMPLE_DESC_REQ, vec![0x00, 0x00, 0x00, 0x00]),
    ] {
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Zdo, cmd1, short_payload),
        );
        assert_eq!(out.responses.len(), 1);
        assert_eq!(
            out.responses[0].payload,
            vec![ZnpStatus::InvalidParam.as_u8()]
        );
        assert!(out.actions.is_empty());
    }

    // APP_CNF_BDB_SET_JOIN_USES_INSTALL_CODE_KEY emits SRSP before SetJoinUsesInstallCodeKey action
    let order = core::cell::RefCell::new(Vec::<&'static str>::new());
    let req = AppCnfBdbSetJoinUsesInstallCodeKeyReq {
        join_uses_install_code_key: true,
    }
    .to_frame();
    server.handle_frame_ref_with(
        zigbee_znp::MtFrameRef::new(req.cmd_type, req.subsys, req.cmd1, &req.payload),
        |_rsp| order.borrow_mut().push("srsp"),
        |act| {
            assert!(matches!(
                act,
                zigbee_znp::ZnpActionRef::SetJoinUsesInstallCodeKey(true)
            ));
            order.borrow_mut().push("action");
        },
    );
    assert_eq!(*order.borrow(), vec!["srsp", "action"]);
    assert!(server.join_uses_install_code_key());
}

#[test]
fn round5_sys_ping_advertises_gp_and_app_cnf_and_assoc_get_is_ieee_first() {
    // 1. SYS_PING advertises MT_CAP_GP (0x0200) and MT_CAP_APP_CNF (0x0400) => 0x0679
    assert_eq!(mt_cap::GP, 0x0200);
    assert_eq!(mt_cap::APP_CNF, 0x0400);
    assert_eq!(mt_cap::DEFAULT, 0x0679);

    let mut server = new_server();
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Sys, sys_cmd::PING, vec![]),
    );
    assert_eq!(out.responses.len(), 1);
    let ping = SysPingRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(ping.capabilities, 0x0679);
    assert_ne!(ping.capabilities & mt_cap::GP, 0);
    assert_ne!(ping.capabilities & mt_cap::APP_CNF, 0);

    // 2. UTIL_ASSOC_GET_WITH_ADDRESS resolves by IEEE first even when nwkAddr == 0x0000
    let dev_ieee: [u8; 8] = [0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22, 0x33, 0x44];
    server.register_device_addr(dev_ieee, 0x2345);

    let mut payload_ieee_with_zero_nwk = Vec::with_capacity(10);
    payload_ieee_with_zero_nwk.extend_from_slice(&dev_ieee);
    payload_ieee_with_zero_nwk.extend_from_slice(&0x0000u16.to_le_bytes());
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(
            MtSubsys::Util,
            util_cmd::ASSOC_GET_WITH_ADDRESS,
            payload_ieee_with_zero_nwk,
        ),
    );
    let rsp = UtilAssocFindDeviceRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(rsp.short_addr, 0x2345);

    // Fallback to req_nwk works when ext == [0; 8] and req_nwk is a valid unicast short address
    let mut payload_nwk_only = Vec::with_capacity(10);
    payload_nwk_only.extend_from_slice(&[0u8; 8]);
    payload_nwk_only.extend_from_slice(&0x2345u16.to_le_bytes());
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(
            MtSubsys::Util,
            util_cmd::ASSOC_GET_WITH_ADDRESS,
            payload_nwk_only,
        ),
    );
    let rsp = UtilAssocFindDeviceRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(rsp.short_addr, 0x2345);

    // Zero IEEE + 0x0000/0xFFFE/0xFFFF returns not_found
    for invalid_nwk in [0x0000u16, 0xFFFE, 0xFFFF] {
        let mut payload = Vec::with_capacity(10);
        payload.extend_from_slice(&[0u8; 8]);
        payload.extend_from_slice(&invalid_nwk.to_le_bytes());
        let out = wire_dispatch(
            &mut server,
            MtFrame::sreq(MtSubsys::Util, util_cmd::ASSOC_GET_WITH_ADDRESS, payload),
        );
        let rsp = UtilAssocFindDeviceRsp::decode(&out.responses[0].payload).unwrap();
        assert_eq!(rsp.short_addr, 0xFFFF);
    }

    // 3. SAPI_WRITE_CONFIGURATION checks set_osal_if_changed and skips sync on NV failure
    struct FailingNvStore;
    impl NvStore for FailingNvStore {
        fn get(&self, _: u8, _: u16, _: u16) -> Option<Vec<u8>> {
            None
        }
        fn set(&mut self, _: u8, _: u16, _: u16, _: &[u8]) {}
        fn try_set(&mut self, _: u8, _: u16, _: u16, _: &[u8]) -> bool {
            false
        }
        fn delete(&mut self, _: u8, _: u16, _: u16) -> bool {
            false
        }
        fn len(&self, _: u8, _: u16, _: u16) -> Option<usize> {
            None
        }
    }
    let mut failing_server = ZnpServer::new(FailingNvStore, [0x01; 8]);
    let orig_pan = failing_server.pan_id();
    let mut sapi_payload = vec![NV_PANID as u8, 2];
    sapi_payload.extend_from_slice(&0x4242u16.to_le_bytes());
    let out = failing_server.handle_frame(&MtFrame::sreq(
        MtSubsys::Sapi,
        sapi_cmd::WRITE_CONFIGURATION,
        sapi_payload,
    ));
    assert_eq!(
        out.responses[0].payload,
        vec![ZnpStatus::NvOperFailed.as_u8()]
    );
    assert_eq!(failing_server.pan_id(), orig_pan);
}

#[test]
fn round6_nv_read_at_offset_ge_257_skips_get_into_probe() {
    use std::cell::Cell;

    struct CountingNv {
        inner: InMemoryNvStore,
        get_into_calls: Cell<usize>,
        get_calls: Cell<usize>,
    }
    impl NvStore for CountingNv {
        fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
            self.get_calls.set(self.get_calls.get() + 1);
            self.inner.get(sys_id, item_id, sub_id)
        }
        fn get_into(&self, sys_id: u8, item_id: u16, sub_id: u16, out: &mut [u8]) -> Option<usize> {
            self.get_into_calls.set(self.get_into_calls.get() + 1);
            self.inner.get_into(sys_id, item_id, sub_id, out)
        }
        fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
            self.inner.set(sys_id, item_id, sub_id, value);
        }
        fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
            self.inner.delete(sys_id, item_id, sub_id)
        }
        fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
            self.inner.len(sys_id, item_id, sub_id)
        }
    }

    let mut nv = CountingNv {
        inner: InMemoryNvStore::new(),
        get_into_calls: Cell::new(0),
        get_calls: Cell::new(0),
    };
    let blob: Vec<u8> = (0..400u16).map(|i| (i & 0xFF) as u8).collect();
    nv.set(NV_SYS_ID_ZSTACK, 0x0055, 0, &blob);

    let mut server = ZnpServer::new(nv, [0x42; 8]);
    server.nv().get_into_calls.set(0);
    server.nv().get_calls.set(0);

    let out = server.handle_frame(
        &SysNvReadReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: 0x0055,
            sub_id: 0,
            offset: 300,
            len: 50,
        }
        .to_frame(),
    );
    assert_eq!(out.responses[0].payload[0], ZnpStatus::Success.as_u8());
    assert_eq!(out.responses[0].payload[1], 50);
    assert_eq!(&out.responses[0].payload[2..], &blob[300..350]);
    assert_eq!(
        server.nv().get_into_calls.get(),
        0,
        "offset >= 257 must skip get_into probe"
    );
    assert_eq!(server.nv().get_calls.get(), 1);
}

#[test]
fn round8_assoc_devices_bounded_and_prunes_old_short_on_rejoin() {
    let mut server = new_server();
    let _ = server.set_network_formed(0x1A62, [0xAA; 8], 15);

    // Register a device, then re-register the same IEEE with a new short address (rejoin).
    let rejoin_ieee = [0xA1, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01];
    server.register_device_addr(rejoin_ieee, 0x1001);
    server.register_device_addr(rejoin_ieee, 0x2002);

    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Util, util_cmd::GET_DEVICE_INFO, vec![]),
    );
    let rsp = &out.responses[0].payload;
    assert_eq!(rsp[0], ZnpStatus::Success.as_u8());
    let num_assoc = usize::from(rsp[13]);
    assert_eq!(num_assoc, 1, "rejoin must prune old short address 0x1001");
    let assoc_0 = u16::from_le_bytes([rsp[14], rsp[15]]);
    assert_eq!(assoc_0, 0x2002);

    // Register 130 additional distinct devices (total > MAX_ASSOC_DEVICES = 118).
    for i in 0u16..130 {
        let mut ieee = [0xB0; 8];
        ieee[0..2].copy_from_slice(&i.to_le_bytes());
        server.register_device_addr(ieee, 0x3000 + i);
    }

    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Util, util_cmd::GET_DEVICE_INFO, vec![]),
    );
    let rsp = &out.responses[0].payload;
    assert_eq!(rsp[0], ZnpStatus::Success.as_u8());
    let num_assoc = usize::from(rsp[13]);
    assert_eq!(
        num_assoc, 118,
        "assoc_devices must be capped at MAX_ASSOC_DEVICES (118)"
    );
    let devs: Vec<u16> = rsp[14..14 + num_assoc * 2]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|&c| u16::from_le_bytes(c))
        .collect();
    // Oldest entries (0x2002 and 0x3000..=0x300B) evicted; newest 118 (0x300C..=0x3081) retained.
    assert!(!devs.contains(&0x2002));
    assert!(!devs.contains(&0x300B));
    assert_eq!(devs[0], 0x300C);
    assert_eq!(*devs.last().unwrap(), 0x3000 + 129);
}

#[test]
fn round9_sys_reset_clears_zstack_sentinels_and_config_nv_items() {
    use zigbee_znp::nv::{
        NV_APS_USE_EXT_PANID, NV_LOGICAL_TYPE, NV_PRECFGKEYS_ENABLE, NV_ZDO_DIRECT_CB,
        NV_ZNP_HAS_CONFIGURED_ZSTACK1,
    };

    // 1. clear_state (bit 1) wipes ZSTACK3 and ZSTACK1 sentinels but keeps config items.
    let mut server = new_server();
    server
        .nv_mut()
        .set_osal(NV_ZNP_HAS_CONFIGURED_ZSTACK3, &[0x55]);
    server
        .nv_mut()
        .set_osal(NV_ZNP_HAS_CONFIGURED_ZSTACK1, &[0x55]);
    server.nv_mut().set_osal(NV_APS_USE_EXT_PANID, &[0x11; 8]);
    server.nv_mut().set_osal(NV_PRECFGKEYS_ENABLE, &[0x01]);
    server.nv_mut().set_osal(NV_SECURITY_LEVEL, &[0x05]);
    server.nv_mut().set_osal(NV_LOGICAL_TYPE, &[0x00]);
    server.nv_mut().set_osal(NV_ZDO_DIRECT_CB, &[0x01]);
    server.nv_mut().set_osal(NV_STARTUP_OPTION, &[0x02]); // clear_state only

    let _ = wire_dispatch(&mut server, SysResetReq { reset_type: 0x01 }.to_frame());

    assert!(server
        .nv()
        .get_osal(NV_ZNP_HAS_CONFIGURED_ZSTACK3)
        .is_none());
    assert!(server
        .nv()
        .get_osal(NV_ZNP_HAS_CONFIGURED_ZSTACK1)
        .is_none());
    // Config items survive clear_state-only reset.
    assert!(server.nv().get_osal(NV_APS_USE_EXT_PANID).is_some());
    assert!(server.nv().get_osal(NV_PRECFGKEYS_ENABLE).is_some());
    assert!(server.nv().get_osal(NV_SECURITY_LEVEL).is_some());
    assert!(server.nv().get_osal(NV_LOGICAL_TYPE).is_some());
    assert!(server.nv().get_osal(NV_ZDO_DIRECT_CB).is_some());

    // 2. clear_config (bit 0) wipes ZSTACK3/ZSTACK1 sentinels AND all 5 config NV items.
    server
        .nv_mut()
        .set_osal(NV_ZNP_HAS_CONFIGURED_ZSTACK3, &[0x55]);
    server
        .nv_mut()
        .set_osal(NV_ZNP_HAS_CONFIGURED_ZSTACK1, &[0x55]);
    server.nv_mut().set_osal(NV_STARTUP_OPTION, &[0x01]); // clear_config

    let _ = wire_dispatch(&mut server, SysResetReq { reset_type: 0x01 }.to_frame());

    assert!(server
        .nv()
        .get_osal(NV_ZNP_HAS_CONFIGURED_ZSTACK3)
        .is_none());
    assert!(server
        .nv()
        .get_osal(NV_ZNP_HAS_CONFIGURED_ZSTACK1)
        .is_none());
    assert!(server.nv().get_osal(NV_APS_USE_EXT_PANID).is_none());
    assert!(server.nv().get_osal(NV_PRECFGKEYS_ENABLE).is_none());
    assert!(server.nv().get_osal(NV_SECURITY_LEVEL).is_none());
    assert!(server.nv().get_osal(NV_LOGICAL_TYPE).is_none());
    assert!(server.nv().get_osal(NV_ZDO_DIRECT_CB).is_none());
}

#[test]
fn round9_sys_reset_clear_state_avoids_768_blind_ex_table_deletes() {
    use core::cell::Cell;

    struct DeleteCountingNv {
        inner: InMemoryNvStore,
        ex_table_deletes: Cell<usize>,
    }

    impl NvStore for DeleteCountingNv {
        fn get(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<Vec<u8>> {
            self.inner.get(sys_id, item_id, sub_id)
        }
        fn set(&mut self, sys_id: u8, item_id: u16, sub_id: u16, value: &[u8]) {
            self.inner.set(sys_id, item_id, sub_id, value);
        }
        fn delete(&mut self, sys_id: u8, item_id: u16, sub_id: u16) -> bool {
            if sys_id == NV_SYS_ID_ZSTACK
                && matches!(
                    item_id,
                    EX_ADDRMGR | EX_DEVICE_LIST | EX_TCLK_TABLE | EX_APS_KEY_DATA_TABLE
                )
            {
                self.ex_table_deletes.set(self.ex_table_deletes.get() + 1);
            }
            self.inner.delete(sys_id, item_id, sub_id)
        }
        fn len(&self, sys_id: u8, item_id: u16, sub_id: u16) -> Option<usize> {
            self.inner.len(sys_id, item_id, sub_id)
        }
    }

    // Factory reset (clear_state) wipes 0..256 across all 4 EX_* tables including
    // EX_DEVICE_LIST and entries >= 64 persisted from a prior boot.
    let mut persisted = InMemoryNvStore::new();
    persisted.set_osal(NV_BDBNODEISONANETWORK, &[0x01]);
    persisted.set(NV_SYS_ID_ZSTACK, EX_ADDRMGR, 5, &[0x02; 11]);
    persisted.set(NV_SYS_ID_ZSTACK, EX_ADDRMGR, 200, &[0x02; 11]);
    persisted.set(NV_SYS_ID_ZSTACK, EX_DEVICE_LIST, 70, &[0x05; 18]);
    persisted.set(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 10, &[0x03; 19]);
    persisted.set(NV_SYS_ID_ZSTACK, EX_APS_KEY_DATA_TABLE, 150, &[0x04; 24]);
    let nv2 = DeleteCountingNv {
        inner: persisted,
        ex_table_deletes: Cell::new(0),
    };
    let mut server2 = ZnpServer::new(nv2, [0x42; 8]);
    server2.nv_mut().set_osal(NV_STARTUP_OPTION, &[0x02]);
    let _ = server2.handle_frame(&SysResetReq { reset_type: 0x01 }.to_frame());
    assert_eq!(server2.nv().ex_table_deletes.get(), 256 * 4);
    assert!(server2.nv().get(NV_SYS_ID_ZSTACK, EX_ADDRMGR, 5).is_none());
    assert!(server2
        .nv()
        .get(NV_SYS_ID_ZSTACK, EX_ADDRMGR, 200)
        .is_none());
    assert!(server2
        .nv()
        .get(NV_SYS_ID_ZSTACK, EX_DEVICE_LIST, 70)
        .is_none());
    assert!(server2
        .nv()
        .get(NV_SYS_ID_ZSTACK, EX_TCLK_TABLE, 10)
        .is_none());
    assert!(server2
        .nv()
        .get(NV_SYS_ID_ZSTACK, EX_APS_KEY_DATA_TABLE, 150)
        .is_none());
}

fn test_install_code_crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in data {
        crc ^= u16::from(byte);
        for _ in 0..8 {
            if (crc & 0x0001) != 0 {
                crc = (crc >> 1) ^ 0x8408;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

#[test]
fn round9_remove_assoc_short_addr_works_with_external_addr_mgr() {
    let mut server = new_server();
    server.set_use_external_addr_mgr(true);
    let _ = server.set_network_formed(0x1A62, [0xAA; 8], 15);

    let ieee = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    server.register_device_addr(ieee, 0x1111);
    server.register_device_addr([0x22; 8], 0x2222);
    assert_eq!(server.assoc_devices(), &[0x1111, 0x2222]);

    server.remove_assoc_short_addr(0x1111);
    server.register_device_addr(ieee, 0x3333);
    assert_eq!(server.assoc_devices(), &[0x2222, 0x3333]);
}

#[test]
fn r1_s11_a8_assoc_relation_guard_leave_cleanup_and_sys_reset_flags() {
    let mut server = new_server();
    let _ = server.set_network_formed(0x1A62, [0xAA; 8], 15);

    // S11 #5: set_assoc_node_relation ignores coordinator (0x0000) and unassociated short_addrs.
    server.set_assoc_node_relation(0x0000, 0x05);
    server.set_assoc_node_relation(0x4444, 0x05);
    let dev_ieee = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88];
    server.register_device_addr(dev_ieee, 0x4444);
    server.set_assoc_node_relation(0x4444, 0x01); // child_rfd (sleepy)

    // Verify UTIL_ASSOC_FIND_DEVICE reports node_relation == 0x01.
    let out = wire_dispatch(&mut server, UtilAssocFindDeviceReq { number: 0 }.to_frame());
    let rsp = UtilAssocFindDeviceRsp::decode(&out.responses[0].payload).unwrap();
    assert_eq!(rsp.short_addr, 0x4444);
    assert_eq!(rsp.node_relation, 0x01);

    // S12 #4 / A8 #4: build_zdo_leave_ind(rejoin=0) removes assoc_relations so re-adding defaults to 0x02.
    let _ = server.build_zdo_leave_ind(&ZdoLeaveInd {
        src_addr: 0x4444,
        ext_addr: dev_ieee,
        request: 0,
        remove: 0,
        rejoin: 0,
    });
    server.register_device_addr(dev_ieee, 0x4444);
    let out2 = wire_dispatch(&mut server, UtilAssocFindDeviceReq { number: 0 }.to_frame());
    let rsp2 = UtilAssocFindDeviceRsp::decode(&out2.responses[0].payload).unwrap();
    assert_eq!(rsp2.short_addr, 0x4444);
    assert_eq!(rsp2.node_relation, 0x02);

    // A8 #5: SYS_RESET_REQ resets tc_require_key_exchange = true and join_uses_install_code_key = false.
    let _ = wire_dispatch(
        &mut server,
        AppCnfBdbSetTcRequireKeyExchangeReq {
            require_key_exchange: false,
        }
        .to_frame(),
    );
    let _ = wire_dispatch(
        &mut server,
        AppCnfBdbSetJoinUsesInstallCodeKeyReq {
            join_uses_install_code_key: true,
        }
        .to_frame(),
    );
    assert!(!server.tc_require_key_exchange());
    assert!(server.join_uses_install_code_key());

    let _ = wire_dispatch(&mut server, SysResetReq { reset_type: 0x01 }.to_frame());
    assert!(server.tc_require_key_exchange());
    assert!(!server.join_uses_install_code_key());
}

#[test]
fn r6_f9_1_f9_2_f9_3_set_channel_nib_mask_and_nv_fast_paths() {
    let mut server = new_server();
    let _ = server.set_network_formed(0x1A62, [0xDD; 8], 15);

    // F9-1: set_channel must update BOTH nib[22] (channel) AND nib[36..40] (channelList mask).
    server.set_channel(25);
    let nib = server.nv().get_osal(NV_NIB).expect("NV_NIB present");
    assert_eq!(nib.len(), 110);
    assert_eq!(nib[22], 25, "F9-1: nib[22] must be updated to channel 25");
    assert_eq!(
        u32::from_le_bytes([nib[36], nib[37], nib[38], nib[39]]),
        1u32 << 25,
        "F9-1: nib[36..40] must be updated to 1 << 25"
    );

    // F9-2 & I9-3: UTIL_GET_NV_INFO returns exact 32-byte payload; when NV_PRECFGKEY is absent,
    // status bit 4 (0x10) is set and preconfig_key is filled with 0xFF.
    let out = wire_dispatch(
        &mut server,
        MtFrame::sreq(MtSubsys::Util, util_cmd::GET_NV_INFO, vec![]),
    );
    let rsp = UtilGetNvInfoRsp::decode(&out.responses[0].payload).expect("decode UTIL_GET_NV_INFO");
    assert_eq!(rsp.status, 1 << 4);
    assert_eq!(rsp.preconfig_key, [0xFF; 16]);
    assert_eq!(rsp.scan_channels, 1u32 << 25);
    assert_eq!(rsp.pan_id, 0x1A62);

    // F9-3: NV_CREATE (<= 256 B static zero fast-path) & OSAL_NV_ITEM_INIT zero-alloc fast-path.
    let out_create = wire_dispatch(
        &mut server,
        SysNvCreateReq {
            sys_id: NV_SYS_ID_ZSTACK,
            item_id: 0x0201,
            sub_id: 0,
            length: 32,
        }
        .to_frame(),
    );
    assert_eq!(
        out_create.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert_eq!(
        server.nv().get(NV_SYS_ID_ZSTACK, 0x0201, 0),
        Some(vec![0u8; 32])
    );
}

#[test]
fn r15_o9_1_write_nv_slice_unchanged_bytes_still_syncs_osal_nv() {
    let mut server = new_server();
    let _ = server.set_network_formed(0x1A62, [0xEE; 8], 15);
    assert_eq!(server.pan_id(), 0x1A62);
    assert_eq!(
        server.nv().get_osal(NV_PANID),
        Some(0x1A62u16.to_le_bytes().to_vec())
    );

    // Diverge server.pan_id() from NV_PANID by updating NV_NIB's nwkPanId field (bytes 33..35).
    let mut nib = server.nv().get_osal(NV_NIB).expect("NV_NIB present");
    nib[33..35].copy_from_slice(&0x5678u16.to_le_bytes());
    let out_nib = wire_dispatch(
        &mut server,
        SysOsalNvWriteReq {
            id: NV_NIB,
            offset: 0,
            value: nib,
        }
        .to_frame(),
    );
    assert_eq!(
        out_nib.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert_eq!(server.pan_id(), 0x5678);
    assert_eq!(
        server.nv().get_osal(NV_PANID),
        Some(0x1A62u16.to_le_bytes().to_vec())
    );

    // Writing the already-stored NV_PANID bytes (0x1A62) hits the unchanged-bytes fast path
    // in write_nv_slice and MUST still call sync_from_osal_nv to resync server.pan_id().
    let out_pan = wire_dispatch(
        &mut server,
        SysOsalNvWriteReq {
            id: NV_PANID,
            offset: 0,
            value: 0x1A62u16.to_le_bytes().to_vec(),
        }
        .to_frame(),
    );
    assert_eq!(
        out_pan.responses[0].payload,
        vec![ZnpStatus::Success.as_u8()]
    );
    assert_eq!(
        server.pan_id(),
        0x1A62,
        "O9-1: unchanged-bytes SYS_OSAL_NV_WRITE fast path must still resync server.pan_id()"
    );
}
